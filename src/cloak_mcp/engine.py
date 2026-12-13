"""Core detection and redaction engine for cloak-mcp.

Pure Python standard library only. No network access, no ML models, no I/O.

Design notes
------------
* Every detector is a :class:`DetectorRule` with a compiled regex, a priority,
  and optional false-positive guards (a validator callable and/or a minimum
  Shannon entropy for the captured secret).
* Rules may capture the sensitive part of a match in named groups ``v1``,
  ``v2``, ... (for example only the value of ``password=...``, keeping the
  label visible). Without named groups the whole match is redacted.
* Overlapping candidates are resolved by priority, then by length, and the
  surviving spans are replaced right-to-left so offsets never shift.
* Free core masking is one-way and deterministic (``[REDACTED_EMAIL]``).
  :meth:`RedactionEngine.pre_redact` and :meth:`RedactionEngine.post_redact`
  are the extension seams a Pro plugin uses for reversible vaulting and
  audit logging.
* Results never contain raw PII: only the rule name, the replacement token and
  a 12 hex character SHA-256 prefix of the matched value.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

logger = logging.getLogger("cloak_mcp.engine")

__all__ = [
    "DEFAULT_RULES",
    "DetectorRule",
    "Match",
    "PostRedactHook",
    "PreRedactHook",
    "RedactionEngine",
    "luhn_valid",
    "shannon_entropy",
]


# ---------------------------------------------------------------------------
# Validators and helpers
# ---------------------------------------------------------------------------


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of ``value`` in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in Counter(value).values())


def luhn_valid(number: str) -> bool:
    """Strict Luhn (mod 10) checksum over the digits of ``number``."""
    digits = [int(c) for c in number if c.isdigit()]
    if not digits:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _credit_card_valid(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    if not 13 <= len(digits) <= 19:
        return False
    # Guard: a run of one repeated digit (0000 0000 0000 0000) passes Luhn.
    if len(set(digits)) == 1:
        return False
    # Guard: mixed separators (1234-5678 9012-3456) are not a card format.
    if "-" in candidate and " " in candidate:
        return False
    return luhn_valid(digits)


def _phone_us_valid(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return False
    # NANP: area code and exchange code cannot start with 0 or 1.
    return digits[0] in "23456789" and digits[3] in "23456789"


def _sha256_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DetectorRule:
    """A single compiled detector.

    Attributes:
        name: Stable identifier, also used as the category filter key.
        pattern: Compiled regex. Named groups ``v1``, ``v2``, ... (if present)
            mark the sensitive substring; otherwise the full match is used.
        replacement: Deterministic one-way mask, e.g. ``[REDACTED_EMAIL]``.
        description: Human readable summary for ``list_detectors``.
        priority: Higher wins when spans overlap.
        validator: Optional guard; return ``False`` to discard a candidate.
        min_entropy: Optional Shannon entropy floor for the captured value.
    """

    name: str
    pattern: re.Pattern[str]
    replacement: str
    description: str
    priority: int = 50
    validator: Callable[[str], bool] | None = None
    min_entropy: float | None = None

    def accepts(self, value: str) -> bool:
        if self.min_entropy is not None and shannon_entropy(value) < self.min_entropy:
            return False
        return self.validator is None or self.validator(value)


@dataclass(frozen=True, slots=True)
class Match:
    """A resolved candidate span.

    ``value`` holds the raw sensitive text. It is visible to in-process hooks
    (a Pro vault needs it) but is never placed in a redaction result.
    """

    rule: str
    start: int
    end: int
    value: str
    replacement: str
    priority: int = 50

    @property
    def length(self) -> int:
        return self.end - self.start


PreRedactHook = Callable[[Match], "Match | None"]
PostRedactHook = Callable[[dict[str, Any], list[Match]], "dict[str, Any] | None"]


# ---------------------------------------------------------------------------
# Built-in rules
# ---------------------------------------------------------------------------

_PEM_KIND = r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?"
_ASSIGN = r"[\"']?\s*[:=]\s*[\"']?"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

DEFAULT_RULES: tuple[DetectorRule, ...] = (
    DetectorRule(
        name="private_key_block",
        # A truncated block (BEGIN with no END, common in clipped logs) is
        # redacted through to the end of the text: fail closed.
        pattern=re.compile(rf"-----BEGIN {_PEM_KIND}-----[\s\S]*?(?:-----END {_PEM_KIND}-----|\Z)"),
        replacement="[REDACTED_PRIVATE_KEY]",
        description="PEM RSA/EC/DSA/OPENSSH/PGP private key blocks.",
        priority=100,
    ),
    DetectorRule(
        name="aws_access_key",
        pattern=re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
        replacement="[REDACTED_AWS_KEY]",
        description="AWS access key IDs (AKIA/ASIA/AROA/AIDA + 16 chars).",
        priority=90,
    ),
    DetectorRule(
        name="aws_secret_key",
        pattern=re.compile(
            r"(?i:aws_?secret_?(?:access_?)?key|secret_?access_?key)"
            + _ASSIGN
            + r"(?P<v1>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        replacement="[REDACTED_AWS_SECRET]",
        description="Labeled 40-char AWS secret access keys (entropy >= 3.5).",
        priority=90,
        min_entropy=3.5,
    ),
    DetectorRule(
        name="generic_api_key",
        pattern=re.compile(
            # 1. Labeled assignments: api_key=..., "password": "...", etc.
            r"(?<![A-Za-z0-9])(?i:api[_-]?key|secret[_-]?key|access[_-]?token"
            r"|auth[_-]?token|password|passwd|pwd)"
            + _ASSIGN
            + r"(?P<v1>[^\s\"'`,;&<>]{4,})"
            # 2. Bearer tokens.
            r"|(?i:\bbearer)\s+(?P<v2>[A-Za-z0-9._~+/-]{16,}=*)"
            # 3. Well-known token prefixes.
            r"|(?<![A-Za-z0-9_-])(?P<v3>sk-[A-Za-z0-9_-]{20,}|gh[po]_[A-Za-z0-9]{36,}"
            r"|xox[bp]-[A-Za-z0-9-]{10,})"
        ),
        replacement="[REDACTED_API_KEY]",
        description="Labeled API keys/passwords, Bearer tokens, sk-/ghp_/gho_/xoxb-/xoxp- "
        "tokens (entropy >= 3.0).",
        priority=80,
        min_entropy=3.0,
    ),
    DetectorRule(
        name="ssn",
        pattern=re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])"),
        replacement="[REDACTED_SSN]",
        description="US Social Security Numbers (AAA-GG-SSSS) excluding invalid ranges.",
        priority=70,
    ),
    DetectorRule(
        name="credit_card",
        pattern=re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"),
        replacement="[REDACTED_CREDIT_CARD]",
        description="13-19 digit card numbers (spaces/hyphens allowed), Luhn validated.",
        priority=70,
        validator=_credit_card_valid,
    ),
    DetectorRule(
        name="email",
        pattern=re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
            r"\.[A-Za-z]{2,24}(?![A-Za-z0-9-])"
        ),
        replacement="[REDACTED_EMAIL]",
        description="Email addresses.",
        priority=60,
    ),
    DetectorRule(
        name="phone_us",
        pattern=re.compile(
            r"(?<![\w+])(?:\+?1[ .-]?)?(?:\(\d{3}\)[ ]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])"
        ),
        replacement="[REDACTED_PHONE]",
        description="North American phone numbers, e.g. (415) 555-0142, +1 415-555-0142.",
        priority=50,
        validator=_phone_us_valid,
    ),
    DetectorRule(
        name="ipv4",
        pattern=re.compile(rf"(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\.?\d)"),
        replacement="[REDACTED_IPV4]",
        description="Dotted-quad IPv4 addresses (0-255 per octet).",
        priority=40,
    ),
)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class RedactionEngine:
    """Detects and masks PII and credentials in text.

    Extension points for plugins:

    * :meth:`add_rule` to add detectors (e.g. from a policy pack).
    * :meth:`add_pre_redact_hook` to rewrite or drop each match before it is
      applied (e.g. swap ``[REDACTED_EMAIL]`` for a reversible ``[EMAIL_1]``).
    * :meth:`add_post_redact_hook` to observe or extend the final result
      (e.g. append to a hash-chained audit log).

    Subclasses may also override :meth:`pre_redact` / :meth:`post_redact`.
    Hook failures never leak data: a failing pre-hook keeps the default mask,
    a failing post-hook leaves the result unchanged.
    """

    def __init__(self, rules: Iterable[DetectorRule] | None = None) -> None:
        self._rules: dict[str, DetectorRule] = {}
        self._pre_hooks: list[PreRedactHook] = []
        self._post_hooks: list[PostRedactHook] = []
        for rule in DEFAULT_RULES if rules is None else rules:
            self.add_rule(rule)

    # -- rule management ---------------------------------------------------

    @property
    def rules(self) -> tuple[DetectorRule, ...]:
        return tuple(self._rules.values())

    @property
    def rule_names(self) -> list[str]:
        return list(self._rules)

    def add_rule(self, rule: DetectorRule, *, replace_existing: bool = False) -> None:
        if rule.name in self._rules and not replace_existing:
            raise ValueError(f"detector rule {rule.name!r} is already registered")
        self._rules[rule.name] = rule

    def remove_rule(self, name: str) -> None:
        self._rules.pop(name, None)

    # -- hooks -------------------------------------------------------------

    def add_pre_redact_hook(self, hook: PreRedactHook) -> None:
        self._pre_hooks.append(hook)

    def add_post_redact_hook(self, hook: PostRedactHook) -> None:
        self._post_hooks.append(hook)

    def pre_redact(self, match: Match) -> Match | None:
        """Run pre-redact hooks over one match. Return ``None`` to keep the text."""
        current: Match | None = match
        for hook in self._pre_hooks:
            if current is None:
                break
            try:
                current = hook(current)
            except Exception:
                logger.exception("pre_redact hook %r failed; keeping default mask", hook)
        return current

    def post_redact(self, result: dict[str, Any], matches: list[Match]) -> dict[str, Any]:
        """Run post-redact hooks over the final result."""
        for hook in self._post_hooks:
            try:
                updated = hook(result, matches)
            except Exception:
                logger.exception("post_redact hook %r failed; result unchanged", hook)
                continue
            if updated is not None:
                result = updated
        return result

    # -- detection ---------------------------------------------------------

    def _select_rules(self, categories: Iterable[str] | None) -> list[DetectorRule]:
        if categories is None:
            return list(self._rules.values())
        wanted = list(dict.fromkeys(categories))
        unknown = [name for name in wanted if name not in self._rules]
        if unknown:
            raise ValueError(
                f"unknown categories {unknown}; valid categories: {sorted(self._rules)}"
            )
        return [self._rules[name] for name in wanted]

    @staticmethod
    def _secret_span(match: re.Match[str]) -> tuple[int, int]:
        for group, value in match.groupdict().items():
            if value is not None and group.startswith("v") and group[1:].isdigit():
                return match.span(group)
        return match.span()

    def find(self, text: str, categories: Iterable[str] | None = None) -> list[Match]:
        """Return validated, non-overlapping matches ordered by position."""
        candidates: list[Match] = []
        for rule in self._select_rules(categories):
            for raw in rule.pattern.finditer(text):
                start, end = self._secret_span(raw)
                value = text[start:end]
                if not value or not rule.accepts(value):
                    continue
                candidates.append(
                    Match(rule.name, start, end, value, rule.replacement, rule.priority)
                )

        # Resolve overlaps: highest priority first, then longest, then leftmost.
        candidates.sort(key=lambda m: (-m.priority, -m.length, m.start))
        chosen: list[Match] = []
        for cand in candidates:
            if all(cand.end <= kept.start or cand.start >= kept.end for kept in chosen):
                chosen.append(cand)
        chosen.sort(key=lambda m: m.start)
        return chosen

    def redact(self, text: str, categories: list[str] | None = None) -> dict[str, Any]:
        """Mask sensitive spans in ``text``.

        Returns ``{"sanitized_text", "redaction_count", "findings"}`` where each
        finding is ``{"rule", "replacement", "sha256_prefix"}``. Raw values are
        never included.
        """
        applied: list[Match] = []
        for match in self.find(text, categories):
            hooked = self.pre_redact(match)
            if hooked is None:
                continue
            # Hooks may change the replacement, never the span.
            if (hooked.start, hooked.end) != (match.start, match.end):
                logger.warning("pre_redact hook changed span for %s; ignored", match.rule)
                hooked = replace(hooked, start=match.start, end=match.end, value=match.value)
            applied.append(hooked)

        # Apply right-to-left so earlier offsets stay valid.
        sanitized = text
        for match in sorted(applied, key=lambda m: m.start, reverse=True):
            sanitized = sanitized[: match.start] + match.replacement + sanitized[match.end :]

        result: dict[str, Any] = {
            "sanitized_text": sanitized,
            "redaction_count": len(applied),
            "findings": [
                {
                    "rule": m.rule,
                    "replacement": m.replacement,
                    "sha256_prefix": _sha256_prefix(m.value),
                }
                for m in applied
            ],
        }
        return self.post_redact(result, applied)
