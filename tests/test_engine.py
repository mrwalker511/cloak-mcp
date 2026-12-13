"""Tests for the core redaction engine.

Token-shaped fixtures are assembled at runtime so that repository secret
scanners do not flag this file.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import replace

import pytest

from cloak_mcp.engine import (
    DEFAULT_RULES,
    DetectorRule,
    Match,
    RedactionEngine,
    luhn_valid,
    shannon_entropy,
)

AWS_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
SLACK_TOKEN = "xoxb-" + "1234567890-AbCdEfGhIjKlMn"
OPENAI_STYLE = "sk-" + "proj-AbCdEf123456GhIjKl7890"
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
    "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.fixture
def engine() -> RedactionEngine:
    return RedactionEngine()


def rules_of(result: dict) -> list[str]:
    return [f["rule"] for f in result["findings"]]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def test_shannon_entropy_basics() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy("123456") < 3.0


@pytest.mark.parametrize(
    "number", ["4111111111111111", "5555555555554444", "378282246310005", "6011111111111117"]
)
def test_luhn_accepts_test_cards(number: str) -> None:
    assert luhn_valid(number)


@pytest.mark.parametrize("number", ["4111111111111112", "1234567812345678", ""])
def test_luhn_rejects_invalid(number: str) -> None:
    assert not luhn_valid(number)


def test_default_rule_set_is_the_nine_core_detectors() -> None:
    assert [r.name for r in DEFAULT_RULES] == [
        "private_key_block",
        "aws_access_key",
        "aws_secret_key",
        "generic_api_key",
        "ssn",
        "credit_card",
        "email",
        "phone_us",
        "ipv4",
    ]


# ---------------------------------------------------------------------------
# One test per detector category
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["RSA ", "EC ", "OPENSSH ", ""])
def test_private_key_block(engine: RedactionEngine, kind: str) -> None:
    pem = PEM.replace("RSA ", kind)
    result = engine.redact(f"key:\n{pem}\nnext line")
    assert result["sanitized_text"] == "key:\n[REDACTED_PRIVATE_KEY]\nnext line"
    assert rules_of(result) == ["private_key_block"]


def test_pgp_private_key_block(engine: RedactionEngine) -> None:
    pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----"
    assert engine.redact(pgp)["sanitized_text"] == "[REDACTED_PRIVATE_KEY]"


def test_truncated_private_key_block_fails_closed(engine: RedactionEngine) -> None:
    clipped = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n(log truncated)"
    assert engine.redact(clipped)["sanitized_text"] == "[REDACTED_PRIVATE_KEY]"


@pytest.mark.parametrize("prefix", ["AKIA", "ASIA", "AROA", "AIDA"])
def test_aws_access_key(engine: RedactionEngine, prefix: str) -> None:
    key = prefix + AWS_ACCESS_KEY[4:]
    result = engine.redact(f"using key {key} for upload")
    assert result["sanitized_text"] == "using key [REDACTED_AWS_KEY] for upload"
    assert rules_of(result) == ["aws_access_key"]


def test_aws_access_key_guards(engine: RedactionEngine) -> None:
    # Wrong prefix, too short, and embedded in a longer token.
    text = "AKZA" + AWS_ACCESS_KEY[4:] + " AKIA123 X" + AWS_ACCESS_KEY + "Z"
    assert engine.redact(text)["redaction_count"] == 0


@pytest.mark.parametrize(
    "template",
    [
        "aws_secret_access_key={s}",
        'AWS_SECRET_ACCESS_KEY="{s}"',
        '{{"aws_secret_access_key": "{s}"}}',
        "secret_access_key: {s}",
    ],
)
def test_aws_secret_key(engine: RedactionEngine, template: str) -> None:
    result = engine.redact(template.format(s=AWS_SECRET))
    assert AWS_SECRET not in result["sanitized_text"]
    assert "[REDACTED_AWS_SECRET]" in result["sanitized_text"]
    assert rules_of(result) == ["aws_secret_key"]


def test_aws_secret_key_entropy_guard(engine: RedactionEngine) -> None:
    low = "A" * 20 + "B" * 20
    assert engine.redact(f"aws_secret_access_key={low}")["redaction_count"] == 0


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("api_key=Zx81mQpL0vRt7", "Zx81mQpL0vRt7"),
        ('{"apikey": "Q7f9LmX2pR8sT1vB"}', "Q7f9LmX2pR8sT1vB"),
        ("secret_key: N4b8Vq2Lr6Tm0Yx", "N4b8Vq2Lr6Tm0Yx"),
        ("ACCESS_TOKEN=a1B2c3D4e5F6g7H8", "a1B2c3D4e5F6g7H8"),
        ("auth-token = kP9wQ3zR7tY1uI5o", "kP9wQ3zR7tY1uI5o"),
        ("db_password=Xk9#mQ2$vL7p", "Xk9#mQ2$vL7p"),
        ("passwd='Tr0ub4dor!3xyz'", "Tr0ub4dor!3xyz"),
        ("https://api.example.com/v1?api_key=Q7f9LmX2pR8s&user=7", "Q7f9LmX2pR8s"),
        ("pwd: H7j2K9m4N1p6", "H7j2K9m4N1p6"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln", None),
        (f"token {GITHUB_TOKEN} leaked", GITHUB_TOKEN),
        (f"token {'gho_' + GITHUB_TOKEN[4:]} leaked", "gho_" + GITHUB_TOKEN[4:]),
        (f"slack {SLACK_TOKEN}", SLACK_TOKEN),
        (f"slack {'xoxp-' + SLACK_TOKEN[5:]}", "xoxp-" + SLACK_TOKEN[5:]),
        (f"OPENAI_KEY {OPENAI_STYLE}", OPENAI_STYLE),
    ],
)
def test_generic_api_key(engine: RedactionEngine, text: str, secret: str | None) -> None:
    result = engine.redact(text)
    assert "[REDACTED_API_KEY]" in result["sanitized_text"]
    assert rules_of(result) == ["generic_api_key"]
    if secret:
        assert secret not in result["sanitized_text"]


def test_generic_api_key_keeps_label(engine: RedactionEngine) -> None:
    result = engine.redact("password=Xk9#mQ2$vL7p")
    assert result["sanitized_text"] == "password=[REDACTED_API_KEY]"


@pytest.mark.parametrize(
    "text",
    [
        "password=123456",
        "password=password",
        "api_key=aaaaaaaaaaaa",
        "pwd=abcabcabc",
        "Authorization: Bearer aaaaaaaaaaaaaaaaaaaa",
        "password_hash_algorithm=bcrypt",
    ],
)
def test_generic_api_key_ignores_low_entropy_dummies(engine: RedactionEngine, text: str) -> None:
    result = engine.redact(text)
    assert result["redaction_count"] == 0
    assert result["sanitized_text"] == text


def test_ssn(engine: RedactionEngine) -> None:
    result = engine.redact("SSN on file: 123-45-6789.")
    assert result["sanitized_text"] == "SSN on file: [REDACTED_SSN]."
    assert rules_of(result) == ["ssn"]


@pytest.mark.parametrize(
    "invalid",
    ["000-12-3456", "666-12-3456", "900-12-3456", "999-12-3456", "123-00-4567", "123-45-0000"],
)
def test_ssn_rejects_invalid_ranges(engine: RedactionEngine, invalid: str) -> None:
    assert engine.redact(f"id {invalid}", ["ssn"])["redaction_count"] == 0


@pytest.mark.parametrize(
    "card",
    [
        "4111111111111111",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "5555555555554444",
        "378282246310005",
        "6011111111111117",
    ],
)
def test_credit_card_valid_test_numbers(engine: RedactionEngine, card: str) -> None:
    result = engine.redact(f"charged card {card} today")
    assert result["sanitized_text"] == "charged card [REDACTED_CREDIT_CARD] today"
    assert rules_of(result) == ["credit_card"]


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111112",  # Luhn failure
        "1234567812345678",  # Luhn failure
        "0000000000000000",  # passes Luhn, rejected by repeated-digit guard
        "4111-1111 1111-1111",  # mixed separators
        "123456789012",  # too short
    ],
)
def test_credit_card_rejects_non_cards(engine: RedactionEngine, number: str) -> None:
    assert engine.redact(f"order id {number}", ["credit_card"])["redaction_count"] == 0


@pytest.mark.parametrize(
    "email", ["jane.doe@example.com", "ops+alerts@mail.example.co.uk", "A_B-9@sub.dom.io"]
)
def test_email(engine: RedactionEngine, email: str) -> None:
    result = engine.redact(f"<{email}> wrote")
    assert result["sanitized_text"] == "<[REDACTED_EMAIL]> wrote"
    assert rules_of(result) == ["email"]


@pytest.mark.parametrize(
    "phone",
    ["(415) 555-0142", "415-555-0142", "415.555.0142", "+1 415-555-0142", "1-415-555-0142"],
)
def test_phone_us(engine: RedactionEngine, phone: str) -> None:
    result = engine.redact(f"call {phone} now")
    assert result["sanitized_text"] == "call [REDACTED_PHONE] now"
    assert rules_of(result) == ["phone_us"]


@pytest.mark.parametrize("not_phone", ["015-555-0142", "415-155-0142", "2024-01-15 10:30"])
def test_phone_us_guards(engine: RedactionEngine, not_phone: str) -> None:
    assert engine.redact(not_phone, ["phone_us"])["redaction_count"] == 0


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.255", "255.255.255.255", "0.0.0.0"])
def test_ipv4(engine: RedactionEngine, ip: str) -> None:
    result = engine.redact(f"connect from {ip}.")
    assert result["sanitized_text"] == "connect from [REDACTED_IPV4]."
    assert rules_of(result) == ["ipv4"]


@pytest.mark.parametrize("not_ip", ["256.1.1.1", "1.2.3", "v1.2.3.4", "1.2.3.4.5", "01.2.3.4"])
def test_ipv4_guards(engine: RedactionEngine, not_ip: str) -> None:
    assert engine.redact(not_ip, ["ipv4"])["redaction_count"] == 0


def test_benign_log_line_untouched(engine: RedactionEngine) -> None:
    line = "2024-01-15T10:30:00.123Z INFO pid=12345 port=8080 python=3.11.4 took 1234ms"
    assert engine.redact(line) == {"sanitized_text": line, "redaction_count": 0, "findings": []}


# ---------------------------------------------------------------------------
# Overlaps, offsets, metadata
# ---------------------------------------------------------------------------


def test_overlap_prefers_higher_priority(engine: RedactionEngine) -> None:
    # The labeled password value is itself an email: one redaction, not two.
    result = engine.redact("password=j.doe+x7@example.com")
    assert result["sanitized_text"] == "password=[REDACTED_API_KEY]"
    assert rules_of(result) == ["generic_api_key"]


def test_overlap_private_key_swallows_inner_matches(engine: RedactionEngine) -> None:
    pem = PEM.replace("MIIEow", "admin@example.com 10.0.0.1 MIIEow")
    result = engine.redact(pem)
    assert result["sanitized_text"] == "[REDACTED_PRIVATE_KEY]"
    assert rules_of(result) == ["private_key_block"]


def test_overlap_prefers_longer_match_at_equal_priority() -> None:
    short = DetectorRule("short", re.compile(r"abc"), "[S]", "short", priority=10)
    long_ = DetectorRule("long", re.compile(r"abcdef"), "[L]", "long", priority=10)
    result = RedactionEngine([short, long_]).redact("xx abcdef yy")
    assert result["sanitized_text"] == "xx [L] yy"


def test_many_adjacent_replacements_keep_offsets(engine: RedactionEngine) -> None:
    text = (
        f"a@b.io,10.0.0.1,123-45-6789,4111111111111111,(415) 555-0142,{AWS_ACCESS_KEY},"
        f"password=Xk9#mQ2$vL7p end"
    )
    result = engine.redact(text)
    assert result["sanitized_text"] == (
        "[REDACTED_EMAIL],[REDACTED_IPV4],[REDACTED_SSN],[REDACTED_CREDIT_CARD],"
        "[REDACTED_PHONE],[REDACTED_AWS_KEY],password=[REDACTED_API_KEY] end"
    )
    assert result["redaction_count"] == 7
    # Findings are reported in document order.
    assert rules_of(result) == [
        "email",
        "ipv4",
        "ssn",
        "credit_card",
        "phone_us",
        "aws_access_key",
        "generic_api_key",
    ]


def test_findings_contain_no_raw_pii(engine: RedactionEngine) -> None:
    email = "jane.doe@example.com"
    result = engine.redact(f"user {email} signed up")
    (finding,) = result["findings"]
    assert set(finding) == {"rule", "replacement", "sha256_prefix"}
    assert finding["replacement"] == "[REDACTED_EMAIL]"
    assert finding["sha256_prefix"] == hashlib.sha256(email.encode()).hexdigest()[:12]
    assert re.fullmatch(r"[0-9a-f]{12}", finding["sha256_prefix"])
    assert email not in repr(result)


def test_masking_is_deterministic(engine: RedactionEngine) -> None:
    text = "jane@example.com and jane@example.com"
    a, b = engine.redact(text), engine.redact(text)
    assert a == b
    assert a["findings"][0]["sha256_prefix"] == a["findings"][1]["sha256_prefix"]


def test_categories_filter(engine: RedactionEngine) -> None:
    text = "jane@example.com from 10.0.0.1"
    result = engine.redact(text, ["ipv4"])
    assert result["sanitized_text"] == "jane@example.com from [REDACTED_IPV4]"


def test_unknown_category_raises(engine: RedactionEngine) -> None:
    with pytest.raises(ValueError, match="unknown categories"):
        engine.redact("x", ["nope"])


# ---------------------------------------------------------------------------
# Extension hooks
# ---------------------------------------------------------------------------


def test_pre_redact_hook_can_vault_tokens(engine: RedactionEngine) -> None:
    vault: dict[str, str] = {}

    def tokenize(match: Match) -> Match:
        token = f"[{match.rule.upper()}_{len(vault) + 1}]"
        vault[token] = match.value
        return replace(match, replacement=token)

    engine.add_pre_redact_hook(tokenize)
    result = engine.redact("a@x.io then b@y.io")
    assert result["sanitized_text"] == "[EMAIL_1] then [EMAIL_2]"
    assert vault == {"[EMAIL_1]": "a@x.io", "[EMAIL_2]": "b@y.io"}
    assert [f["replacement"] for f in result["findings"]] == ["[EMAIL_1]", "[EMAIL_2]"]


def test_pre_redact_hook_can_allowlist(engine: RedactionEngine) -> None:
    engine.add_pre_redact_hook(lambda m: None if m.value.endswith("@ourcorp.com") else m)
    result = engine.redact("bot@ourcorp.com cc jane@example.com")
    assert result["sanitized_text"] == "bot@ourcorp.com cc [REDACTED_EMAIL]"


def test_failing_pre_hook_fails_closed(engine: RedactionEngine) -> None:
    def broken(match: Match) -> Match:
        raise RuntimeError("boom")

    engine.add_pre_redact_hook(broken)
    assert engine.redact("jane@example.com")["sanitized_text"] == "[REDACTED_EMAIL]"


def test_pre_hook_cannot_move_span(engine: RedactionEngine) -> None:
    engine.add_pre_redact_hook(lambda m: replace(m, start=0, end=0))
    assert engine.redact("hi jane@example.com")["sanitized_text"] == "hi [REDACTED_EMAIL]"


def test_post_redact_hook_sees_matches_and_can_extend(engine: RedactionEngine) -> None:
    audit: list[tuple[str, str]] = []

    def record(result: dict, matches: list[Match]) -> dict:
        audit.extend((m.rule, m.value) for m in matches)
        return {**result, "audit_id": "abc"}

    def broken(result: dict, matches: list[Match]) -> dict:
        raise RuntimeError("boom")

    engine.add_post_redact_hook(record)
    engine.add_post_redact_hook(broken)
    result = engine.redact("10.1.2.3")
    assert audit == [("ipv4", "10.1.2.3")]
    assert result["audit_id"] == "abc"
    assert result["sanitized_text"] == "[REDACTED_IPV4]"


def test_add_rule_and_duplicate_guard(engine: RedactionEngine) -> None:
    mrn = DetectorRule("mrn", re.compile(r"\bMRN-\d{6}\b"), "[REDACTED_MRN]", "Medical record")
    engine.add_rule(mrn)
    assert engine.redact("patient MRN-123456")["sanitized_text"] == "patient [REDACTED_MRN]"
    with pytest.raises(ValueError, match="already registered"):
        engine.add_rule(mrn)
    engine.add_rule(replace(mrn, replacement="[MRN]"), replace_existing=True)
    assert engine.redact("MRN-123456")["sanitized_text"] == "[MRN]"
