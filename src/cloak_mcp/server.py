"""cloak-mcp FastMCP server.

Runs entirely on the local machine over stdio. The server never opens a
network connection: detection is regex and checksum based, and FastMCP's
banner (which performs a PyPI update check) is disabled.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
from typing import Annotated, Any

import fastmcp
from fastmcp import FastMCP
from pydantic import Field

from cloak_mcp import __version__
from cloak_mcp.engine import RedactionEngine
from cloak_mcp.plugin_api import load_plugins

logger = logging.getLogger("cloak_mcp")

# Hard ceiling so a runaway paste cannot pin the CPU on regex scanning.
MAX_INPUT_CHARS = 2_000_000

TRIAGE_PATTERN = re.compile(
    r"error|exception|traceback|fatal|critical|warn|panic|failed", re.IGNORECASE
)
CONTEXT_BEFORE = 2
CONTEXT_AFTER = 3
GAP_MARKER = "--"

PRO_NOTE = (
    "cloak-mcp-pro adds: a reversible tokenization vault ([EMAIL_1] style tokens, "
    "restored locally via the uncloak_text tool), HIPAA / PCI-DSS / GDPR YAML policy "
    "packs, and tamper-evident hash-chained JSONL audit logs."
)

INSTRUCTIONS = """\
cloak-mcp is a local, zero-egress PII and secret redaction server.

Before you read, summarize, quote, or reason about raw logs, stack traces, \
customer payloads, database rows, support tickets, or config files, pass them \
through this server first:
- Use `triage_log_chunk` for raw or multi-line logs: it keeps only error/warning \
lines with surrounding context and redacts them.
- Use `cloak_text` for any other text or JSON that may contain emails, phone \
numbers, SSNs, card numbers, IP addresses, API keys, passwords, or private keys.
Work only from the sanitized output. Placeholders like [REDACTED_EMAIL] mark \
removed values; do not try to guess or reconstruct them.
Call `list_detectors` to see which categories are enabled.
"""

_engine = RedactionEngine()
mcp = FastMCP(name="cloak-mcp", instructions=INSTRUCTIONS, version=__version__)


def _check_size(text: str) -> None:
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(
            f"input is {len(text):,} characters; the limit is {MAX_INPUT_CHARS:,}. "
            "Split it into smaller chunks."
        )


@mcp.tool()
def cloak_text(
    text: Annotated[
        str,
        Field(description="Raw text or a JSON string that may contain PII or credentials."),
    ],
    categories: Annotated[
        list[str] | None,
        Field(
            description="Optional subset of detector rule names to apply "
            "(see list_detectors). Omit to apply every enabled detector."
        ),
    ] = None,
) -> dict[str, Any]:
    """Scrub PII and credentials from text or JSON strings.

    Returns the sanitized text, a redaction count, and per-finding metadata
    (rule, replacement token, SHA-256 prefix). Raw values are never returned.
    """
    _check_size(text)
    return _engine.redact(text, categories)


@mcp.tool()
def triage_log_chunk(
    log_text: Annotated[
        str,
        Field(description="Raw multi-line log output, stack traces, or console dumps."),
    ],
    max_lines: Annotated[
        int,
        Field(ge=1, le=5000, description="Maximum number of log lines to return."),
    ] = 120,
    only_errors: Annotated[
        bool,
        Field(
            description="If true, keep only lines mentioning error/exception/traceback/"
            "fatal/critical/warn/panic/failed, with 2 lines before and 3 after each. "
            "If false, keep the first max_lines lines."
        ),
    ] = True,
) -> dict[str, Any]:
    """Filter a log chunk down to the interesting lines and redact them.

    The full chunk is redacted before lines are selected, so a secret that
    spans lines (such as a PEM key block) is masked even when only part of it
    would fall inside a context window. Non-contiguous windows are separated
    by a ``--`` line.
    """
    _check_size(log_text)
    redaction = _engine.redact(log_text)
    lines = redaction["sanitized_text"].splitlines()
    total = len(lines)

    if only_errors:
        hits = [i for i, line in enumerate(lines) if TRIAGE_PATTERN.search(line)]
        keep: set[int] = set()
        for i in hits:
            keep.update(range(max(0, i - CONTEXT_BEFORE), min(total, i + CONTEXT_AFTER + 1)))
        selected = sorted(keep)
    else:
        hits = []
        selected = list(range(total))

    truncated = len(selected) > max_lines
    selected = selected[:max_lines]

    out: list[str] = []
    previous: int | None = None
    for i in selected:
        if previous is not None and i != previous + 1:
            out.append(GAP_MARKER)
        out.append(lines[i])
        previous = i

    return {
        "sanitized_text": "\n".join(out),
        "total_lines": total,
        "matched_lines": len(hits),
        "returned_lines": len(selected),
        "truncated": truncated,
        "redaction_count": redaction["redaction_count"],
        "findings": redaction["findings"],
    }


@mcp.tool()
def list_detectors() -> dict[str, Any]:
    """List the active edition and the enabled detector rules."""
    return {
        "edition": ", ".join(LOADED_PLUGINS) if LOADED_PLUGINS else "core",
        "version": __version__,
        "plugins": list(LOADED_PLUGINS),
        "detectors": [
            {"name": r.name, "description": r.description, "replacement": r.replacement}
            for r in _engine.rules
        ],
        "pro_note": PRO_NOTE,
    }


# Plugins (e.g. cloak-mcp-pro) attach their tools and engine hooks at import
# time, before main() starts serving.
LOADED_PLUGINS: list[str] = load_plugins(mcp, _engine)


def main(argv: list[str] | None = None) -> None:
    """Console entry point: serve over stdio."""
    parser = argparse.ArgumentParser(
        prog="cloak-mcp", description="Zero-egress PII redaction and log-triage MCP server."
    )
    parser.add_argument("--version", action="version", version=f"cloak-mcp {__version__}")
    parser.parse_args(argv)

    # stdout carries the MCP protocol; all diagnostics go to stderr.
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s"
    )
    # The banner's update check is the only network call FastMCP makes; disable both.
    fastmcp.settings.check_for_updates = "off"
    mcp.run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main()
