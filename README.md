<!-- mcp-name: io.github.mrwalker511/cloak-mcp -->

# cloak-mcp

**Zero-egress PII and secret redaction plus log triage, as a local MCP server.**

Your agent is about to read a 5,000-line production log full of customer emails, card numbers,
and a leaked AWS key. `cloak-mcp` sits in front of that log: it keeps only the lines that matter,
masks every secret and identifier it can detect, and hands the agent a clean excerpt. Everything
runs on your machine. Nothing is sent anywhere.

[![CI](https://github.com/mrwalker511/cloak-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/mrwalker511/cloak-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/cloak-mcp.svg)](https://pypi.org/project/cloak-mcp/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/mrwalker511/cloak-mcp/blob/main/LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

---

## Why zero-egress matters

Most redaction services ask you to send the sensitive data to *them* so they can tell you it was
sensitive. `cloak-mcp` takes the opposite approach:

- **Local only.** It runs as a stdio subprocess of your MCP host (Claude Desktop, Claude Code,
  Cursor, and others). It opens no sockets and calls no APIs.
- **No models, no downloads.** Detection uses compiled regular expressions plus checksum and
  entropy guards (Luhn for cards, SSA rules for SSNs, Shannon entropy for keys). The only runtime
  dependencies are `fastmcp` and `pydantic`.
- **Enforceable.** Run it in Docker with `--network none` and the kernel guarantees it cannot
  phone home, even if a dependency tried to.
- **No raw values in metadata.** Findings report the rule, the replacement token, and a 12 hex
  character SHA-256 prefix (useful to tell "same value seen twice" apart from "two different
  values"). The original value never leaves the engine.

## Quick start

### With `uvx` (recommended)

```json
{
  "mcpServers": {
    "cloak": {
      "command": "uvx",
      "args": ["cloak-mcp"]
    }
  }
}
```

For Claude Code:

```bash
claude mcp add cloak -- uvx cloak-mcp
```

### With Docker (network fully disabled)

```json
{
  "mcpServers": {
    "cloak": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm", "--network", "none",
        "ghcr.io/mrwalker511/cloak-mcp:latest"
      ]
    }
  }
}
```

The image runs as an unprivileged `mcpuser`. `-i` is required because MCP speaks over stdin and
stdout. Pin a version tag such as `ghcr.io/mrwalker511/cloak-mcp:0.1.0` instead of `latest` if
you want upgrades to be deliberate. To build the image yourself, run `docker build -t cloak-mcp .`
in a checkout and use `cloak-mcp` as the image name.

### From source

```bash
git clone https://github.com/mrwalker511/cloak-mcp && cd cloak-mcp
uv venv && uv pip install -e ".[dev]"
.venv/bin/cloak-mcp            # serves MCP over stdio
.venv/bin/pytest -v            # run the test suite
```

## Before and after

Raw log handed to `triage_log_chunk`:

```text
2024-05-01T12:00:01Z INFO  worker started pid=4121
2024-05-01T12:00:02Z INFO  login ok user=jane.doe@acme-corp.com from 203.0.113.42
2024-05-01T12:00:02Z DEBUG cache warm in 41ms
2024-05-01T12:00:03Z ERROR payment failed for card 4111 1111 1111 1111 (declined)
Traceback (most recent call last):
  File "billing.py", line 88, in charge
    client = Stripe(api_key="Zq8vLmX2pR7sT1wB9nK4cD")
2024-05-01T12:00:04Z INFO  retry scheduled
2024-05-01T12:00:09Z INFO  heartbeat
2024-05-01T12:00:14Z INFO  heartbeat
2024-05-01T12:00:19Z INFO  heartbeat
```

What the agent sees:

```text
2024-05-01T12:00:02Z INFO  login ok user=[REDACTED_EMAIL] from [REDACTED_IPV4]
2024-05-01T12:00:02Z DEBUG cache warm in 41ms
2024-05-01T12:00:03Z ERROR payment failed for card [REDACTED_CREDIT_CARD] (declined)
Traceback (most recent call last):
  File "billing.py", line 88, in charge
    client = Stripe(api_key="[REDACTED_API_KEY]")
2024-05-01T12:00:04Z INFO  retry scheduled
```

Along with metadata like:

```json
{
  "total_lines": 11,
  "matched_lines": 2,
  "returned_lines": 7,
  "truncated": false,
  "redaction_count": 4,
  "findings": [
    {"rule": "email", "replacement": "[REDACTED_EMAIL]", "sha256_prefix": "110afc980f70"},
    "..."
  ]
}
```

## Tool reference

### `cloak_text`

Scrub PII and credentials from any text or JSON string.

| Parameter    | Type                | Default | Description                                          |
|--------------|---------------------|---------|------------------------------------------------------|
| `text`       | `string`            |         | Text or JSON to sanitize.                            |
| `categories` | `list[str] \| null` | `null`  | Only apply these detectors (names from `list_detectors`). |

Returns `{"sanitized_text", "redaction_count", "findings": [{"rule", "replacement", "sha256_prefix"}]}`.

### `triage_log_chunk`

Cut a noisy log down to the lines that matter, then redact them.

| Parameter     | Type     | Default | Description                                                          |
|---------------|----------|---------|----------------------------------------------------------------------|
| `log_text`    | `string` |         | Raw multi-line log, stack trace, or console output.                  |
| `max_lines`   | `int`    | `120`   | Cap on returned lines (1 to 5000).                                   |
| `only_errors` | `bool`   | `true`  | Keep only lines matching `error`, `exception`, `traceback`, `fatal`, `critical`, `warn`, `panic`, or `failed` (case-insensitive), plus 2 lines before and 3 lines after each. When `false`, keep the first `max_lines` lines. |

Non-contiguous windows are separated by a `--` line. The **whole chunk is redacted before lines
are selected**, so a multi-line secret such as a PEM key is masked even if a context window would
only have caught its tail. Returns the sanitized excerpt plus `total_lines`, `matched_lines`,
`returned_lines`, `truncated`, `redaction_count`, and `findings`.

### `list_detectors`

Returns the active edition (`core`, or the name of a loaded plugin tier), every enabled detector
with its description and replacement token, and a short note on Pro capabilities.

## Detectors

| Rule                | Catches                                                             | False-positive guards                                       |
|---------------------|---------------------------------------------------------------------|-------------------------------------------------------------|
| `private_key_block` | PEM RSA / EC / DSA / OPENSSH / PGP private keys                     | Truncated blocks are masked to end of input (fails closed)  |
| `aws_access_key`    | `AKIA`, `ASIA`, `AROA`, `AIDA` + 16 uppercase alphanumerics         | Must not be embedded in a longer token                      |
| `aws_secret_key`    | Labeled 40-char AWS secret keys                                     | Shannon entropy >= 3.5                                      |
| `generic_api_key`   | `api_key`, `apikey`, `secret_key`, `access_token`, `auth_token`, `password`, `passwd`, `pwd` assignments; `Bearer` tokens; `sk-`, `ghp_`, `gho_`, `xoxb-`, `xoxp-` tokens | Shannon entropy >= 3.0 (so `password=123456` is left alone) |
| `ssn`               | US SSNs `AAA-GG-SSSS`                                               | Rejects area `000`, `666`, `900-999`; group `00`; serial `0000` |
| `credit_card`       | 13 to 19 digits, optional spaces or hyphens                         | Strict Luhn, rejects repeated-digit runs and mixed separators |
| `email`             | Email addresses                                                     |                                                             |
| `phone_us`          | North American numbers: `(415) 555-0142`, `+1 415.555.0142`         | Valid NANP area and exchange codes; separators required     |
| `ipv4`              | Dotted-quad addresses                                               | Each octet 0 to 255; ignores `v1.2.3.4` and `1.2.3.4.5`     |

When matches overlap, the higher-priority rule wins (then the longer match), and replacements are
applied right to left so offsets never shift.

**Known limits.** This is pattern-based detection, not NER. It does not find personal names,
street addresses, or free-form secrets without a recognizable label or prefix. Because of the
entropy guard, very short or repetitive labeled passwords (fewer than about 8 distinct characters)
are deliberately not masked. Treat `cloak-mcp` as a strong safety net, not a compliance
certification.

## Free Core vs. Pro Edition

| Capability                                                         | Core (this repo, Apache-2.0) | Pro |
|--------------------------------------------------------------------|:----------------------------:|:---:|
| 9 high-precision detectors (keys, cards, SSNs, emails, phones, IPs) | Yes                         | Yes |
| `cloak_text`, `triage_log_chunk`, `list_detectors`                 | Yes                          | Yes |
| One-way deterministic masking (`[REDACTED_EMAIL]`)                 | Yes                          | Yes |
| Runs 100% locally, works with `--network none`                     | Yes                          | Yes |
| Reversible tokenization vault (`[EMAIL_1]`) with `uncloak_text`    |                              | Yes |
| HIPAA / PCI-DSS / GDPR YAML policy packs                           |                              | Yes |
| Tamper-evident, hash-chained JSONL audit log                       |                              | Yes |
| Priority support                                                   |                              | Yes |

Get Pro at **[polar.sh/mrwalker511/cloak-mcp-pro](https://polar.sh/mrwalker511/cloak-mcp-pro)**.
Installing it next to `cloak-mcp` is all it takes: the core server discovers it automatically.

## Writing a plugin

The core exposes one extension point: the `cloak_mcp.plugins` entry point group. Pro uses it,
and so can you.

```toml
# your-plugin/pyproject.toml
[project.entry-points."cloak_mcp.plugins"]
acme = "acme_cloak.plugin:AcmePlugin"
```

```python
# acme_cloak/plugin.py
import re
from dataclasses import replace

from cloak_mcp.engine import DetectorRule, Match


class AcmePlugin:
    tier_name = "acme"

    def register_tools(self, mcp, engine) -> list[str]:
        # 1. Add a detector.
        engine.add_rule(DetectorRule(
            name="acme_employee_id",
            pattern=re.compile(r"\bEMP-\d{6}\b"),
            replacement="[REDACTED_EMPLOYEE_ID]",
            description="ACME employee IDs.",
        ))

        # 2. Intercept matches before they are applied (rewrite or allowlist).
        def allow_internal(match: Match) -> Match | None:
            return None if match.value.endswith("@acme.example") else match
        engine.add_pre_redact_hook(allow_internal)

        # 3. Observe final results (audit logging, metrics).
        engine.add_post_redact_hook(lambda result, matches: result)

        # 4. Register extra MCP tools.
        @mcp.tool()
        def acme_policy() -> str:
            """Describe the ACME redaction policy."""
            return "Employee IDs and customer emails are masked."

        return ["acme_policy"]
```

Plugin loading is fault isolated. A plugin that fails to import, does not match the `CloakPlugin`
protocol, targets a different plugin API version, or raises during `register_tools` is logged to
stderr and skipped; the core server keeps running. Set `CLOAK_MCP_DISABLE_PLUGINS=1` to start
without any plugins.

A plugin whose `register_tools` returns no tool names, such as a paid tier that found no valid
license, is treated as inactive: its tier is not reported as the edition.

Hooks fail closed as well: if a `pre_redact` hook raises, the default mask is applied; if a
`post_redact` hook raises, the result is returned unchanged.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
.venv/bin/pytest -v
.venv/bin/ruff check src tests scripts
```

To check an installed server end to end over stdio (the same check CI runs against the wheel and
the Docker image):

```bash
python scripts/smoke_test.py -- .venv/bin/cloak-mcp
python scripts/smoke_test.py -- docker run -i --rm --network none cloak-mcp
```

Releases are cut by pushing a version tag; see [RELEASING.md](https://github.com/mrwalker511/cloak-mcp/blob/main/RELEASING.md).

Test fixtures that look like real tokens are assembled at runtime so secret scanners do not flag
the repository.

## License

Apache License 2.0. See [LICENSE](https://github.com/mrwalker511/cloak-mcp/blob/main/LICENSE).
