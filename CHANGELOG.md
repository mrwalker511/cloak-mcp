# Changelog

All notable changes to `cloak-mcp` are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

First public release.

### Added

- `cloak_text`, `triage_log_chunk` and `list_detectors` MCP tools over stdio.
- Nine detectors: PEM private keys, AWS access and secret keys, labeled API keys and tokens,
  US SSNs, credit cards (Luhn), emails, North American phone numbers and IPv4 addresses.
- `cloak_mcp.plugins` entry point group for extensions such as cloak-mcp-pro, with fault
  isolated loading and fail-closed redaction hooks.
- Docker image `ghcr.io/mrwalker511/cloak-mcp`, built to run with `--network none` as a
  non-root user.
- MCP registry entry `io.github.mrwalker511/cloak-mcp` (`server.json`).

### Fixed

- A plugin tier that registers no tools (for example, Pro without a valid license) is no
  longer reported as the active edition.
