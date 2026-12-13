"""cloak-mcp: zero-egress PII redaction and log triage for MCP hosts."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cloak-mcp")
except PackageNotFoundError:  # running from a source checkout without install
    __version__ = "0.1.0"

__all__ = ["__version__"]
