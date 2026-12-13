"""Release consistency checks.

The version string lives in pyproject.toml, server.json (twice) and the
source-checkout fallback in cloak_mcp/__init__.py. These tests fail the build
when they drift apart, so a release never ships a PyPI version that the MCP
registry entry or ``cloak-mcp --version`` disagrees with.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _server_json() -> dict:
    return json.loads((ROOT / "server.json").read_text(encoding="utf-8"))


def test_server_json_versions_match_pyproject() -> None:
    version = _pyproject()["project"]["version"]
    server = _server_json()
    assert server["version"] == version
    assert [p["version"] for p in server["packages"]] == [version] * len(server["packages"])


def test_source_fallback_version_matches_pyproject() -> None:
    version = _pyproject()["project"]["version"]
    init = (ROOT / "src" / "cloak_mcp" / "__init__.py").read_text(encoding="utf-8")
    fallback = re.search(r'__version__ = "([^"]+)"', init)
    assert fallback is not None
    assert fallback.group(1) == version


def test_server_json_points_at_this_pypi_package() -> None:
    project = _pyproject()["project"]
    pypi = [p for p in _server_json()["packages"] if p["registryType"] == "pypi"]
    assert [p["identifier"] for p in pypi] == [project["name"]]


def test_readme_carries_mcp_registry_name() -> None:
    # The MCP registry proves PyPI ownership by finding this marker in the
    # package description, which is the README.
    name = _server_json()["name"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"mcp-name: {name}" in readme


def test_dockerfile_label_matches_mcp_registry_name() -> None:
    # The MCP registry checks this label when an OCI image is listed.
    name = _server_json()["name"]
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f'io.modelcontextprotocol.server.name="{name}"' in dockerfile
