"""Open-core plugin interface.

A commercial or third-party package extends cloak-mcp by exposing an entry
point in the ``cloak_mcp.plugins`` group::

    # cloak-mcp-pro/pyproject.toml
    [project.entry-points."cloak_mcp.plugins"]
    pro = "cloak_mcp_pro.plugin:ProPlugin"

The entry point may resolve to a plugin class (instantiated with no
arguments), a zero-argument factory, or a ready-made plugin instance. The
plugin receives the live :class:`~fastmcp.FastMCP` server and the shared
:class:`~cloak_mcp.engine.RedactionEngine`, so it can register extra tools and
attach ``pre_redact`` / ``post_redact`` hooks or new detector rules.

Loading is fault isolated: a broken plugin is logged and skipped, and the core
server keeps running.
"""

from __future__ import annotations

import logging
import os
from importlib.metadata import EntryPoint, entry_points
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from cloak_mcp.engine import RedactionEngine

__all__ = [
    "DISABLE_ENV_VAR",
    "ENTRY_POINT_GROUP",
    "PLUGIN_API_VERSION",
    "CloakPlugin",
    "load_plugins",
]

logger = logging.getLogger("cloak_mcp.plugins")

ENTRY_POINT_GROUP = "cloak_mcp.plugins"
PLUGIN_API_VERSION = 1
DISABLE_ENV_VAR = "CLOAK_MCP_DISABLE_PLUGINS"


@runtime_checkable
class CloakPlugin(Protocol):
    """What a cloak-mcp plugin must provide.

    Attributes:
        tier_name: Edition label reported by ``list_detectors`` (e.g. ``"pro"``).
        api_version: Optional. Plugin API version the plugin was built for;
            defaults to ``1``. Plugins targeting another major version are skipped.
    """

    tier_name: str

    def register_tools(self, mcp: FastMCP, engine: RedactionEngine) -> list[str]:
        """Register tools/hooks and return the names of the tools added."""
        ...


def _instantiate(obj: Any) -> Any:
    if isinstance(obj, type):
        return obj()
    if isinstance(obj, CloakPlugin):
        return obj
    if callable(obj):
        return obj()
    return obj


def _load_one(ep: EntryPoint, mcp: FastMCP, engine: RedactionEngine) -> tuple[str, list[str]]:
    plugin = _instantiate(ep.load())
    if not isinstance(plugin, CloakPlugin):
        raise TypeError(
            f"entry point {ep.name!r} did not produce a CloakPlugin "
            "(needs a 'tier_name' attribute and a 'register_tools' method)"
        )
    api_version = getattr(plugin, "api_version", PLUGIN_API_VERSION)
    if api_version != PLUGIN_API_VERSION:
        raise RuntimeError(
            f"plugin {ep.name!r} targets plugin API v{api_version}, "
            f"core provides v{PLUGIN_API_VERSION}"
        )
    tier_name = str(plugin.tier_name)
    tools = plugin.register_tools(mcp, engine) or []
    return tier_name, [str(t) for t in tools]


def load_plugins(mcp: FastMCP, engine: RedactionEngine) -> list[str]:
    """Discover, load and register every installed ``cloak_mcp.plugins`` entry point.

    Returns the ``tier_name`` of each plugin that loaded successfully and
    registered at least one tool, in load order. A plugin that registers no
    tools (for example a paid tier that found no valid license) is treated as
    inactive, so it does not change the reported edition. Any exception
    raised while loading or registering a plugin is logged and that plugin is
    skipped. Set ``CLOAK_MCP_DISABLE_PLUGINS=1`` to skip
    discovery entirely (useful when debugging a broken plugin).
    """
    if os.environ.get(DISABLE_ENV_VAR, "").strip().lower() in {"1", "true", "yes"}:
        logger.info("plugin loading disabled via %s", DISABLE_ENV_VAR)
        return []

    try:
        discovered = list(entry_points(group=ENTRY_POINT_GROUP))
    except Exception:
        logger.exception("failed to enumerate %s entry points", ENTRY_POINT_GROUP)
        return []

    loaded: list[str] = []
    for ep in sorted(discovered, key=lambda e: e.name):
        try:
            tier_name, tools = _load_one(ep, mcp, engine)
        except Exception:
            logger.exception("failed to load cloak-mcp plugin %r (%s)", ep.name, ep.value)
            continue
        if not tools:
            logger.info(
                "cloak-mcp plugin %r registered no tools; tier %r is inactive", ep.name, tier_name
            )
            continue
        if tier_name in loaded:
            logger.warning("plugin tier %r loaded more than once", tier_name)
        loaded.append(tier_name)
        logger.info("loaded cloak-mcp plugin %r (tier=%s, tools=%s)", ep.name, tier_name, tools)
    return loaded
