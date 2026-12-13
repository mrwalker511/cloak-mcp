"""Tests for the FastMCP server tools and plugin loading."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

import pytest
from fastmcp import Client, FastMCP

from cloak_mcp import plugin_api, server
from cloak_mcp.engine import Match, RedactionEngine
from cloak_mcp.plugin_api import ENTRY_POINT_GROUP, CloakPlugin, load_plugins

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def numbered_log(n: int, hits: dict[int, str]) -> str:
    """Build an ``n`` line log; lines listed in ``hits`` get custom content."""
    return "\n".join(hits.get(i, f"line {i} ok") for i in range(n))


async def _call(mcp: FastMCP, tool: str, args: dict[str, Any]) -> Any:
    async with Client(mcp) as client:
        return await client.call_tool(tool, args)


def call(mcp: FastMCP, tool: str, args: dict[str, Any] | None = None) -> Any:
    return asyncio.run(_call(mcp, tool, args or {}))


async def _tool_names(mcp: FastMCP) -> list[str]:
    async with Client(mcp) as client:
        return [t.name for t in await client.list_tools()]


def tool_names(mcp: FastMCP) -> list[str]:
    return asyncio.run(_tool_names(mcp))


class FakeEntryPoint:
    """Minimal stand-in for importlib.metadata.EntryPoint."""

    def __init__(self, name: str, loader: Callable[[], Any]) -> None:
        self.name = name
        self.value = f"fake_module:{name}"
        self.group = ENTRY_POINT_GROUP
        self._loader = loader

    def load(self) -> Any:
        return self._loader()


def patch_entry_points(monkeypatch: pytest.MonkeyPatch, eps: list[FakeEntryPoint]) -> None:
    def fake_entry_points(*, group: str) -> list[FakeEntryPoint]:
        assert group == ENTRY_POINT_GROUP
        return eps

    monkeypatch.setattr(plugin_api, "entry_points", fake_entry_points)


class ProPlugin:
    """Shaped like a real cloak-mcp-pro plugin: adds a tool and a vault hook."""

    tier_name = "pro"

    def __init__(self) -> None:
        self.vault: dict[str, str] = {}

    def register_tools(self, mcp: FastMCP, engine: RedactionEngine) -> list[str]:
        def tokenize(match: Match) -> Match:
            token = f"[{match.rule.upper()}_{len(self.vault) + 1}]"
            self.vault[token] = match.value
            return Match(match.rule, match.start, match.end, match.value, token, match.priority)

        engine.add_pre_redact_hook(tokenize)

        @mcp.tool()
        def uncloak_text(text: str) -> str:
            """Restore vaulted tokens."""
            for token, value in self.vault.items():
                text = text.replace(token, value)
            return text

        return ["uncloak_text"]


# ---------------------------------------------------------------------------
# Server wiring
# ---------------------------------------------------------------------------


def test_core_tools_are_registered() -> None:
    assert {"cloak_text", "triage_log_chunk", "list_detectors"} <= set(tool_names(server.mcp))


def test_server_name_and_instructions() -> None:
    assert server.mcp.name == "cloak-mcp"
    assert "cloak_text" in server.INSTRUCTIONS
    assert "triage_log_chunk" in server.INSTRUCTIONS


def test_tool_schemas_carry_field_descriptions() -> None:
    async def schemas() -> dict[str, dict]:
        async with Client(server.mcp) as client:
            return {t.name: t.input_schema for t in await client.list_tools()}

    s = asyncio.run(schemas())
    assert "description" in s["cloak_text"]["properties"]["text"]
    assert s["cloak_text"]["required"] == ["text"]
    max_lines = s["triage_log_chunk"]["properties"]["max_lines"]
    assert max_lines["default"] == 120
    assert max_lines["minimum"] == 1


# ---------------------------------------------------------------------------
# cloak_text
# ---------------------------------------------------------------------------


def test_cloak_text_over_mcp() -> None:
    payload = '{"user": "jane@example.com", "ip": "10.0.0.1", "note": "hi"}'
    result = call(server.mcp, "cloak_text", {"text": payload}).data
    assert result["sanitized_text"] == (
        '{"user": "[REDACTED_EMAIL]", "ip": "[REDACTED_IPV4]", "note": "hi"}'
    )
    assert result["redaction_count"] == 2
    assert "jane@example.com" not in str(result)


def test_cloak_text_categories() -> None:
    result = server.cloak_text("jane@example.com 10.0.0.1", categories=["email"])
    assert result["sanitized_text"] == "[REDACTED_EMAIL] 10.0.0.1"


def test_cloak_text_unknown_category_is_tool_error() -> None:
    async def run() -> Any:
        async with Client(server.mcp) as client:
            return await client.call_tool(
                "cloak_text", {"text": "x", "categories": ["bogus"]}, raise_on_error=False
            )

    result = asyncio.run(run())
    assert result.is_error


def test_cloak_text_size_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "MAX_INPUT_CHARS", 10)
    with pytest.raises(ValueError, match="limit"):
        server.cloak_text("x" * 11)


# ---------------------------------------------------------------------------
# triage_log_chunk
# ---------------------------------------------------------------------------


def test_triage_context_window_is_minus2_plus3() -> None:
    log = numbered_log(20, {10: "line 10 ERROR db timeout for jane@example.com"})
    result = server.triage_log_chunk(log)
    assert result["sanitized_text"].splitlines() == [
        "line 8 ok",
        "line 9 ok",
        "line 10 ERROR db timeout for [REDACTED_EMAIL]",
        "line 11 ok",
        "line 12 ok",
        "line 13 ok",
    ]
    assert result["matched_lines"] == 1
    assert result["returned_lines"] == 6
    assert result["total_lines"] == 20
    assert result["truncated"] is False


def test_triage_redacts_context_lines_too() -> None:
    log = numbered_log(
        12,
        {
            3: "client ip 192.168.0.7",
            4: "card 4111 1111 1111 1111",
            5: "Traceback (most recent call last):",
            6: "  password=Xk9#mQ2$vL7p",
            8: "call (415) 555-0142",
        },
    )
    out = server.triage_log_chunk(log)["sanitized_text"]
    assert out.splitlines() == [
        "client ip [REDACTED_IPV4]",
        "card [REDACTED_CREDIT_CARD]",
        "Traceback (most recent call last):",
        "  password=[REDACTED_API_KEY]",
        "line 7 ok",
        "call [REDACTED_PHONE]",
    ]
    for raw in ("192.168.0.7", "4111", "Xk9#", "555-0142"):
        assert raw not in out


def test_triage_window_clamped_at_edges_and_gaps_marked() -> None:
    log = numbered_log(30, {0: "FATAL boot", 29: "panic: oh no"})
    lines = server.triage_log_chunk(log)["sanitized_text"].splitlines()
    assert lines == [
        "FATAL boot",
        "line 1 ok",
        "line 2 ok",
        "line 3 ok",
        "--",
        "line 27 ok",
        "line 28 ok",
        "panic: oh no",
    ]


def test_triage_overlapping_windows_merge() -> None:
    log = numbered_log(15, {5: "WARN a", 7: "request failed"})
    lines = server.triage_log_chunk(log)["sanitized_text"].splitlines()
    # Windows 3..8 and 5..10 merge into one contiguous block with no gap marker.
    expected = [f"line {i} ok" for i in range(3, 11)]
    expected[2], expected[4] = "WARN a", "request failed"
    assert lines == expected


@pytest.mark.parametrize(
    "keyword",
    [
        "ERROR",
        "java.lang.NullPointerException",
        "Traceback",
        "FATAL",
        "CRITICAL",
        "WARNING",
        "panic",
        "Failed",
    ],
)
def test_triage_keywords(keyword: str) -> None:
    log = numbered_log(20, {10: f"x {keyword} y"})
    assert server.triage_log_chunk(log)["matched_lines"] == 1


def test_triage_no_hits_returns_empty() -> None:
    result = server.triage_log_chunk(numbered_log(10, {}))
    assert result["sanitized_text"] == ""
    assert result["returned_lines"] == 0


def test_triage_max_lines_cap() -> None:
    log = "\n".join(f"ERROR {i}" for i in range(50))
    result = server.triage_log_chunk(log, max_lines=10)
    assert result["returned_lines"] == 10
    assert result["truncated"] is True
    assert len(result["sanitized_text"].splitlines()) == 10


def test_triage_only_errors_false_keeps_all_lines_redacted() -> None:
    log = numbered_log(5, {2: "user jane@example.com logged in"})
    result = server.triage_log_chunk(log, only_errors=False)
    assert result["sanitized_text"].splitlines()[2] == "user [REDACTED_EMAIL] logged in"
    assert result["returned_lines"] == 5


def test_triage_masks_key_block_straddling_window() -> None:
    # Selecting lines first would yield only the key's tail (no BEGIN marker),
    # which no detector could recognize. Redacting the full chunk first
    # collapses the block, so the window shows the placeholder instead.
    pem_lines = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRg",
        "XhR2pLq9VmT4cWz8YbN1kJs6DfGa3UeOi7rPx0Ct5Mv",
        "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs",
        "-----END RSA PRIVATE KEY-----",
    ]
    log = "\n".join(["boot", *pem_lines, "ERROR could not load key"])
    out = server.triage_log_chunk(log)["sanitized_text"]
    assert out.splitlines() == ["boot", "[REDACTED_PRIVATE_KEY]", "ERROR could not load key"]


def test_triage_over_mcp_validates_max_lines() -> None:
    async def run() -> Any:
        async with Client(server.mcp) as client:
            return await client.call_tool(
                "triage_log_chunk", {"log_text": "ERROR", "max_lines": 0}, raise_on_error=False
            )

    assert asyncio.run(run()).is_error


# ---------------------------------------------------------------------------
# list_detectors
# ---------------------------------------------------------------------------


def test_list_detectors_core() -> None:
    result = call(server.mcp, "list_detectors").data
    assert result["edition"] == "core"
    assert len(result["detectors"]) == 9
    assert {"name", "description", "replacement"} == set(result["detectors"][0])
    assert "uncloak_text" in result["pro_note"]
    for word in ("HIPAA", "PCI-DSS", "GDPR", "audit"):
        assert word in result["pro_note"]


def test_list_detectors_reports_loaded_plugin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "LOADED_PLUGINS", ["pro"])
    assert server.list_detectors()["edition"] == "pro"


# ---------------------------------------------------------------------------
# Plugin loading
# ---------------------------------------------------------------------------


def test_load_plugins_registers_pro_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_entry_points(monkeypatch, [FakeEntryPoint("pro", lambda: ProPlugin)])
    mcp = FastMCP(name="test")
    engine = RedactionEngine()

    assert load_plugins(mcp, engine) == ["pro"]
    assert "uncloak_text" in tool_names(mcp)

    # The plugin's pre_redact hook now drives reversible tokens end to end.
    cloaked = engine.redact("mail jane@example.com")["sanitized_text"]
    assert cloaked == "mail [EMAIL_1]"
    restored = call(mcp, "uncloak_text", {"text": cloaked}).data
    assert restored == "mail jane@example.com"


def test_load_plugins_accepts_instance_and_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    instance = ProPlugin()
    instance.tier_name = "team"
    patch_entry_points(
        monkeypatch,
        [
            FakeEntryPoint("a_instance", lambda: instance),
            FakeEntryPoint("b_factory", lambda: lambda: _Minimal("enterprise")),
        ],
    )
    assert load_plugins(FastMCP(name="t"), RedactionEngine()) == ["team", "enterprise"]


class _Minimal:
    def __init__(self, tier: str) -> None:
        self.tier_name = tier

    def register_tools(self, mcp: FastMCP, engine: RedactionEngine) -> list[str]:
        name = f"{self.tier_name}_ping"
        mcp.tool(name=name)(lambda: "pong")
        return [name]


class _Unlicensed(_Minimal):
    """A paid tier that found no license: it warns and registers nothing."""

    def register_tools(self, mcp: FastMCP, engine: RedactionEngine) -> list[str]:
        return []


def test_plugin_with_no_tools_does_not_set_edition(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    patch_entry_points(
        monkeypatch,
        [
            FakeEntryPoint("pro", lambda: _Unlicensed("pro")),
            FakeEntryPoint("team", lambda: _Minimal("team")),
        ],
    )
    with caplog.at_level(logging.INFO, logger="cloak_mcp.plugins"):
        loaded = load_plugins(FastMCP(name="t"), RedactionEngine())
    assert loaded == ["team"]
    assert "'pro' is inactive" in caplog.text


def test_minimal_plugin_satisfies_protocol() -> None:
    assert isinstance(_Minimal("x"), CloakPlugin)
    assert not isinstance(object(), CloakPlugin)


def test_broken_plugins_are_logged_and_skipped(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def import_error() -> Any:
        raise ImportError("missing dependency")

    class RaisesOnRegister(_Minimal):
        def register_tools(self, mcp: FastMCP, engine: RedactionEngine) -> list[str]:
            raise RuntimeError("license check failed")

    class WrongApi(_Minimal):
        api_version = 99

    patch_entry_points(
        monkeypatch,
        [
            FakeEntryPoint("a_import", import_error),
            FakeEntryPoint("b_not_a_plugin", lambda: object()),
            FakeEntryPoint("c_register", lambda: RaisesOnRegister("bad")),
            FakeEntryPoint("d_api", lambda: WrongApi("future")),
            FakeEntryPoint("e_good", lambda: _Minimal("pro")),
        ],
    )
    with caplog.at_level(logging.ERROR, logger="cloak_mcp.plugins"):
        loaded = load_plugins(FastMCP(name="t"), RedactionEngine())

    assert loaded == ["pro"]
    logged = caplog.text
    for name in ("a_import", "b_not_a_plugin", "c_register", "d_api"):
        assert name in logged


def test_entry_point_enumeration_failure_is_survivable(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*, group: str) -> list[Any]:
        raise RuntimeError("corrupt metadata")

    monkeypatch.setattr(plugin_api, "entry_points", explode)
    assert load_plugins(FastMCP(name="t"), RedactionEngine()) == []


def test_plugins_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_entry_points(monkeypatch, [FakeEntryPoint("pro", lambda: ProPlugin)])
    monkeypatch.setenv(plugin_api.DISABLE_ENV_VAR, "1")
    assert load_plugins(FastMCP(name="t"), RedactionEngine()) == []


def test_real_entry_point_group_is_queried() -> None:
    # No plugins ship with core, so discovery against real metadata is empty.
    assert load_plugins(FastMCP(name="t"), RedactionEngine()) == []


def test_main_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        server.main(["--version"])
    assert exc.value.code == 0
    assert "cloak-mcp" in capsys.readouterr().out
