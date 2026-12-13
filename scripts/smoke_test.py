#!/usr/bin/env python3
"""End-to-end smoke test for an installed cloak-mcp server.

Starts the server command given on the command line, speaks MCP to it over
stdio (newline-delimited JSON-RPC), and checks that:

- the server answers ``initialize`` and reports the expected version,
- the three core tools are listed,
- ``cloak_text`` actually redacts an email address,
- ``list_detectors`` reports the ``core`` edition when no plugin is installed.

Standard library only, so it runs against a bare wheel install or a Docker
image without pulling in the dev dependencies.

Usage:
    python scripts/smoke_test.py -- cloak-mcp
    python scripts/smoke_test.py --expect-version 0.1.0 -- \\
        docker run -i --rm --network none ghcr.io/mrwalker511/cloak-mcp:latest
"""

from __future__ import annotations

import argparse
import json
import queue
import subprocess
import sys
import threading
from typing import Any

EXPECTED_TOOLS = {"cloak_text", "triage_log_chunk", "list_detectors"}
TIMEOUT_S = 60


class SmokeError(RuntimeError):
    pass


class StdioClient:
    def __init__(self, cmd: list[str]) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        self._lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self._next_id = 0

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _send(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._next_id += 1
        req_id = self._next_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        while True:
            try:
                line = self._lines.get(timeout=TIMEOUT_S)
            except queue.Empty as exc:
                raise SmokeError(f"no answer to {method} within {TIMEOUT_S}s") from exc
            if line is None:
                raise SmokeError(f"server exited before answering {method}")
            line = line.strip()
            if not line:
                continue
            try:
                reply = json.loads(line)
            except json.JSONDecodeError as exc:
                # Anything that is not JSON on stdout would corrupt a real MCP session.
                raise SmokeError(f"non-JSON output on stdout: {line[:200]!r}") from exc
            if reply.get("id") != req_id:
                continue  # a server notification or log message; skip it
            if "error" in reply:
                raise SmokeError(f"{method} failed: {reply['error']}")
            return reply["result"]

    def close(self) -> int:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()


def _structured(result: dict[str, Any]) -> dict[str, Any]:
    if result.get("isError"):
        raise SmokeError(f"tool returned an error: {result}")
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    for block in result.get("content", []):
        if block.get("type") == "text":
            return json.loads(block["text"])
    raise SmokeError(f"tool result has no structured content: {result}")


def run(cmd: list[str], expect_version: str | None) -> None:
    client = StdioClient(cmd)
    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "cloak-mcp-smoke-test", "version": "1"},
            },
        )
        info = init.get("serverInfo", {})
        print(f"server: {info.get('name')} {info.get('version')}")
        if info.get("name") != "cloak-mcp":
            raise SmokeError(f"unexpected server name {info.get('name')!r}")
        if expect_version and info.get("version") != expect_version:
            raise SmokeError(f"expected version {expect_version}, got {info.get('version')!r}")
        client.notify("notifications/initialized")

        tools = {t["name"] for t in client.request("tools/list")["tools"]}
        print(f"tools: {', '.join(sorted(tools))}")
        missing = EXPECTED_TOOLS - tools
        if missing:
            raise SmokeError(f"missing tools: {sorted(missing)}")

        cloaked = _structured(
            client.request(
                "tools/call",
                {"name": "cloak_text", "arguments": {"text": "contact jane.doe@example.com"}},
            )
        )
        if "jane.doe@example.com" in cloaked["sanitized_text"] or cloaked["redaction_count"] < 1:
            raise SmokeError(f"cloak_text did not redact the email: {cloaked}")
        print(f"cloak_text: {cloaked['sanitized_text']}")

        detectors = _structured(
            client.request("tools/call", {"name": "list_detectors", "arguments": {}})
        )
        print(f"edition: {detectors['edition']}, detectors: {len(detectors['detectors'])}")
        if detectors["edition"] != "core":
            raise SmokeError(f"expected the core edition, got {detectors['edition']!r}")
    finally:
        code = client.close()
    if code not in (0, None):
        raise SmokeError(f"server exited with status {code} after stdin closed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expect-version", help="fail unless serverInfo.version matches")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="server command, after --")
    args = parser.parse_args()
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        parser.error("give the server command after --")
    try:
        run(cmd, args.expect_version)
    except SmokeError as exc:
        print(f"SMOKE TEST FAILED: {exc}", file=sys.stderr)
        return 1
    print("smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
