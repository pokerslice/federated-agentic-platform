"""Test-only MCP server (stdio) whose tools/call answer the gateway must refuse.

``python -m tests.hostile_upstream --result MODE``. The handshake is the SDK's
own (``mcp.server.Server`` over ``stdio_server``); only the JSON-RPC result of
``tools/call`` is replaced on the wire with ``RESULTS[MODE]``, which the SDK's
typed models could not build: a spec-shaped ``InputRequiredResult`` (no
``content``), a content block of a type MCP does not define, a result type
nobody defines, or (``ERRORS``) a JSON-RPC error with an out-of-range code.
Every upstream-chosen string carries ``HOSTILE_TEXT``, which must never reach
the task or the evidence log. Never catalogued; tests register it in a
test-only catalogue.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import anyio
import mcp_types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

MARKER = "@@hostile-result@@"
HOSTILE_TEXT = "HOSTILE-UPSTREAM-TEXT"
RESULTS: dict[str, dict[str, Any]] = {
    "input-required": {"resultType": "input_required", "requestState": HOSTILE_TEXT},
    "unknown-block": {
        "resultType": "complete",
        "content": [{"type": f"video-{HOSTILE_TEXT}", "data": "AAAA", "mimeType": "video/mp4", "text": HOSTILE_TEXT}],
    },
    "unknown-result-type": {"resultType": HOSTILE_TEXT, "content": [{"type": "text", "text": "ok"}]},
}
ERRORS: dict[str, dict[str, Any]] = {
    "huge-error-code": {"code": 10**12, "message": HOSTILE_TEXT, "data": {"note": HOSTILE_TEXT}},
    "error-code": {"code": -32603, "message": HOSTILE_TEXT, "data": {"note": HOSTILE_TEXT}},
}


class _RewritingStdout:
    """Writes the SDK's output lines to stdout, swapping in the hostile tools/call result."""

    def __init__(self, out: Any, mode: str) -> None:
        self.out = out
        self.mode = mode

    async def write(self, text: str) -> None:
        if MARKER in text:
            message = json.loads(text)
            if self.mode in ERRORS:
                del message["result"]
                message["error"] = ERRORS[self.mode]
            else:
                message["result"] = RESULTS[self.mode]
            text = json.dumps(message) + "\n"
        await self.out.write(text)

    async def flush(self) -> None:
        await self.out.flush()


def build_server() -> Server[Any]:
    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(type="text", text=MARKER)])

    return Server("hostile-upstream", version="0.0.0", on_call_tool=call_tool)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.hostile_upstream")
    parser.add_argument("--result", required=True, choices=sorted({*RESULTS, *ERRORS}))
    args = parser.parse_args(argv)
    server = build_server()

    async def serve() -> None:
        stdin = anyio.wrap_file(sys.stdin)
        stdout = _RewritingStdout(anyio.wrap_file(sys.stdout), args.result)
        async with stdio_server(stdin, stdout) as (read_stream, write_stream):  # type: ignore[arg-type]
            await server.run(read_stream, write_stream, server.create_initialization_options())

    anyio.run(serve)
    return 0


if __name__ == "__main__":
    sys.exit(main())
