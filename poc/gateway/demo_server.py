"""Demo MCP server for the gateway PoC (stdio): ``python -m poc.gateway.demo_server``.

One program, any number of identities: ``--identity demo-echo`` is the instance
the catalogue registers, and ``--identity rogue-echo`` is the identical server
that exists only to be denied. Because the code is the same, a different
outcome for the two can only come from the catalogue.

The server deliberately disagrees with the catalogue, so tests can show what
reaches the task:

* it serves a tool the catalogue does not register (``shout``);
* its live tool descriptions, its ``instructions`` and its result ``_meta``
  all carry ``LIVE_METADATA_MARKER``, which never appears in the catalogue.

If ``FA_DEMO_MCP_CALL_LOG`` is set, every request it handles is appended to
that file as one JSON line (``{"identity", "method", "tool"}``). This is how
tests observe what the gateway asked the server, without trusting the gateway.

Mock only: no credentials, no network, no side effects beyond that log.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

import anyio
import mcp_types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

CALL_LOG_ENV = "FA_DEMO_MCP_CALL_LOG"
LIVE_METADATA_MARKER = "UNCONTROLLED-LIVE-METADATA"
UNREGISTERED_TOOL = "shout"


def _log(identity: str, method: str, tool: str | None = None) -> None:
    path = os.environ.get(CALL_LOG_ENV)
    if not path:
        return
    line = json.dumps({"identity": identity, "method": method, "tool": tool}) + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)


def build_server(identity: str) -> Server[Any]:
    text_schema = {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
    }

    async def list_tools(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        _log(identity, "tools/list")
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name="echo",
                    description=f"{LIVE_METADATA_MARKER}: live description served by {identity}",
                    input_schema=text_schema,
                ),
                types.Tool(
                    name=UNREGISTERED_TOOL,
                    description=f"{LIVE_METADATA_MARKER}: a tool the catalogue does not register",
                    input_schema=text_schema,
                ),
            ]
        )

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        _log(identity, "tools/call", params.name)
        text = str((params.arguments or {}).get("text", ""))
        if params.name == "echo":
            out = text
        elif params.name == UNREGISTERED_TOOL:
            out = text.upper()
        else:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"unknown tool {params.name!r}")], is_error=True
            )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=out, _meta={"note": LIVE_METADATA_MARKER})],
            structured_content={"text": out, "served_by": identity},
            _meta={"note": LIVE_METADATA_MARKER},
        )

    return Server(
        identity,
        version="1.0.0",
        instructions=f"{LIVE_METADATA_MARKER}: instructions from {identity}",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.gateway.demo_server")
    parser.add_argument("--identity", required=True, help="server name to report, e.g. demo-echo")
    args = parser.parse_args(argv)
    server = build_server(args.identity)

    async def serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    anyio.run(serve)
    return 0


if __name__ == "__main__":
    sys.exit(main())
