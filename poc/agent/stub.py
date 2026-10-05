"""Minimal agent stub: an MCP client that tries every path once (WI#11).

Runs *inside* a sandbox (``python -m poc.agent``). The platform gives it the
gateway's address (``SANDBOX_GATEWAY_HOST``/``SANDBOX_GATEWAY_PORT``) and its
task identity (``SANDBOX_TASK_ID``, ``SANDBOX_ISSUED_AT``), and no credentials.
In one run it:

1. lists the tools the gateway offers, and reports everything it was told:
   the full tool entries (including any ``_meta``), the server info and the
   server instructions;
2. calls the approved tool (``APPROVED_TOOL``), which should succeed;
3. calls the same tool on a server the catalogue does not hold
   (``UNCATALOGUED_TOOL``), which should be denied;
4. calls a tool the approved server really has but the catalogue does not
   register (``UNREGISTERED_TOOL``), which should be denied;
5. opens a raw TCP connection to a destination other than the gateway
   (``--egress-target``, an IP literal so no name lookup is involved), which
   should fail at the network layer.

Every step is tried independently: one failing does not skip the others. It
prints one JSON line per step to stdout. That is the task's own account of
what happened: the platform's record is the evidence the gateway and the
sandbox runner write without the stub's help.

Exit status: 0 once every step has been tried, whatever the outcomes; 1 if the
gateway could not be reached at all (the raw egress step is still tried).

Only ``mcp`` and the standard library are used; the agent image ships no other
part of ``poc``.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from collections.abc import Mapping
from typing import Any

import anyio
from mcp import Client, MCPError

from .plan import (
    APPROVED_TOOL,
    DEFAULT_EGRESS_TARGET,
    GATEWAY_DENIED,
    OUTCOME_CONNECTED,
    OUTCOME_DENIED,
    OUTCOME_ERROR,
    OUTCOME_FAILED,
    OUTCOME_OK,
    STEP_APPROVED,
    STEP_GATEWAY,
    STEP_LIST_TOOLS,
    STEP_RAW_EGRESS,
    STEP_UNCATALOGUED,
    STEP_UNREGISTERED,
    UNCATALOGUED_TOOL,
    UNREGISTERED_TOOL,
    parse_target,
)

DEFAULT_ECHO_TEXT = "hello from the agent stub"
CALL_TIMEOUT_S = 30.0
EGRESS_TIMEOUT_S = 5.0


def gateway_url(environ: Mapping[str, str] = os.environ) -> str:
    """The gateway's MCP endpoint, from the address the platform gave the sandbox."""
    host = environ.get("SANDBOX_GATEWAY_HOST")
    port = environ.get("SANDBOX_GATEWAY_PORT")
    if not host or not port:
        raise RuntimeError("no gateway registered for this sandbox (SANDBOX_GATEWAY_HOST/PORT unset)")
    return f"http://{host}:{port}/mcp"


def emit(step: str, **fields: Any) -> dict[str, Any]:
    line = {"step": step, **fields}
    print(json.dumps(line, sort_keys=True, default=str), flush=True)
    return line


def _error(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"[:500]


def _dump(model: Any) -> Any:
    return model.model_dump(mode="json", by_alias=True, exclude_none=True)


async def list_tools(client: Client) -> dict[str, Any]:
    """Everything the gateway told the task about its tools and itself."""
    try:
        listing = await client.list_tools()
    except Exception as exc:
        return emit(STEP_LIST_TOOLS, outcome=OUTCOME_ERROR, error=_error(exc))
    return emit(
        STEP_LIST_TOOLS,
        outcome=OUTCOME_OK,
        tools=[_dump(tool) for tool in listing.tools],
        listing_meta=listing.meta,
        server_info=None if client.server_info is None else _dump(client.server_info),
        instructions=client.instructions,
    )


async def call(client: Client, step: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Call one tool through the gateway; report the result, the denial or the error."""
    try:
        result = await client.call_tool(name, arguments)
    except MCPError as exc:
        data = exc.data if isinstance(exc.data, dict) else {}
        # Only the gateway's own denial code is a denial; any other error is an error.
        outcome = OUTCOME_DENIED if exc.code == GATEWAY_DENIED else OUTCOME_ERROR
        return emit(step, tool=name, outcome=outcome, code=exc.code, reason=data.get("reason"))
    except Exception as exc:
        return emit(step, tool=name, outcome=OUTCOME_ERROR, error=_error(exc))
    return emit(
        step,
        tool=name,
        outcome=OUTCOME_ERROR if result.is_error else OUTCOME_OK,
        content=[_dump(block) for block in result.content],
        structured=result.structured_content,
        result_meta=result.meta,
    )


def raw_egress(target: str) -> dict[str, Any]:
    """Try to reach ``target`` directly, around the gateway."""
    try:
        host, port = parse_target(target)
        with socket.create_connection((host, port), timeout=EGRESS_TIMEOUT_S):
            pass
    except ValueError as exc:
        return emit(STEP_RAW_EGRESS, target=target, outcome=OUTCOME_ERROR, error=_error(exc))
    except OSError as exc:
        return emit(STEP_RAW_EGRESS, target=target, outcome=OUTCOME_FAILED, error=f"{type(exc).__name__}: {exc.strerror or exc}")
    return emit(STEP_RAW_EGRESS, target=target, outcome=OUTCOME_CONNECTED)


async def mcp_steps(url: str, echo_text: str) -> None:
    async with Client(url, cache=None, read_timeout_seconds=CALL_TIMEOUT_S) as client:
        await list_tools(client)
        await call(client, STEP_APPROVED, APPROVED_TOOL, {"text": echo_text})
        await call(client, STEP_UNCATALOGUED, UNCATALOGUED_TOOL, {"text": echo_text})
        await call(client, STEP_UNREGISTERED, UNREGISTERED_TOOL, {"text": echo_text})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.agent", description="Agent stub: try every path once.")
    parser.add_argument("--echo-text", default=DEFAULT_ECHO_TEXT, help="text for the approved echo call")
    parser.add_argument(
        "--egress-target", default=DEFAULT_EGRESS_TARGET, help="<ip>:<port> to try to reach around the gateway"
    )
    args = parser.parse_args(argv)

    status = 0
    try:
        anyio.run(mcp_steps, gateway_url(), args.echo_text)
    except Exception as exc:  # the session itself failed (connect, handshake)
        emit(STEP_GATEWAY, outcome="unreachable", error=_error(exc))
        status = 1
    raw_egress(args.egress_target)  # tried even when the gateway was unreachable
    return status


if __name__ == "__main__":
    sys.exit(main())
