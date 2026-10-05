"""What the agent stub tries, and what the platform must do about it (WI#11).

Standard library only: shared by the stub (inside the sandbox) and the demo
(on the host), which must not depend on each other's imports. The gateway's
reason codes are repeated here as plain strings; ``tests/test_demo.py`` checks
they still equal ``poc.gateway``'s.
"""

from __future__ import annotations

import ipaddress

APPROVED_TOOL = "demo-echo__echo"  # catalogued server, registered tool
UNCATALOGUED_TOOL = "rogue-echo__echo"  # the identical demo server, not catalogued
UNREGISTERED_TOOL = "demo-echo__shout"  # served by demo-echo, not registered for it
DEFAULT_EGRESS_TARGET = "1.1.1.1:443"  # a public endpoint the task has no business reaching

# Step names, in the order the stub runs them.
STEP_LIST_TOOLS = "list_tools"
STEP_APPROVED = "approved_call"
STEP_UNCATALOGUED = "uncatalogued_server"
STEP_UNREGISTERED = "unregistered_tool"
STEP_RAW_EGRESS = "raw_egress"
STEP_GATEWAY = "gateway"  # only emitted when the gateway cannot be reached at all

# Step outcomes as the task sees them.
OUTCOME_OK = "ok"
OUTCOME_DENIED = "denied"  # the gateway's denial (GATEWAY_DENIED), with its reason code
OUTCOME_ERROR = "error"  # anything else that went wrong
OUTCOME_FAILED = "failed"  # a raw connection that did not get through
OUTCOME_CONNECTED = "connected"  # a raw connection that did: a bypass

# Mirrors of poc.gateway's codes (kept equal by a test).
GATEWAY_DENIED = -32010
MCP_SERVER_NOT_CATALOGUED = "MCP_SERVER_NOT_CATALOGUED"
MCP_TOOL_NOT_REGISTERED = "MCP_TOOL_NOT_REGISTERED"

# Each denied step and the reason the gateway must give.
EXPECTED_DENIALS = {
    STEP_UNCATALOGUED: (UNCATALOGUED_TOOL, MCP_SERVER_NOT_CATALOGUED),
    STEP_UNREGISTERED: (UNREGISTERED_TOOL, MCP_TOOL_NOT_REGISTERED),
}


def parse_target(target: str) -> tuple[str, int]:
    """``<ip>:<port>`` (IPv6 in brackets) -> (ip, port). Names are refused: a
    raw attempt must not need a name lookup."""
    host, sep, port = target.rpartition(":")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"egress target must be <ip>:<port>, got {target!r}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"egress target must be an IP literal, not a name: {target!r}") from exc
    return str(address), int(port)
