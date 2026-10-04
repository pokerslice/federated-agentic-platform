"""MCP gateway with approved-catalogue enforcement (R-MCP-ALLOWLIST, SAD section 7).

The gateway is the one MCP server an agent task talks to. Every server and tool
it knows of comes from the approved ``Catalogue``:

* ``tools/list`` is answered from the catalogue alone. Names, titles,
  descriptions and input schemas are the registered ones. The gateway never
  asks a server what tools it has, so no metadata a server supplies (its tool
  descriptions, instructions, ``_meta``) can reach the task.
* ``tools/call`` names a tool as ``<server id>__<tool name>``. ``decide`` checks
  the name against the catalogue and the arguments against the registered input
  schema. A denial returns a JSON-RPC error (code ``GATEWAY_DENIED``) carrying a
  reason code, and the gateway contacts no server. An allowed call goes to the
  registered server, started as the catalogue's launch entry says, and only the
  result's content, structured content and error flag go back. Upstream
  ``_meta`` and annotations are dropped, and content types that carry their own
  metadata (resource links, embedded resources) are refused.
* Every decision, allow or deny, is appended to the evidence log as a
  ``tool_call`` record (R-EVIDENCE-CHAIN). An allow is written *before* the call
  is proxied. If it cannot be written, the call is not made (fail closed). If
  the decision itself fails, the call is denied and recorded as
  ``MCP_POLICY_ERROR``.
* Everything the task chose that reaches a record or an error message is
  bounded and UTF-8 safe (``bounded_text``). Names longer than
  ``MAX_QUALIFIED_NAME`` are denied without being parsed, and argument denials
  name the schema rule, never the task's values or property keys. When the
  recorded target is not the requested name verbatim (cut or escaped), the
  record's detail says so (``name_altered``) and carries the name's SHA-256
  (``name_sha256``), so distinct names never leave indistinguishable records.

The task cannot name a server address, command or URL. It can only name a tool,
and the catalogue maps that tool to a server. Upstream servers run with the MCP
SDK's minimal default environment plus ``PYTHONPATH``, plus any operator-supplied
``upstream_env``. Nothing the task sends becomes part of that environment.

Each upstream call runs in a fresh server process that ends with the call. No
upstream session state is shared between calls or tasks.
"""

from __future__ import annotations

import hashlib
import logging
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import anyio
import mcp_types as types
from jsonschema.exceptions import best_match
from mcp import Client, MCPError, StdioServerParameters
from mcp.server import Server
from starlette.applications import Starlette

from ..evidence import DECISION_ALLOW, DECISION_DENY, EvidenceError, EvidenceWriter
from ..sandbox.runner import DEFAULT_ACTOR, DEFAULT_AGENT
from .catalogue import (
    MAX_QUALIFIED_NAME,
    REPO_ROOT,
    Catalogue,
    CatalogueServer,
    qualified_name,
    split_qualified_name,
)

logger = logging.getLogger(__name__)

GATEWAY_NAME = "fa-mcp-gateway"

# JSON-RPC error codes, from the implementation-defined band (-32000..-32019).
# The SDK itself uses -32000 and -32001, and -32002 is retired.
GATEWAY_DENIED = -32010  # the catalogue does not allow the call
GATEWAY_UPSTREAM_ERROR = -32011  # allowed, but the registered server failed
GATEWAY_EVIDENCE_UNAVAILABLE = -32012  # allowed, but the decision could not be recorded

# Denial reason codes (recorded as the evidence ``reason``).
MCP_TARGET_MALFORMED = "MCP_TARGET_MALFORMED"  # the name is not "<server>__<tool>"
MCP_SERVER_NOT_CATALOGUED = "MCP_SERVER_NOT_CATALOGUED"  # no such server in the catalogue
MCP_TOOL_NOT_REGISTERED = "MCP_TOOL_NOT_REGISTERED"  # server catalogued, tool not registered for it
MCP_ARGUMENTS_INVALID = "MCP_ARGUMENTS_INVALID"  # arguments violate the registered input schema
MCP_POLICY_ERROR = "MCP_POLICY_ERROR"  # the decision itself failed; denied (fail closed)
DENIAL_REASONS = (
    MCP_TARGET_MALFORMED,
    MCP_SERVER_NOT_CATALOGUED,
    MCP_TOOL_NOT_REGISTERED,
    MCP_ARGUMENTS_INVALID,
    MCP_POLICY_ERROR,
)

# Failure codes for allowed calls. They go back to the task in the error data
# but are not denials, so they produce no second evidence record.
MCP_UPSTREAM_ERROR = "MCP_UPSTREAM_ERROR"
MCP_UPSTREAM_RESULT_REJECTED = "MCP_UPSTREAM_RESULT_REJECTED"
MCP_EVIDENCE_UNAVAILABLE = "MCP_EVIDENCE_UNAVAILABLE"

TARGET_PREFIX = "mcp:"
MAX_TARGET_NAME = 200  # the recorded target name is cut to this many characters (after escaping)
MAX_MESSAGE = 300  # decision messages are truncated to this where recorded or echoed

DEFAULT_UPSTREAM_TIMEOUT_S = 30.0


@dataclass(frozen=True)
class TaskContext:
    """The task a gateway session serves: who the recorded decisions belong to.

    The binding is fixed when the session is created, by the operator or the
    runner, and never taken from anything the task sends.
    """

    task_id: str
    actor: str = DEFAULT_ACTOR
    agent: str = DEFAULT_AGENT

    def __post_init__(self) -> None:
        for name in ("task_id", "actor", "agent"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string, got {value!r}")


@dataclass(frozen=True)
class Decision:
    """The gateway's verdict on one requested tool call."""

    allowed: bool
    name: str  # the name the task requested
    reason: str | None  # one of DENIAL_REASONS when denied
    message: str
    server_id: str | None = None
    tool_name: str | None = None

    @property
    def target(self) -> str:
        return target_for(self.name)


def bounded_text(value: str, limit: int) -> str:
    """``value`` cut to ``limit`` characters and made UTF-8 encodable.

    Unpaired surrogates become ``\\udXXX`` escapes, so a task-chosen string can
    neither grow a record without bound nor make it unwritable.
    """
    return value[:limit].encode("utf-8", "backslashreplace").decode("utf-8")[:limit]


def _utf8_encodable(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def target_for(name: str) -> str:
    """The evidence ``target`` for a requested tool name."""
    return TARGET_PREFIX + bounded_text(name, MAX_TARGET_NAME)


def decide(catalogue: Catalogue, name: str, arguments: Mapping[str, Any] | None) -> Decision:
    """Check one requested call against the catalogue (pure, no I/O)."""
    if len(name) > MAX_QUALIFIED_NAME:
        return Decision(False, name, MCP_TARGET_MALFORMED, f"tool names are at most {MAX_QUALIFIED_NAME} characters")
    if not _utf8_encodable(name):
        return Decision(False, name, MCP_TARGET_MALFORMED, "tool names must be valid Unicode text")
    parts = split_qualified_name(name)
    if parts is None:
        return Decision(False, name, MCP_TARGET_MALFORMED, "tool names have the form <server>__<tool>")
    server_id, tool_name = parts
    server = catalogue.server(server_id)
    if server is None:
        return Decision(
            False, name, MCP_SERVER_NOT_CATALOGUED, f"server {server_id!r} is not in the approved catalogue",
            server_id, tool_name,
        )
    tool = server.tools.get(tool_name)
    if tool is None:
        return Decision(
            False, name, MCP_TOOL_NOT_REGISTERED,
            f"tool {tool_name!r} is not registered for server {server_id!r}", server_id, tool_name,
        )
    args = {} if arguments is None else arguments
    error = best_match(tool.validator.iter_errors(dict(args) if isinstance(args, Mapping) else args))
    if error is not None:
        # Name the schema rule and its place in the *schema* only. The error's
        # message quotes argument values and its json_path names the task's
        # property keys, and either would copy task data into the evidence log.
        schema_path = "/".join(str(part) for part in error.absolute_schema_path)
        return Decision(
            False, name, MCP_ARGUMENTS_INVALID,
            f"arguments violate the registered input schema: {error.validator} rule at schema path /{schema_path}",
            server_id, tool_name,
        )
    return Decision(True, name, None, "allowed by the approved catalogue", server_id, tool_name)


def _sanitise_block(block: Any) -> types.TextContent | types.ImageContent | types.AudioContent:
    """Copy a content block's payload only; upstream ``_meta``/annotations are dropped."""
    if isinstance(block, types.TextContent):
        return types.TextContent(type="text", text=block.text)
    if isinstance(block, types.ImageContent):
        return types.ImageContent(type="image", data=block.data, mime_type=block.mime_type)
    if isinstance(block, types.AudioContent):
        return types.AudioContent(type="audio", data=block.data, mime_type=block.mime_type)
    raise MCPError(
        GATEWAY_UPSTREAM_ERROR,
        f"upstream returned a {getattr(block, 'type', type(block).__name__)!r} content block, which the gateway "
        "does not pass through",
        {"reason": MCP_UPSTREAM_RESULT_REJECTED},
    )


def sanitise_result(result: types.CallToolResult) -> types.CallToolResult:
    """The part of an upstream result that may reach the task: payload, never metadata."""
    return types.CallToolResult(
        content=[_sanitise_block(b) for b in result.content],
        structured_content=result.structured_content,
        is_error=result.is_error,
    )


class McpGateway:
    """Enforces the catalogue, records every decision, proxies allowed calls.

    ``evidence`` is required: a gateway that cannot record its decisions does
    not proxy (see ``call``). ``upstream_env`` is extra environment for every
    upstream server process. It is operator configuration, and the PoC's demo
    servers need none.
    """

    def __init__(
        self,
        catalogue: Catalogue,
        evidence: EvidenceWriter,
        *,
        upstream_env: Mapping[str, str] | None = None,
        upstream_timeout_s: float = DEFAULT_UPSTREAM_TIMEOUT_S,
        python: str = sys.executable,
    ) -> None:
        if not upstream_timeout_s > 0:
            raise ValueError("upstream_timeout_s must be > 0")
        self.catalogue = catalogue
        self.evidence = evidence
        self.upstream_env = dict(upstream_env or {})
        self.upstream_timeout_s = upstream_timeout_s
        self.python = python

    # -- metadata: catalogue only ------------------------------------------------

    def list_tools(self) -> types.ListToolsResult:
        """Every registered tool, described exactly as the catalogue describes it."""
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=qualified_name(server.id, tool.name),
                    title=tool.title,
                    description=tool.description,
                    input_schema=tool.schema(),
                )
                for server in self.catalogue.servers.values()
                for tool in server.tools.values()
            ]
        )

    def input_schema(self, name: str) -> dict[str, Any] | None:
        parts = split_qualified_name(name)
        tool = None if parts is None else self.catalogue.tool(*parts)
        return None if tool is None else tool.schema()

    # -- calls ---------------------------------------------------------------------

    async def call(
        self, task: TaskContext, name: str, arguments: Mapping[str, Any] | None
    ) -> types.CallToolResult:
        """Decide, record, then proxy (if allowed) one tool call for ``task``."""
        try:
            decision = decide(self.catalogue, name, arguments)
        except Exception:
            # A decision that cannot be made is a denial, and it is recorded like any other.
            logger.exception("policy evaluation failed for %s (task %s)", target_for(name), task.task_id)
            decision = Decision(False, name, MCP_POLICY_ERROR, "the gateway could not evaluate the call")
        detail = self._detail(decision)
        ids = {"task_id": task.task_id, "actor": task.actor, "agent": task.agent}

        if not decision.allowed:
            try:
                self.evidence.tool_call(
                    **ids, decision=DECISION_DENY, target=decision.target, reason=decision.reason, detail=detail
                )
            except (EvidenceError, OSError):
                # The call is denied either way. Losing the record must not turn it into an allow.
                logger.exception("could not record denial of %s for task %s", decision.target, task.task_id)
            raise MCPError(
                GATEWAY_DENIED,
                f"denied by the MCP gateway: {decision.reason}: {bounded_text(decision.message, MAX_MESSAGE)}",
                {"reason": decision.reason, "target": decision.target},
            )

        try:
            self.evidence.tool_call(**ids, decision=DECISION_ALLOW, target=decision.target, detail=detail)
        except (EvidenceError, OSError) as exc:
            logger.error("not proxying %s: the allow decision could not be recorded: %s", decision.target, exc)
            raise MCPError(
                GATEWAY_EVIDENCE_UNAVAILABLE,
                "the gateway could not record the decision, so the call was not made",
                {"reason": MCP_EVIDENCE_UNAVAILABLE, "target": decision.target},
            ) from exc

        assert decision.server_id is not None and decision.tool_name is not None
        server = self.catalogue.servers[decision.server_id]
        result = await self._proxy(server, decision.tool_name, arguments, decision.target)
        return sanitise_result(result)

    def _detail(self, decision: Decision) -> dict[str, Any]:
        # server/tool come from the task's name when it is denied: bound them.
        detail: dict[str, Any] = {
            "server": None if decision.server_id is None else bounded_text(decision.server_id, MAX_QUALIFIED_NAME),
            "tool": None if decision.tool_name is None else bounded_text(decision.tool_name, MAX_QUALIFIED_NAME),
            "catalogue_version": self.catalogue.version,
            "catalogue_sha256": self.catalogue.sha256,
        }
        server = None if decision.server_id is None else self.catalogue.server(decision.server_id)
        if server is not None:
            detail["server_version"] = server.version
        if not decision.allowed:
            detail["message"] = bounded_text(decision.message, MAX_MESSAGE)
        if decision.target != TARGET_PREFIX + decision.name:
            # The target was cut or escaped, so it no longer identifies the name on its own.
            detail["name_altered"] = True
            detail["name_sha256"] = hashlib.sha256(decision.name.encode("utf-8", "surrogatepass")).hexdigest()
        return detail

    def _launch_params(self, server: CatalogueServer) -> StdioServerParameters:
        launch = server.launch
        return StdioServerParameters(
            command=self.python,
            args=["-m", launch.module, *launch.args],
            env={"PYTHONPATH": str(REPO_ROOT), **self.upstream_env},
            cwd=str(REPO_ROOT),
        )

    async def _proxy(
        self, server: CatalogueServer, tool_name: str, arguments: Mapping[str, Any] | None, target: str
    ) -> types.CallToolResult:
        request = types.CallToolRequest(
            params=types.CallToolRequestParams(name=tool_name, arguments=None if arguments is None else dict(arguments))
        )
        try:
            with anyio.fail_after(self.upstream_timeout_s):
                async with Client(
                    self._launch_params(server),
                    cache=None,
                    read_timeout_seconds=self.upstream_timeout_s,
                    client_info=types.Implementation(name=GATEWAY_NAME, version=self.catalogue.version),
                ) as client:
                    # send_request, not call_tool: ClientSession.call_tool would
                    # ask the server for its tool list to validate the result,
                    # and the gateway never introspects a server.
                    return await client.session.send_request(request, types.CallToolResult)
        except MCPError as exc:
            raise MCPError(
                GATEWAY_UPSTREAM_ERROR,
                f"registered server {server.id!r} returned an error (code {exc.code})",
                {"reason": MCP_UPSTREAM_ERROR, "target": target, "upstream_code": exc.code},
            ) from exc
        except Exception as exc:  # spawn failure, timeout, protocol violation, malformed result
            logger.warning("upstream %s failed for %s: %r", server.id, target, exc)
            raise MCPError(
                GATEWAY_UPSTREAM_ERROR,
                f"registered server {server.id!r} is unavailable",
                {"reason": MCP_UPSTREAM_ERROR, "target": target},
            ) from exc

    # -- serving -------------------------------------------------------------------

    def server(self, task: TaskContext) -> Server[Any]:
        """An MCP server bound to one task: what the task connects to."""

        async def on_list_tools(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
            return self.list_tools()

        async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            return await self.call(task, params.name, params.arguments)

        return Server(
            GATEWAY_NAME,
            version=self.catalogue.version,
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
            get_tool_input_schema=self.input_schema,
        )

    def streamable_http_app(self, task: TaskContext, *, host: str = "127.0.0.1") -> Starlette:
        """The task-bound server over MCP streamable HTTP (one TCP port, path ``/mcp``)."""
        return self.server(task).streamable_http_app(host=host)


__all__ = [
    "DENIAL_REASONS",
    "GATEWAY_DENIED",
    "GATEWAY_EVIDENCE_UNAVAILABLE",
    "GATEWAY_NAME",
    "GATEWAY_UPSTREAM_ERROR",
    "MCP_ARGUMENTS_INVALID",
    "MCP_EVIDENCE_UNAVAILABLE",
    "MCP_POLICY_ERROR",
    "MCP_SERVER_NOT_CATALOGUED",
    "MCP_TARGET_MALFORMED",
    "MCP_TOOL_NOT_REGISTERED",
    "MCP_UPSTREAM_ERROR",
    "MCP_UPSTREAM_RESULT_REJECTED",
    "TARGET_PREFIX",
    "Decision",
    "McpGateway",
    "TaskContext",
    "bounded_text",
    "decide",
    "sanitise_result",
    "target_for",
]
