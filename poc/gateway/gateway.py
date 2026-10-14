"""MCP gateway with approved-catalogue enforcement (R-MCP-ALLOWLIST, SAD section 7).

The gateway is the one MCP server an agent task talks to. Every server and tool
it knows of comes from the approved ``Catalogue``:

* ``tools/list`` is answered from the catalogue alone. Names, titles,
  descriptions and input schemas are the registered ones. The gateway never
  asks a server what tools it has, so no metadata a server supplies (its tool
  descriptions, instructions, ``_meta``) can reach the task.
* ``tools/call`` names a tool as ``<server id>__<tool name>``. ``decide`` checks
  the name against the catalogue and the arguments against the registered input
  schema (after refusing any ``NaN``/``Infinity`` in them, which numeric bounds
  would let through). A denial returns a JSON-RPC error (code
  ``GATEWAY_DENIED``) carrying a reason code, and the gateway contacts no
  server. An allowed call goes to the registered server, started as the
  catalogue's launch entry says.
* The upstream result is bounded and checked before anything of it goes back
  (``sanitise_result``). No upstream message may exceed ``max_result_bytes``
  (``BoundedStdioTransport``). A result that is not complete (e.g.
  ``input_required``), a content type that carries its own metadata (resource
  links, embedded resources), an image or audio block whose mime type is not
  registered (``IMAGE_MIME_TYPES``, ``AUDIO_MIME_TYPES``) or whose data is not
  base64, and structured content that fails the tool's registered
  ``output_schema`` are refused: the task gets ``GATEWAY_UPSTREAM_ERROR`` with
  ``MCP_UPSTREAM_RESULT_REJECTED``, never a rewritten success. Structured
  content goes back only once validated against a registered output schema;
  without one (or on an error result) it is dropped, and the drop is recorded
  (a second ``allow`` record, ``stage: result``, ``structured_dropped: true``).
  A result that does not parse as a tool result (an unknown content type, a
  spec-shaped ``InputRequiredResult``) is refused like any other. Of the rest,
  only content payloads and the error flag go back. Upstream ``_meta`` and
  annotations are dropped. Upstream-chosen tags are named only when they are
  known values; anything else is described, never quoted.
* Every decision, allow or deny, is appended to the evidence log as a
  ``tool_call`` record (R-EVIDENCE-CHAIN), and so is every refused result (a
  second record for the call: ``deny``, ``MCP_UPSTREAM_RESULT_REJECTED``,
  detail ``stage: result``). An allow is written *before* the call is proxied.
  If it cannot be written, the call is not made (fail closed). If the decision
  itself fails, or allows something the catalogue does not register, the call
  is denied and recorded as ``MCP_POLICY_ERROR``. Writes run in a worker thread
  (they ``fsync``), never on the event loop, shielded from cancellation, and
  one at a time per gateway, so numbers, timestamps and file order agree.
* Every record is numbered: ``detail.session`` names this gateway instance and
  ``detail.seq`` counts 1, 2, 3, ... per task. A record whose write fails (a
  denial or a refusal still stands) uses up its number, so reconciliation
  reports the hole (``evidence_gap``), and ``evidence_write_failures`` counts
  it for the operator.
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

import binascii
import hashlib
import logging
import math
import sys
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import anyio
import anyio.to_thread
import mcp_types as types
from jsonschema.exceptions import best_match
from mcp import Client, MCPError, StdioServerParameters
from mcp.server import Server
from pydantic import TypeAdapter
from starlette.applications import Starlette

from ..evidence import (
    DECISION_ALLOW,
    DECISION_DENY,
    DEFAULT_ACTOR,
    DEFAULT_AGENT,
    EvidenceError,
    EvidenceWriter,
    require_identity,
)
from ..evidence.schema import utc_now
from .catalogue import (
    MAX_QUALIFIED_NAME,
    REPO_ROOT,
    Catalogue,
    CatalogueServer,
    CatalogueTool,
    qualified_name,
    split_qualified_name,
)
from .upstream import BoundedStdioTransport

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

# Failure codes for allowed calls, returned to the task in the error data.
# A refused result is recorded (a second tool_call record for the call, reason
# MCP_UPSTREAM_RESULT_REJECTED); an upstream that fails or times out is not:
# the write-ahead allow record is the evidence.
MCP_UPSTREAM_ERROR = "MCP_UPSTREAM_ERROR"
MCP_UPSTREAM_RESULT_REJECTED = "MCP_UPSTREAM_RESULT_REJECTED"
MCP_EVIDENCE_UNAVAILABLE = "MCP_EVIDENCE_UNAVAILABLE"
STAGE_RESULT = "result"  # detail.stage of a refused-result record

TARGET_PREFIX = "mcp:"
MAX_TARGET_NAME = 200  # the recorded target name is cut to this many characters (after escaping)
MAX_MESSAGE = 300  # decision messages are truncated to this where recorded or echoed

DEFAULT_UPSTREAM_TIMEOUT_S = 30.0
DEFAULT_MAX_RESULT_BYTES = 1024 * 1024  # one upstream JSON-RPC message (stdout line) at most

# The only media types an image/audio block may carry to the task (exact strings).
IMAGE_MIME_TYPES = frozenset({"image/gif", "image/jpeg", "image/png", "image/webp"})
AUDIO_MIME_TYPES = frozenset({"audio/mpeg", "audio/ogg", "audio/wav"})
RESULT_COMPLETE = "complete"  # the only result_type passed to the task
# How a tools/call answer is parsed: a spec-shaped InputRequiredResult (no
# content) parses as itself and is refused, rather than failing to parse.
_UPSTREAM_RESULT: TypeAdapter[types.CallToolResult | types.InputRequiredResult] = TypeAdapter(
    types.CallToolResult | types.InputRequiredResult
)
# Upstream-chosen tags the gateway may name in a message. Anything else is
# described, never quoted, in what goes to the task or the evidence log.
_NAMEABLE_RESULT_TYPES = types.CORE_RESULT_TYPES
_NAMEABLE_BLOCK_TYPES = frozenset({"resource_link", "resource"})
_MAX_UPSTREAM_CODE = 2**31  # an upstream JSON-RPC error code outside +-2**31 is not echoed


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
        # The evidence schema's rule: these become every record's identity fields.
        require_identity(self.task_id, self.actor, self.agent)  # EvidenceError, a ValueError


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


def has_non_finite_number(value: Any) -> bool:
    """Whether a ``NaN`` or infinite float appears anywhere in ``value``.

    Iterative, and each container is visited once, so neither deep nesting nor
    a shared or cyclic structure (possible only in-process) can break it.
    """
    stack = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            if not math.isfinite(item):
                return True
        elif isinstance(item, (Mapping, list, tuple)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            stack.extend(item.values() if isinstance(item, Mapping) else item)
    return False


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
    if has_non_finite_number(args):
        # jsonschema compares NaN as within any minimum/maximum, so it never reaches validation.
        return Decision(
            False, name, MCP_ARGUMENTS_INVALID, "arguments contain a non-finite number (NaN or Infinity)",
            server_id, tool_name,
        )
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


def _sole_cause(exc: Exception) -> Exception:
    """``exc`` with single-member exception groups unwrapped (the SDK's task groups
    wrap an upstream error response once per level)."""
    while isinstance(exc, ExceptionGroup) and len(exc.exceptions) == 1 and isinstance(exc.exceptions[0], Exception):
        exc = exc.exceptions[0]
    return exc


class ResultRefused(MCPError):
    """An upstream result the gateway will not pass to the task.

    ``why`` names the rule that refused it. It never quotes upstream values
    beyond a bounded result type or block type.
    """

    def __init__(self, why: str) -> None:
        self.why = bounded_text(why, MAX_MESSAGE)
        super().__init__(
            GATEWAY_UPSTREAM_ERROR,
            f"the gateway refused the upstream result: {self.why}",
            {"reason": MCP_UPSTREAM_RESULT_REJECTED},
        )


def _check_binary(kind: str, data: Any, mime_type: Any, registered: frozenset[str]) -> None:
    if not isinstance(mime_type, str) or mime_type not in registered:
        raise ResultRefused(f"{kind} content with a mime type the gateway does not register")
    try:
        binascii.a2b_base64(data, strict_mode=True)
    except (binascii.Error, ValueError, TypeError):
        raise ResultRefused(f"{kind} content whose data is not base64") from None


def _sanitise_block(block: Any) -> types.TextContent | types.ImageContent | types.AudioContent:
    """Copy a content block's payload only; upstream ``_meta``/annotations are dropped."""
    if isinstance(block, types.TextContent):
        return types.TextContent(type="text", text=block.text)
    if isinstance(block, types.ImageContent):
        _check_binary("image", block.data, block.mime_type, IMAGE_MIME_TYPES)
        return types.ImageContent(type="image", data=block.data, mime_type=block.mime_type)
    if isinstance(block, types.AudioContent):
        _check_binary("audio", block.data, block.mime_type, AUDIO_MIME_TYPES)
        return types.AudioContent(type="audio", data=block.data, mime_type=block.mime_type)
    kind = getattr(block, "type", None)
    named = repr(kind) if kind in _NAMEABLE_BLOCK_TYPES else "unsupported"
    raise ResultRefused(f"upstream returned a {named} content block, which the gateway does not pass through")


# Why structured content was dropped rather than passed (recorded as detail.structured_dropped).
DROPPED_NO_OUTPUT_SCHEMA = "no output_schema is registered for the tool"
DROPPED_ERROR_RESULT = "the result is an error result"


def _checked_structured_content(result: types.CallToolResult, tool: CatalogueTool | None) -> tuple[Any, str | None]:
    """The structured content the task may see, validated, and why any was dropped.

    Returns ``(content, None)`` when it passes (or there was none), and
    ``(None, why)`` when the upstream sent structured content the gateway has
    nothing to validate against. The caller records the drop.
    """
    if result.is_error or tool is None or tool.output_validator is None:
        if result.structured_content is None:
            return None, None
        return None, DROPPED_ERROR_RESULT if result.is_error else DROPPED_NO_OUTPUT_SCHEMA
    structured = result.structured_content
    if structured is None:
        raise ResultRefused("no structured content, although the catalogue registers an output schema for the tool")
    try:
        if has_non_finite_number(structured):
            raise ResultRefused("structured content contains a non-finite number (NaN or Infinity)")
        error = best_match(tool.output_validator.iter_errors(structured))
    except ResultRefused:
        raise
    except Exception:  # RecursionError on deep nesting, a validator failure, ...
        raise ResultRefused("structured content could not be validated against the registered output schema") from None
    if error is not None:
        # The schema path comes from the catalogue; the error message would quote upstream values.
        schema_path = "/".join(str(part) for part in error.absolute_schema_path)
        raise ResultRefused(
            f"structured content violates the registered output schema: {error.validator} rule at schema path "
            f"/{schema_path}"
        )
    return structured, None


def check_result(
    result: types.CallToolResult | types.InputRequiredResult, tool: CatalogueTool | None = None
) -> tuple[types.CallToolResult, str | None]:
    """The part of an upstream result that may reach the task, and why structured content was dropped.

    Raises ``ResultRefused`` instead of returning anything partial or rewritten
    (see the module doc for the rules). ``tool`` is the registered tool: its
    ``output_schema``, if any, is what structured content must satisfy.
    """
    if not isinstance(result, types.CallToolResult) or result.result_type != RESULT_COMPLETE:
        kind = getattr(result, "result_type", None)
        named = repr(kind) if kind in _NAMEABLE_RESULT_TYPES else "an unrecognised"
        raise ResultRefused(f"the upstream sent {named} result type, not a complete result")
    content = [_sanitise_block(b) for b in result.content]
    structured, dropped = _checked_structured_content(result, tool)
    return types.CallToolResult(content=content, structured_content=structured, is_error=result.is_error), dropped


def sanitise_result(
    result: types.CallToolResult | types.InputRequiredResult, tool: CatalogueTool | None = None
) -> types.CallToolResult:
    """``check_result`` without the drop reason: what the task may see."""
    return check_result(result, tool)[0]


class McpGateway:
    """Enforces the catalogue, records every decision, proxies allowed calls.

    ``evidence`` is required: a gateway that cannot record its decisions does
    not proxy (see ``call``). ``upstream_env`` is extra environment for every
    upstream server process. It is operator configuration, and the PoC's demo
    servers need none. ``max_result_bytes`` bounds every message an upstream
    sends. ``evidence_write_failures`` counts records that could not be written.
    """

    def __init__(
        self,
        catalogue: Catalogue,
        evidence: EvidenceWriter,
        *,
        upstream_env: Mapping[str, str] | None = None,
        upstream_timeout_s: float = DEFAULT_UPSTREAM_TIMEOUT_S,
        max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
        python: str = sys.executable,
    ) -> None:
        if not upstream_timeout_s > 0:
            raise ValueError("upstream_timeout_s must be > 0")
        if not max_result_bytes > 0:
            raise ValueError("max_result_bytes must be > 0")
        self.catalogue = catalogue
        self.evidence = evidence
        self.upstream_env = dict(upstream_env or {})
        self.upstream_timeout_s = upstream_timeout_s
        self.max_result_bytes = max_result_bytes
        self.python = python
        self.session = uuid.uuid4().hex  # detail.session: numbers records of this instance
        self.evidence_write_failures = 0
        self._seq: dict[str, int] = {}
        # Held, in the worker thread, across numbering, timestamping and writing one
        # record, so seq order, timestamp order and file order agree. A thread lock,
        # not an event-loop lock: it binds to no loop and the write runs in a thread.
        self._write_lock = threading.Lock()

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
                    output_schema=tool.output_schema_copy(),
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
        registered: tuple[CatalogueServer, CatalogueTool] | None = None
        try:
            decision = decide(self.catalogue, name, arguments)
            if decision.allowed:
                registered = self._registered(decision)
                if registered is None:
                    raise RuntimeError("the decision allows a tool the catalogue does not register")
        except Exception:
            # A decision that cannot be made is a denial, and it is recorded like any other.
            logger.exception("policy evaluation failed for %s (task %s)", target_for(name), task.task_id)
            decision = Decision(False, name, MCP_POLICY_ERROR, "the gateway could not evaluate the call")
        detail = self._detail(decision)

        if not decision.allowed or registered is None:
            # The call is denied either way. Losing the record must not turn it into an allow.
            await self._record_or_count(task, DECISION_DENY, decision.target, decision.reason, detail)
            raise MCPError(
                GATEWAY_DENIED,
                f"denied by the MCP gateway: {decision.reason}: {bounded_text(decision.message, MAX_MESSAGE)}",
                {"reason": decision.reason, "target": decision.target},
            )

        try:
            await self._record(task, DECISION_ALLOW, decision.target, None, detail)
        except (EvidenceError, OSError) as exc:
            logger.error("not proxying %s: the allow decision could not be recorded: %s", decision.target, exc)
            raise MCPError(
                GATEWAY_EVIDENCE_UNAVAILABLE,
                "the gateway could not record the decision, so the call was not made",
                {"reason": MCP_EVIDENCE_UNAVAILABLE, "target": decision.target},
            ) from exc

        server, tool = registered
        try:
            result = await self._proxy(server, tool.name, arguments, decision.target)
            try:
                checked, dropped = check_result(result, tool)
            except ResultRefused:
                raise
            except Exception as exc:  # a check that cannot run refuses, like one that fails
                logger.exception("checking the result of %s failed", decision.target)
                raise ResultRefused("the gateway could not check the result") from exc
        except ResultRefused as refused:
            # Recorded, then refused: the task never sees any part of the result.
            await self._record_or_count(
                task, DECISION_DENY, decision.target, MCP_UPSTREAM_RESULT_REJECTED,
                {**detail, "stage": STAGE_RESULT, "message": refused.why},
            )
            raise MCPError(
                GATEWAY_UPSTREAM_ERROR,
                f"registered server {server.id!r} returned a result the gateway refused: {refused.why}",
                {"reason": MCP_UPSTREAM_RESULT_REJECTED, "target": decision.target},
            ) from None
        if dropped is not None:
            # Not silent: the task gets the result without structured content, and the log says so.
            await self._record_or_count(
                task, DECISION_ALLOW, decision.target, None,
                {**detail, "stage": STAGE_RESULT, "structured_dropped": True,
                 "message": f"structured content dropped: {dropped}"},
            )
        return checked

    def _registered(self, decision: Decision) -> tuple[CatalogueServer, CatalogueTool] | None:
        """The catalogue entries an allow decision names, or ``None`` if it names none."""
        if decision.server_id is None or decision.tool_name is None:
            return None
        server = self.catalogue.server(decision.server_id)
        tool = None if server is None else server.tools.get(decision.tool_name)
        return None if server is None or tool is None else (server, tool)

    async def _record(
        self, task: TaskContext, decision: str, target: str, reason: str | None, detail: dict[str, Any]
    ) -> None:
        """Append one numbered tool_call record, in a worker thread (the write fsyncs).

        Shielded from cancellation: a task that cancels its request (or drops
        its connection) cannot stop a decision being recorded once it is made.
        In the thread, under ``_write_lock``, the record takes the next number
        and its timestamp and is written, so concurrent records reach the file
        in number and timestamp order. A write that fails still uses up its
        number and leaves a hole reconciliation reports.
        """

        def write() -> None:
            with self._write_lock:
                seq = self._seq.get(task.task_id, 0) + 1
                self._seq[task.task_id] = seq
                self.evidence.tool_call(
                    task_id=task.task_id, actor=task.actor, agent=task.agent,
                    decision=decision, target=target, reason=reason,
                    detail={**detail, "session": self.session, "seq": seq}, ts=utc_now(),
                )

        try:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(write)
        except Exception as exc:
            self.evidence_write_failures += 1
            if isinstance(exc, (EvidenceError, OSError)):
                raise
            # Any other failure is a lost record too: one exception type for every caller.
            raise EvidenceError(f"evidence write failed: {type(exc).__name__}") from exc

    async def _record_or_count(
        self, task: TaskContext, decision: str, target: str, reason: str | None, detail: dict[str, Any]
    ) -> None:
        """``_record`` for a denial or refusal, which stands whether or not it is recorded."""
        try:
            await self._record(task, decision, target, reason, detail)
        except (EvidenceError, OSError):
            logger.exception(
                "could not record %s of %s for task %s (%d evidence write failure(s) so far; reconcile reports the gap)",
                reason, target, task.task_id, self.evidence_write_failures,
            )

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
    ) -> types.CallToolResult | types.InputRequiredResult:
        request = types.CallToolRequest(
            params=types.CallToolRequestParams(name=tool_name, arguments=None if arguments is None else dict(arguments))
        )
        transport = BoundedStdioTransport(self._launch_params(server), self.max_result_bytes)
        unparseable: Exception | None = None
        try:
            with anyio.fail_after(self.upstream_timeout_s):
                async with Client(
                    transport,
                    cache=None,
                    read_timeout_seconds=self.upstream_timeout_s,
                    client_info=types.Implementation(name=GATEWAY_NAME, version=self.catalogue.version),
                ) as client:
                    # send_request, not call_tool: ClientSession.call_tool would
                    # ask the server for its tool list to validate the result,
                    # and the gateway never introspects a server.
                    try:
                        return await client.session.send_request(request, _UPSTREAM_RESULT)
                    except MCPError:
                        raise  # an error response, a timeout or a closed connection: no result arrived
                    except (ValueError, TypeError) as exc:  # pydantic's ValidationError is a ValueError
                        # A result arrived that does not parse as a tool result (an
                        # unknown content type, a malformed body). Kept, not raised
                        # here, so the session's own exit cannot re-wrap it. Any
                        # other failure is a transport failure: MCP_UPSTREAM_ERROR.
                        unparseable = exc
            if unparseable is not None:
                raise ResultRefused("the upstream result does not parse as a tool result") from unparseable
        except ResultRefused:
            raise
        except Exception as caught:  # never cancellation: that is a BaseException and propagates
            if transport.overflowed:
                raise ResultRefused(f"an upstream message exceeded {self.max_result_bytes} bytes") from caught
            exc = _sole_cause(caught)
            if isinstance(exc, MCPError):
                code = exc.code if isinstance(exc.code, int) and abs(exc.code) < _MAX_UPSTREAM_CODE else None
                raise MCPError(
                    GATEWAY_UPSTREAM_ERROR,
                    f"registered server {server.id!r} returned an error",
                    {"reason": MCP_UPSTREAM_ERROR, "target": target, "upstream_code": code},
                ) from exc
            # spawn failure, timeout, protocol violation
            logger.warning("upstream %s failed for %s: %s", server.id, target, bounded_text(repr(exc), MAX_MESSAGE))
            raise MCPError(
                GATEWAY_UPSTREAM_ERROR,
                f"registered server {server.id!r} is unavailable",
                {"reason": MCP_UPSTREAM_ERROR, "target": target},
            ) from exc

    # -- serving -------------------------------------------------------------------

    def server(self, task: TaskContext) -> Server[Any]:
        """An MCP server bound to one task: what the task connects to.

        Known gap (info, not fixed): over streamable HTTP the SDK checks any
        ``Mcp-Param-*`` request headers against the tool's input schema before
        ``on_call_tool`` runs, and can answer 400 without the gateway seeing
        the call, so no evidence record is written. This matters only for a
        schema that declares ``x-mcp-header``; no catalogued schema does.
        """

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
    "AUDIO_MIME_TYPES",
    "DEFAULT_MAX_RESULT_BYTES",
    "DENIAL_REASONS",
    "GATEWAY_DENIED",
    "GATEWAY_EVIDENCE_UNAVAILABLE",
    "GATEWAY_NAME",
    "GATEWAY_UPSTREAM_ERROR",
    "IMAGE_MIME_TYPES",
    "MCP_ARGUMENTS_INVALID",
    "MCP_EVIDENCE_UNAVAILABLE",
    "MCP_POLICY_ERROR",
    "MCP_SERVER_NOT_CATALOGUED",
    "MCP_TARGET_MALFORMED",
    "MCP_TOOL_NOT_REGISTERED",
    "MCP_UPSTREAM_ERROR",
    "MCP_UPSTREAM_RESULT_REJECTED",
    "STAGE_RESULT",
    "TARGET_PREFIX",
    "Decision",
    "McpGateway",
    "ResultRefused",
    "TaskContext",
    "bounded_text",
    "check_result",
    "decide",
    "has_non_finite_number",
    "sanitise_result",
    "target_for",
]
