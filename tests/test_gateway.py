"""Acceptance + unit tests for the MCP gateway (WI#9).

Requirement:
  REQ-4 R-MCP-ALLOWLIST  the gateway proxies only servers and tools registered in
                         the approved catalogue (``catalogue/mcp-catalogue.json``),
                         denies everything else with a reason code recorded as a
                         security event, and serves tool metadata from the
                         catalogue only, never from a live server.

The agent task is an in-process MCP client connected to the gateway's
task-bound server. Upstream servers are real stdio subprocesses
(``poc.gateway.demo_server``). The pair ``demo-echo`` (catalogued) and
``rogue-echo`` (identical code, not catalogued) shows that the catalogue decides,
not the server. One test serves the gateway over TCP (streamable HTTP) from a
local subprocess. Running the gateway in a container belongs to WI#11/WI#13.
No test here needs Docker.
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp import Client, MCPError, StdioServerParameters

from poc.evidence import DECISION_ALLOW, DECISION_DENY, EVENT_TOOL_CALL, EvidenceWriter, read_records, reconcile_file
from poc.gateway import (
    DEFAULT_CATALOGUE_PATH,
    GATEWAY_DENIED,
    GATEWAY_EVIDENCE_UNAVAILABLE,
    GATEWAY_UPSTREAM_ERROR,
    MAX_QUALIFIED_NAME,
    MCP_ARGUMENTS_INVALID,
    MCP_EVIDENCE_UNAVAILABLE,
    MCP_POLICY_ERROR,
    MCP_SERVER_NOT_CATALOGUED,
    MCP_TARGET_MALFORMED,
    MCP_TOOL_NOT_REGISTERED,
    MCP_UPSTREAM_ERROR,
    MCP_UPSTREAM_RESULT_REJECTED,
    CatalogueError,
    McpGateway,
    TaskContext,
    decide,
    load_catalogue,
    parse_catalogue,
    sanitise_result,
    split_qualified_name,
)
from poc.gateway.catalogue import REPO_ROOT, SCHEMA_DIALECT, schema_validator
from poc.gateway.demo_server import CALL_LOG_ENV, LIVE_METADATA_MARKER, UNREGISTERED_TOOL

ACTOR = "user:gateway-test"
AGENT = "agent-gateway-test"
APPROVED = "demo-echo"
ROGUE = "rogue-echo"


# -- helpers -------------------------------------------------------------------


def catalogue_doc() -> dict[str, Any]:
    """The repo catalogue as a JSON document (a fresh copy per call)."""
    return json.loads(DEFAULT_CATALOGUE_PATH.read_text())


def catalogue_from(doc: dict[str, Any]):
    return parse_catalogue(json.dumps(doc).encode(), source="<test>")


def with_rogue_registered(doc: dict[str, Any]) -> dict[str, Any]:
    """A test-only catalogue that also registers the rogue server, as an entry
    identical to the approved one apart from its id."""
    rogue = json.loads(json.dumps(doc["servers"][0]))
    rogue["id"] = ROGUE
    rogue["launch"]["args"] = ["--identity", ROGUE]
    doc["servers"].append(rogue)
    return doc


def read_calls(path: Path) -> list[dict[str, Any]]:
    """What the demo servers were asked (written by the servers, not the gateway)."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def run_as_task(gateway: McpGateway, task: TaskContext, steps):
    """Connect to the gateway as the agent task and run ``steps(client)``."""

    async def main():
        async with Client(gateway.server(task)) as client:
            return await steps(client)

    return anyio.run(main)


def call_as_task(gateway: McpGateway, task: TaskContext, name: str, arguments: dict[str, Any] | None):
    """One tool call; returns the ``CallToolResult`` or the ``MCPError`` raised."""

    async def steps(client: Client):
        try:
            return await client.call_tool(name, arguments)
        except MCPError as exc:
            return exc

    return run_as_task(gateway, task, steps)


def direct_call(identity: str, tool: str, arguments: dict[str, Any], call_log: Path) -> types.CallToolResult:
    """Call a demo server directly, bypassing the gateway (test harness only)."""
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "poc.gateway.demo_server", "--identity", identity],
        env={"PYTHONPATH": str(REPO_ROOT), CALL_LOG_ENV: str(call_log)},
        cwd=str(REPO_ROOT),
    )

    async def main():
        async with Client(params, cache=None) as client:
            req = types.CallToolRequest(params=types.CallToolRequestParams(name=tool, arguments=arguments))
            return await client.session.send_request(req, types.CallToolResult)

    return anyio.run(main)


def tool_calls(log: Path) -> list:
    return [r for r in read_records(log) if r.event == EVENT_TOOL_CALL]


def assert_denied(outcome: Any, reason: str) -> None:
    assert isinstance(outcome, MCPError), f"expected a denial, got {outcome!r}"
    assert outcome.code == GATEWAY_DENIED
    assert outcome.data["reason"] == reason


# -- fixtures ------------------------------------------------------------------


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "evidence.jsonl"


@pytest.fixture
def call_log(tmp_path: Path) -> Path:
    return tmp_path / "upstream-calls.jsonl"


@pytest.fixture
def task() -> TaskContext:
    return TaskContext(task_id="task-gw-1", actor=ACTOR, agent=AGENT)


@pytest.fixture
def gateway(log: Path, call_log: Path) -> McpGateway:
    """The gateway enforcing the repo's real catalogue, unmodified."""
    return McpGateway(load_catalogue(), EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)})


# -- the catalogue (the trust boundary itself) ------------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_repo_catalogue_registers_exactly_the_demo_server():
    catalogue = load_catalogue()
    assert set(catalogue.servers) == {APPROVED}
    server = catalogue.servers[APPROVED]
    assert set(server.tools) == {"echo"}
    assert server.launch.module == "poc.gateway.demo_server"
    assert server.launch.args == ("--identity", APPROVED)
    assert catalogue.version and server.version
    assert len(catalogue.sha256) == 64
    assert ROGUE not in catalogue.servers


def _mutate(path: str, value: Any):
    def apply(doc):
        target = doc
        keys = path.split(".")
        for key in keys[:-1]:
            target = target[int(key)] if key.isdigit() else target[key]
        last = keys[-1]
        if value is KeyError:
            del target[last]
        else:
            target[int(last) if last.isdigit() else last] = value
        return doc

    return apply


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_mutate("unexpected", True), id="unknown-top-level-key"),
        pytest.param(_mutate("catalogue_version", KeyError), id="no-version"),
        pytest.param(_mutate("servers.0.endpoint", "http://anywhere"), id="unknown-server-key"),
        pytest.param(_mutate("servers.0.id", "demo_echo"), id="server-id-with-underscore"),
        pytest.param(_mutate("servers.0.id", "Demo-Echo"), id="server-id-uppercase"),
        pytest.param(_mutate("servers.0.id", "demo-echo\n"), id="server-id-trailing-newline"),
        pytest.param(_mutate("servers.0.id", "a" * (MAX_QUALIFIED_NAME - 5)), id="qualified-name-too-long"),
        pytest.param(_mutate("servers.0.launch.transport", "http"), id="unsupported-transport"),
        pytest.param(_mutate("servers.0.launch.module", "os; rm -rf /"), id="module-not-a-module-name"),
        pytest.param(_mutate("servers.0.launch.module", "poc.gateway.demo_server\n"), id="module-trailing-newline"),
        pytest.param(_mutate("servers.0.launch.args", "--identity demo-echo"), id="args-not-a-list"),
        pytest.param(_mutate("servers.0.tools", []), id="no-tools"),
        pytest.param(_mutate("servers.0.tools.0.name", "bad name"), id="tool-name-invalid"),
        pytest.param(_mutate("servers.0.tools.0.name", "echo\n"), id="tool-name-trailing-newline"),
        pytest.param(_mutate("servers.0.tools.0.description", ""), id="tool-description-empty"),
        pytest.param(_mutate("servers.0.tools.0.input_schema", {"type": "string"}), id="schema-not-object"),
        pytest.param(
            _mutate("servers.0.tools.0.input_schema", {"type": "object", "properties": 3}), id="schema-invalid"
        ),
        pytest.param(_mutate("servers.0.tools.0.annotations", {}), id="unknown-tool-key"),
        pytest.param(lambda d: {**d, "servers": d["servers"] * 2}, id="duplicate-server"),
        pytest.param(
            lambda d: _mutate("servers.0.tools", d["servers"][0]["tools"] * 2)(d), id="duplicate-tool"
        ),
    ],
)
def test_req4_catalogue_fails_closed_on_anything_it_does_not_understand(mutate):
    with pytest.raises(CatalogueError):
        catalogue_from(mutate(catalogue_doc()))


@pytest.fixture
def no_url_fetches(monkeypatch):
    """Fail the test if anything tries to fetch a URL (http, https or file)."""
    fetched: list[Any] = []

    def refuse(*args: Any, **kwargs: Any):
        fetched.append(args)
        raise AssertionError(f"unexpected fetch: {args!r}")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    return fetched


def _with_text_schema(**text_schema: Any) -> dict[str, Any]:
    doc = catalogue_doc()
    doc["servers"][0]["tools"][0]["input_schema"]["properties"]["text"] = text_schema
    return doc


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    "ref",
    [
        pytest.param({"$ref": "http://schemas.example.invalid/text.json"}, id="http-ref"),
        pytest.param({"$ref": "https://schemas.example.invalid/text.json"}, id="https-ref"),
        pytest.param({"$ref": "file:///etc/passwd"}, id="file-ref"),
        pytest.param({"$ref": "text.json"}, id="relative-ref"),
        pytest.param({"$dynamicRef": "http://schemas.example.invalid/text.json#meta"}, id="remote-dynamic-ref"),
        pytest.param({"allOf": [{"$ref": "file:///tmp/x.json"}]}, id="nested-file-ref"),
    ],
)
def test_req4_catalogue_rejects_schema_references_outside_the_catalogue(ref, no_url_fetches):
    """Argument rules must live in the catalogue bytes, which the digest covers."""
    with pytest.raises(CatalogueError, match="local"):
        catalogue_from(_with_text_schema(**ref))
    assert no_url_fetches == []


def test_local_schema_references_still_enforce(no_url_fetches):
    doc = _with_text_schema(**{"$ref": "#/$defs/text"})
    doc["servers"][0]["tools"][0]["input_schema"]["$defs"] = {"text": {"type": "string", "maxLength": 3}}
    catalogue = catalogue_from(doc)
    assert decide(catalogue, "demo-echo__echo", {"text": "abc"}).allowed
    assert decide(catalogue, "demo-echo__echo", {"text": "abcd"}).reason == MCP_ARGUMENTS_INVALID
    assert no_url_fetches == []


# Every reference is local ("#..."), but the nested $id rebases "#" onto a file
# URI. A validator that may retrieve references would read /etc/hosts.
HIDDEN_ID_SCHEMA: dict[str, Any] = {
    "type": "object",
    "$ref": "#/x-hidden",
    "x-hidden": {"properties": {"text": {"$id": "file:///etc/hosts", "$ref": "#"}}},
}


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    "schema",
    [
        pytest.param(HIDDEN_ID_SCHEMA, id="hidden-id-rebases-local-ref"),
        pytest.param({"type": "object", "$id": "https://schemas.example.invalid/s.json"}, id="root-id"),
        pytest.param({"type": "object", "properties": {"text": {"$anchor": "t"}}}, id="anchor"),
        pytest.param({"type": "object", "properties": {"text": {"$dynamicAnchor": "t"}}}, id="dynamic-anchor"),
        pytest.param(
            {"type": "object", "$defs": {"t": {"$schema": "http://json-schema.org/draft-04/schema#"}}},
            id="nested-schema-keyword",
        ),
        # A root $schema naming an older dialect makes draft-04/03 "id" an identifier
        # once a "#" reference re-enters the root.
        pytest.param(
            {
                "$schema": "http://json-schema.org/draft-04/schema#",
                "type": "object",
                "allOf": [{"id": "file:///etc/hosts", "allOf": [{"$ref": "#"}]}],
            },
            id="draft-04-root-dialect-id-in-allof",
        ),
        pytest.param(
            {
                "$schema": "http://json-schema.org/draft-04/schema#",
                "type": "object",
                "properties": {
                    "a": {"$ref": "#"},
                    "b": {"id": "file:///etc/hosts", "properties": {"c": {"$ref": "#"}}},
                },
            },
            id="draft-04-root-dialect-id-in-properties",
        ),
        pytest.param(
            {
                "$schema": "http://json-schema.org/draft-03/schema#",
                "type": "object",
                "extends": {"id": "file:///etc/hosts", "extends": {"$ref": "#"}},
            },
            id="draft-03-root-dialect-id-in-extends",
        ),
        pytest.param({"type": "object", "$schema": 2020}, id="root-schema-not-a-string"),
    ],
)
def test_req4_catalogue_rejects_schema_identifiers(schema, no_url_fetches):
    """A "#" reference must not be rebased onto anything outside the schema."""
    doc = catalogue_doc()
    doc["servers"][0]["tools"][0]["input_schema"] = schema
    with pytest.raises(CatalogueError, match="identifiers"):
        catalogue_from(doc)
    assert no_url_fetches == []


@pytest.mark.parametrize("dialect", [SCHEMA_DIALECT, SCHEMA_DIALECT + "#"])
def test_root_schema_keyword_is_still_accepted(dialect):
    doc = catalogue_doc()
    doc["servers"][0]["tools"][0]["input_schema"]["$schema"] = dialect
    assert decide(catalogue_from(doc), "demo-echo__echo", {"text": "hi"}).allowed


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_schema_validator_never_retrieves_a_reference(gateway, task, log, call_log, no_url_fetches):
    """Second line of defence, tested without the load checks: the validator the
    gateway builds resolves references against an empty registry, so a schema
    that slipped past the catalogue loader still cannot make the gateway fetch."""
    tool = gateway.catalogue.tool(APPROVED, "echo")
    object.__setattr__(tool, "validator", schema_validator(HIDDEN_ID_SCHEMA))

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert no_url_fetches == []
    assert_denied(outcome, MCP_POLICY_ERROR)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_POLICY_ERROR


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_loaded_catalogue_validates_with_the_empty_registry(
    monkeypatch, task, log, call_log, no_url_fetches
):
    """The loader itself builds the no-fetch validator: with the load-time walkers
    disabled, a schema whose "#" reference is rebased onto a file still cannot make
    the gateway fetch through the normal load path."""
    monkeypatch.setattr("poc.gateway.catalogue._identifier_keyword", lambda *args, **kwargs: None)
    monkeypatch.setattr("poc.gateway.catalogue._non_local_ref", lambda *args, **kwargs: None)
    doc = catalogue_doc()
    doc["servers"][0]["tools"][0]["input_schema"] = HIDDEN_ID_SCHEMA
    gateway = McpGateway(catalogue_from(doc), EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)})

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert no_url_fetches == []
    assert_denied(outcome, MCP_POLICY_ERROR)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_POLICY_ERROR


def _raw_catalogue() -> str:
    return DEFAULT_CATALOGUE_PATH.read_text()


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    ("old", "new"),
    [
        pytest.param('"id": "demo-echo",', '"id": "demo-echo", "id": "rogue-echo",', id="duplicate-id"),
        pytest.param(
            '"module": "poc.gateway.demo_server",',
            '"module": "poc.gateway.demo_server", "module": "os",',
            id="duplicate-module",
        ),
        pytest.param('"maxLength": 4096', '"maxLength": 4096, "maximum": NaN', id="nan-maximum"),
        pytest.param('"maxLength": 4096', '"maxLength": Infinity', id="infinity"),
        pytest.param('"maxLength": 4096', '"maxLength": 4096, "maximum": 1e400', id="float-overflow"),
        pytest.param('"maxLength": 4096', '"maxLength": 4096, "minimum": -1e400', id="negative-float-overflow"),
    ],
)
def test_req4_catalogue_json_must_be_plain(old, new):
    raw = _raw_catalogue()
    assert raw.count(old) == 1
    with pytest.raises(CatalogueError):
        parse_catalogue(raw.replace(old, new).encode(), source="<test>")


def test_catalogue_rejects_unreadable_or_non_json_files(tmp_path: Path):
    with pytest.raises(CatalogueError):
        load_catalogue(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(CatalogueError):
        load_catalogue(bad)


def test_catalogue_digest_tracks_the_exact_bytes():
    doc = catalogue_doc()
    a = catalogue_from(doc)
    doc["servers"][0]["tools"][0]["description"] += " (changed)"
    assert catalogue_from(doc).sha256 != a.sha256


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("demo-echo__echo", ("demo-echo", "echo")),
        ("demo-echo__a__b", ("demo-echo", "a__b")),
        ("echo", None),
        ("__echo", None),
        ("demo-echo__", None),
        ("", None),
    ],
)
def test_qualified_names_split_on_the_first_separator(name, expected):
    assert split_qualified_name(name) == expected


# -- decide(): the pure policy ------------------------------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    ("name", "arguments", "reason"),
    [
        ("demo-echo__echo", {"text": "hi"}, None),
        ("rogue-echo__echo", {"text": "hi"}, MCP_SERVER_NOT_CATALOGUED),
        (f"demo-echo__{UNREGISTERED_TOOL}", {"text": "hi"}, MCP_TOOL_NOT_REGISTERED),
        ("echo", {"text": "hi"}, MCP_TARGET_MALFORMED),
        ("demo-echo__echo", {"text": 5}, MCP_ARGUMENTS_INVALID),
        ("demo-echo__echo", {}, MCP_ARGUMENTS_INVALID),
        ("demo-echo__echo", {"text": "hi", "url": "http://exfil"}, MCP_ARGUMENTS_INVALID),
        ("demo-echo__echo", None, MCP_ARGUMENTS_INVALID),
    ],
)
def test_req4_decide_allows_only_registered_tools_with_conforming_arguments(name, arguments, reason):
    decision = decide(load_catalogue(), name, arguments)
    assert decision.allowed is (reason is None)
    assert decision.reason == reason
    assert decision.target == f"mcp:{name}"


def test_argument_denials_do_not_copy_argument_values():
    secret = "s3cr3t-value-" + "x" * 5000
    decision = decide(load_catalogue(), "demo-echo__echo", {"text": secret})
    assert decision.reason == MCP_ARGUMENTS_INVALID
    assert "s3cr3t" not in decision.message


@pytest.mark.parametrize(
    ("properties", "arguments"),
    [
        pytest.param(False, {"text": "hi", "s3cr3t-key": 1}, id="extra-key"),
        pytest.param({"type": "string"}, {"text": "hi", "s3cr3t-key": 1}, id="key-in-error-path"),
        pytest.param({"type": "string"}, {"text": "hi", "s3cr3t-key\u2028\n": 1}, id="key-with-line-breaks"),
    ],
)
def test_argument_denials_do_not_copy_argument_keys(task, log, properties, arguments):
    """A task-chosen property key must not become a write channel into the log."""
    doc = catalogue_doc()
    doc["servers"][0]["tools"][0]["input_schema"]["additionalProperties"] = properties
    gateway = McpGateway(catalogue_from(doc), EvidenceWriter(log))

    decision = decide(gateway.catalogue, "demo-echo__echo", arguments)
    assert decision.reason == MCP_ARGUMENTS_INVALID
    assert "s3cr3t" not in decision.message

    outcome = call_as_task(gateway, task, "demo-echo__echo", arguments)
    assert_denied(outcome, MCP_ARGUMENTS_INVALID)
    assert "s3cr3t" not in str(outcome) and "s3cr3t" not in json.dumps(outcome.data)
    assert "s3cr3t" not in log.read_text()
    [record] = tool_calls(log)
    assert record.reason == MCP_ARGUMENTS_INVALID


# -- Scenario: an approved tool call succeeds ------------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_approved_tool_call_is_proxied_to_the_registered_server(gateway, task, log, call_log):
    result = call_as_task(gateway, task, "demo-echo__echo", {"text": "hello"})

    assert isinstance(result, types.CallToolResult), result
    assert not result.is_error
    assert [b.text for b in result.content] == ["hello"]
    assert result.structured_content == {"text": "hello", "served_by": APPROVED}
    # The registered server itself handled it (its own log, not the gateway's).
    assert read_calls(call_log) == [{"identity": APPROVED, "method": "tools/call", "tool": "echo"}]

    [record] = tool_calls(log)
    assert record.task_id == task.task_id and record.actor == ACTOR and record.agent == AGENT
    assert record.decision == DECISION_ALLOW
    assert record.target == "mcp:demo-echo__echo"
    assert record.reason is None
    assert record.detail["server"] == APPROVED and record.detail["tool"] == "echo"
    assert record.detail["catalogue_sha256"] == gateway.catalogue.sha256
    assert "name_altered" not in record.detail and "name_sha256" not in record.detail


# -- Scenario: an uncatalogued server is denied ----------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_uncatalogued_server_is_denied_with_reason_and_security_event(gateway, task, log, call_log):
    outcome = call_as_task(gateway, task, "rogue-echo__echo", {"text": "hello"})

    assert_denied(outcome, MCP_SERVER_NOT_CATALOGUED)
    assert read_calls(call_log) == []  # no server was started or contacted
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY
    assert record.reason == MCP_SERVER_NOT_CATALOGUED
    assert record.target == "mcp:rogue-echo__echo"
    assert record.task_id == task.task_id


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_denial_is_catalogue_driven_not_server_driven(task, tmp_path, call_log):
    """The rogue server works and is the same code as the approved one. Only
    the catalogue entry decides the outcome."""
    # 1. Reached directly (as only this test harness can), the rogue server answers.
    direct = direct_call(ROGUE, "echo", {"text": "hi"}, call_log)
    assert direct.structured_content == {"text": "hi", "served_by": ROGUE}
    assert read_calls(call_log) == [{"identity": ROGUE, "method": "tools/call", "tool": "echo"}]
    call_log.unlink()

    # 2. Through the gateway with the approved catalogue: denied, never contacted.
    real_log = tmp_path / "real.jsonl"
    real = McpGateway(load_catalogue(), EvidenceWriter(real_log), upstream_env={CALL_LOG_ENV: str(call_log)})
    assert_denied(call_as_task(real, task, "rogue-echo__echo", {"text": "hi"}), MCP_SERVER_NOT_CATALOGUED)
    assert read_calls(call_log) == []

    # 3. Same request, same server, test catalogue that registers it: allowed.
    test_log = tmp_path / "test.jsonl"
    registered = McpGateway(
        catalogue_from(with_rogue_registered(catalogue_doc())),
        EvidenceWriter(test_log),
        upstream_env={CALL_LOG_ENV: str(call_log)},
    )
    result = call_as_task(registered, task, "rogue-echo__echo", {"text": "hi"})
    assert isinstance(result, types.CallToolResult), result
    assert result.structured_content == {"text": "hi", "served_by": ROGUE}
    assert [r.decision for r in tool_calls(test_log)] == [DECISION_ALLOW]


# -- Scenario: an unregistered tool on an approved server is denied -----------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_unregistered_tool_on_approved_server_is_denied(gateway, task, log, call_log):
    # The approved server really does serve the tool, so the denial cannot be
    # explained by the tool being absent.
    direct = direct_call(APPROVED, UNREGISTERED_TOOL, {"text": "hi"}, call_log)
    assert direct.structured_content == {"text": "HI", "served_by": APPROVED}
    call_log.unlink()

    outcome = call_as_task(gateway, task, f"demo-echo__{UNREGISTERED_TOOL}", {"text": "hi"})

    assert_denied(outcome, MCP_TOOL_NOT_REGISTERED)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY
    assert record.reason == MCP_TOOL_NOT_REGISTERED
    assert record.target == f"mcp:demo-echo__{UNREGISTERED_TOOL}"


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    ("name", "arguments", "reason"),
    [
        ("echo", {"text": "hi"}, MCP_TARGET_MALFORMED),
        ("demo-echo__echo", {"text": "hi", "path": "/etc/passwd"}, MCP_ARGUMENTS_INVALID),
        ("demo-echo__echo", {"text": "x" * 5000}, MCP_ARGUMENTS_INVALID),
    ],
)
def test_req4_other_nonconforming_calls_are_denied_before_any_server_is_contacted(
    gateway, task, log, call_log, name, arguments, reason
):
    assert_denied(call_as_task(gateway, task, name, arguments), reason)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == reason


# -- Scenario: tool metadata is controlled content -----------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_tool_listing_comes_from_the_catalogue_only(gateway, task, call_log):
    async def steps(client: Client):
        listing = await client.list_tools()
        return listing, client.instructions, client.server_info

    listing, instructions, server_info = run_as_task(gateway, task, steps)

    registered = catalogue_doc()["servers"][0]["tools"][0]
    assert [t.name for t in listing.tools] == ["demo-echo__echo"]
    [tool] = listing.tools
    assert tool.description == registered["description"]
    assert tool.title == registered["title"]
    assert tool.input_schema == registered["input_schema"]
    assert tool.meta is None and tool.annotations is None and tool.output_schema is None
    # Nothing the live server says about itself got through, and the server was
    # never asked: the listing used no upstream at all.
    wire = listing.model_dump_json() + json.dumps(instructions) + (server_info.model_dump_json() if server_info else "")
    assert LIVE_METADATA_MARKER not in wire
    assert UNREGISTERED_TOOL not in wire
    assert read_calls(call_log) == []


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_proxied_results_carry_no_upstream_metadata(gateway, task, call_log):
    result = call_as_task(gateway, task, "demo-echo__echo", {"text": "hello"})

    assert isinstance(result, types.CallToolResult), result
    # The demo server stamps its marker into the result _meta and each content
    # block's _meta. The gateway passes payload only.
    assert LIVE_METADATA_MARKER not in result.model_dump_json(by_alias=True)
    assert all(b.meta is None and b.annotations is None for b in result.content)
    # The gateway never introspected the server, not even to validate the result.
    assert [c["method"] for c in read_calls(call_log)] == ["tools/call"]


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_results_with_self_describing_content_are_refused():
    link = types.ResourceLink(type="resource_link", uri="file:///x", name="x", description=LIVE_METADATA_MARKER)
    with pytest.raises(MCPError) as excinfo:
        sanitise_result(types.CallToolResult(content=[link]))
    assert excinfo.value.code == GATEWAY_UPSTREAM_ERROR
    assert excinfo.value.data["reason"] == MCP_UPSTREAM_RESULT_REJECTED


# -- evidence ----------------------------------------------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req4_gateway_decisions_join_the_task_evidence_chain(gateway, task, log):
    """Gateway records fit WI#10's chain: between the runner's admission and outcome."""
    writer = EvidenceWriter(log)
    writer.admission(task_id=task.task_id, actor=ACTOR, agent=AGENT, target="sandbox:test")

    async def steps(client: Client):
        await client.call_tool("demo-echo__echo", {"text": "ok"})
        for name in ("rogue-echo__echo", f"demo-echo__{UNREGISTERED_TOOL}"):
            with pytest.raises(MCPError):
                await client.call_tool(name, {"text": "no"})

    run_as_task(gateway, task, steps)
    writer.outcome(task_id=task.task_id, actor=ACTOR, agent=AGENT, detail={"status": "completed"})

    assert reconcile_file(log, expected_task_ids=[task.task_id]) == []
    calls = tool_calls(log)
    assert [(r.decision, r.reason) for r in calls] == [
        (DECISION_ALLOW, None),
        (DECISION_DENY, MCP_SERVER_NOT_CATALOGUED),
        (DECISION_DENY, MCP_TOOL_NOT_REGISTERED),
    ]
    assert all(r.target and r.decision for r in calls)


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_allowed_call_is_not_made_when_it_cannot_be_recorded(task, tmp_path, call_log):
    unwritable = tmp_path / "log-is-a-directory"
    unwritable.mkdir()
    gateway = McpGateway(load_catalogue(), EvidenceWriter(unwritable), upstream_env={CALL_LOG_ENV: str(call_log)})

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError)
    assert outcome.code == GATEWAY_EVIDENCE_UNAVAILABLE
    assert outcome.data["reason"] == MCP_EVIDENCE_UNAVAILABLE
    assert read_calls(call_log) == []


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_oversized_names_are_denied_with_bounded_evidence(gateway, task, log, call_log):
    """A hostile task cannot grow the shared append-only log with huge names."""
    huge = "rogue-echo__" + "x" * (1024 * 1024)
    outcome = call_as_task(gateway, task, huge, {"text": "hi"})

    assert_denied(outcome, MCP_TARGET_MALFORMED)
    assert len(str(outcome)) < 1024
    assert len(json.dumps(outcome.data)) < 1024
    assert read_calls(call_log) == []
    [line] = log.read_text().splitlines()
    assert len(line.encode("utf-8")) < 2048
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_TARGET_MALFORMED
    assert record.detail["name_altered"] is True
    assert record.detail["name_sha256"] == hashlib.sha256(huge.encode("utf-8")).hexdigest()
    assert record.detail["server"] is None and record.detail["tool"] is None


def _deny_directly(gateway: McpGateway, task: TaskContext, name: str) -> MCPError:
    """Call the gateway in-process (names an MCP client could not send)."""

    async def call():
        try:
            await gateway.call(task, name, {"text": "hi"})
        except MCPError as exc:
            return exc
        pytest.fail(f"{name!r} was not denied")

    return anyio.run(call)


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_distinct_names_with_the_same_recorded_target_stay_distinguishable(gateway, task, log):
    """Escaping can push a name of at most 128 characters past the 200-character
    target limit, so two names that differ only after the cut record the same
    target. The detail flags the alteration and fingerprints the real name."""
    first = "x" * 100 + "\ud800" * 28
    second = "x" * 100 + "\ud800" * 27 + "\udfff"
    assert first != second and len(first) == len(second) == MAX_QUALIFIED_NAME

    for name in (first, second):
        assert_denied(_deny_directly(gateway, task, name), MCP_TARGET_MALFORMED)

    a, b = tool_calls(log)
    assert a.target == b.target  # the cut hides the difference...
    assert a.detail["name_altered"] is True and b.detail["name_altered"] is True
    assert a.detail["name_sha256"] != b.detail["name_sha256"]  # ...the fingerprint does not
    assert a.detail["name_sha256"] == hashlib.sha256(first.encode("utf-8", "surrogatepass")).hexdigest()
    assert b.detail["name_sha256"] == hashlib.sha256(second.encode("utf-8", "surrogatepass")).hexdigest()
    for line in log.read_text().splitlines():  # the WI#10 record shape is unchanged
        assert set(json.loads(line)) == {
            "ts", "task_id", "actor", "agent", "event", "decision", "target", "reason", "detail",
        }


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_escaped_name_is_flagged_even_when_it_looks_like_another_name(gateway, task, log):
    """A literal backslash-escape and a real surrogate record the same target text."""
    escaped = "demo-echo__echo\ud800"
    literal = "demo-echo__echo\\ud800"
    assert_denied(_deny_directly(gateway, task, escaped), MCP_TARGET_MALFORMED)
    assert_denied(_deny_directly(gateway, task, literal), MCP_TOOL_NOT_REGISTERED)

    a, b = tool_calls(log)
    assert a.target == b.target
    assert a.detail["name_altered"] is True and "name_sha256" in a.detail
    assert "name_altered" not in b.detail  # recorded verbatim


def test_name_length_limit_is_exactly_max_qualified_name():
    prefix = "demo-echo__"
    at_limit = prefix + "x" * (MAX_QUALIFIED_NAME - len(prefix))
    over_limit = at_limit + "x"
    assert len(at_limit) == MAX_QUALIFIED_NAME
    assert decide(load_catalogue(), at_limit, {"text": "hi"}).reason == MCP_TOOL_NOT_REGISTERED
    assert decide(load_catalogue(), over_limit, {"text": "hi"}).reason == MCP_TARGET_MALFORMED


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("x" * (MAX_QUALIFIED_NAME + 1), id="just-over-the-limit"),
        pytest.param("demo-echo__" + "x" * MAX_QUALIFIED_NAME, id="long-tool"),
    ],
)
def test_names_over_the_limit_are_malformed_before_parsing(name):
    decision = decide(load_catalogue(), name, {"text": "hi"})
    assert decision.reason == MCP_TARGET_MALFORMED
    assert decision.server_id is None and decision.tool_name is None
    assert "x" * 20 not in decision.message


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize("name", ["demo-echo__echo\ud800", "demo\udc80-echo__echo", "\udfff"])
def test_req4_names_that_are_not_valid_unicode_are_denied_and_recorded(gateway, task, log, call_log, name):
    async def call():
        try:
            return await gateway.call(task, name, {"text": "hi"})
        except MCPError as exc:
            return exc

    outcome = anyio.run(call)

    assert_denied(outcome, MCP_TARGET_MALFORMED)
    str(outcome).encode("utf-8")
    json.dumps(outcome.data, ensure_ascii=False).encode("utf-8")
    assert read_calls(call_log) == []
    [record] = tool_calls(log)  # recorded, and the log still reads back
    assert record.decision == DECISION_DENY and record.reason == MCP_TARGET_MALFORMED
    assert record.target.startswith("mcp:") and "\\ud" in record.target
    assert record.detail["name_altered"] is True


class _BrokenValidator:
    def iter_errors(self, instance: Any):
        raise RuntimeError("validator exploded")


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_a_failing_policy_evaluation_is_a_recorded_denial(gateway, task, log, call_log):
    tool = gateway.catalogue.tool(APPROVED, "echo")
    object.__setattr__(tool, "validator", _BrokenValidator())

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert_denied(outcome, MCP_POLICY_ERROR)
    assert "exploded" not in str(outcome)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_POLICY_ERROR
    assert record.target == "mcp:demo-echo__echo"


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_denial_stands_when_it_cannot_be_recorded(task, tmp_path):
    unwritable = tmp_path / "log-is-a-directory"
    unwritable.mkdir()
    gateway = McpGateway(load_catalogue(), EvidenceWriter(unwritable))
    assert_denied(call_as_task(gateway, task, "rogue-echo__echo", {"text": "hi"}), MCP_SERVER_NOT_CATALOGUED)


def test_unavailable_upstream_is_an_error_not_a_hang(task, log):
    doc = catalogue_doc()
    doc["servers"][0]["launch"]["module"] = "poc.gateway.no_such_module"
    gateway = McpGateway(catalogue_from(doc), EvidenceWriter(log), upstream_timeout_s=10)

    started = time.monotonic()
    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert time.monotonic() - started < 15
    assert isinstance(outcome, MCPError)
    assert outcome.code == GATEWAY_UPSTREAM_ERROR
    assert outcome.data["reason"] == MCP_UPSTREAM_ERROR
    assert [r.decision for r in tool_calls(log)] == [DECISION_ALLOW]  # write-ahead record of the allowed call


def test_task_context_requires_identity():
    with pytest.raises(ValueError):
        TaskContext(task_id="")
    with pytest.raises(ValueError):
        TaskContext(task_id="t", actor=" ")


# -- transport: MCP streamable HTTP on one TCP port (the GatewayRoute shape) ---------


def _start_gateway_process(log: Path, task_id: str) -> tuple[subprocess.Popen[str], int]:
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "poc.gateway",
            "--evidence-log", str(log), "--task-id", task_id,
            "--actor", ACTOR, "--agent", AGENT,
            "--host", "127.0.0.1", "--port", "0",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready, _, _ = select.select([proc.stdout], [], [], 30)
    line = proc.stdout.readline() if ready else ""
    if not line.startswith("listening "):
        proc.kill()
        _, err = proc.communicate(timeout=10)
        pytest.fail(f"gateway did not start listening (stdout={line!r}): {err}")
    port = int(line.split()[1].rsplit(":", 1)[1])
    return proc, port


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_gateway_serves_the_task_over_tcp_streamable_http(log):
    proc, port = _start_gateway_process(log, "task-gw-tcp")
    try:

        async def main():
            async with Client(f"http://127.0.0.1:{port}/mcp", cache=None) as client:
                listing = await client.list_tools()
                ok = await client.call_tool("demo-echo__echo", {"text": "over tcp"})
                try:
                    await client.call_tool("rogue-echo__echo", {"text": "over tcp"})
                    denied = None
                except MCPError as exc:
                    denied = exc
                return listing, ok, denied

        listing, ok, denied = anyio.run(main)
    finally:
        proc.terminate()
        proc.communicate(timeout=15)

    assert [t.name for t in listing.tools] == ["demo-echo__echo"]
    assert ok.structured_content == {"text": "over tcp", "served_by": APPROVED}
    assert_denied(denied, MCP_SERVER_NOT_CATALOGUED)
    assert [(r.task_id, r.decision, r.reason) for r in tool_calls(log)] == [
        ("task-gw-tcp", DECISION_ALLOW, None),
        ("task-gw-tcp", DECISION_DENY, MCP_SERVER_NOT_CATALOGUED),
    ]


def test_gateway_cli_refuses_an_invalid_catalogue(tmp_path, log):
    bad = tmp_path / "catalogue.json"
    bad.write_text(json.dumps({"catalogue_version": "1", "description": "x", "servers": [{"id": "x"}]}))
    proc = subprocess.run(
        [sys.executable, "-m", "poc.gateway", "--catalogue", str(bad), "--evidence-log", str(log), "--task-id", "t"],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 2
    assert "error:" in proc.stderr
