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

import base64
import codecs
import hashlib
import importlib.metadata
import inspect
import json
import math
import os
import re
import select
import subprocess
import sys
import threading
import time
import tomllib
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import mcp_types as types
import pytest
from mcp import Client, MCPError, StdioServerParameters
from packaging.requirements import Requirement
from packaging.version import InvalidVersion, Version

from poc.evidence import (
    DECISION_ALLOW,
    DECISION_DENY,
    EVENT_TOOL_CALL,
    EVIDENCE_GAP,
    EvidenceError,
    EvidenceWriter,
    read_records,
    reconcile_file,
)
from poc.evidence.__main__ import main as reconcile_cli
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
    STAGE_RESULT,
    CatalogueError,
    Decision,
    McpGateway,
    ResultRefused,
    TaskContext,
    decide,
    load_catalogue,
    parse_catalogue,
    sanitise_result,
    split_qualified_name,
)
from poc.gateway.catalogue import MAX_INTEGER, MAX_NESTING, REPO_ROOT, SCHEMA_DIALECT, schema_validator
from poc.gateway.demo_server import CALL_LOG_ENV, LIVE_METADATA_MARKER, UNREGISTERED_TOOL
from poc.gateway.upstream import BoundedStdioTransport
from tests.hostile_upstream import HOSTILE_TEXT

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


def _schema_doc(mutate_schema) -> dict[str, Any]:
    doc = catalogue_doc()
    mutate_schema(doc["servers"][0]["tools"][0]["input_schema"])
    return doc


def _deeply_nested_schema(levels: int) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object"}
    node = schema
    for _ in range(levels):
        node["x-nested"] = {}
        node = node["x-nested"]
    return schema


# Catalogues that must fail to LOAD (CatalogueError), never load and fail later at call time.
UNLOADABLE_SCHEMAS = [
    pytest.param(lambda s: s["properties"].update(text={"$ref": "#/$defs/missing"}), id="dangling-local-ref"),
    pytest.param(lambda s: s.update({"x-unknown": {"$ref": "#/nowhere"}}), id="dangling-ref-under-unknown-keyword"),
    pytest.param(lambda s: s["properties"].update(text={"$ref": "#text"}), id="dangling-anchor-ref"),
    pytest.param(lambda s: s["properties"].update(text={"$dynamicRef": "#/$defs/missing"}), id="dangling-dynamic-ref"),
    pytest.param(lambda s: s["properties"].update(text={"$ref": "#/required/0"}), id="ref-to-a-non-schema-value"),
    pytest.param(lambda s: s.update({"x-unknown": {"$ref": 5}}), id="non-string-ref-under-unknown-keyword"),
    pytest.param(lambda s: s.update({"x-unknown": {"$dynamicRef": ["#"]}}), id="non-string-dynamic-ref"),
    pytest.param(lambda s: s["properties"].update({"$ref": {"type": "string"}}), id="property-named-ref"),
]


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize("mutate_schema", UNLOADABLE_SCHEMAS)
def test_req4_catalogue_with_an_unresolved_or_malformed_reference_does_not_load(mutate_schema, no_url_fetches):
    with pytest.raises(CatalogueError):
        catalogue_from(_schema_doc(mutate_schema))
    assert no_url_fetches == []


@pytest.mark.parametrize("mutate_schema", UNLOADABLE_SCHEMAS)
def test_output_schemas_follow_the_same_reference_rules(mutate_schema):
    doc = catalogue_doc()
    output = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
    mutate_schema(output)
    doc["servers"][0]["tools"][0]["output_schema"] = output
    with pytest.raises(CatalogueError, match="output_schema"):
        catalogue_from(doc)


def test_resolvable_references_still_load(no_url_fetches):
    doc = _schema_doc(lambda s: s.update({"$defs": {"t": {"type": "string"}}, "x-unknown": {"$ref": "#/$defs/t"}}))
    doc["servers"][0]["tools"][0]["input_schema"]["properties"]["text"] = {"$ref": "#/$defs/t"}
    assert decide(catalogue_from(doc), "demo-echo__echo", {"text": "hi"}).allowed
    assert no_url_fetches == []


def _with_raw(old: str, new: str) -> bytes:
    raw = _raw_catalogue()
    assert raw.count(old) == 1
    return raw.replace(old, new).encode()


# Raw catalogue bytes whose parse used to escape as RecursionError/ValueError (a traceback).
UNPARSEABLE_CATALOGUES = [
    pytest.param(lambda: b"[" * 100_000 + b"]" * 100_000, id="nesting-beyond-the-parser"),
    pytest.param(
        lambda: json.dumps(
            {**catalogue_doc(), "servers": [{**catalogue_doc()["servers"][0], "tools": [
                {**catalogue_doc()["servers"][0]["tools"][0], "input_schema": _deeply_nested_schema(MAX_NESTING)}
            ]}]}
        ).encode(),
        id="nesting-beyond-max-nesting",
    ),
    pytest.param(lambda: _with_raw('"maxLength": 4096', '"maxLength": ' + "9" * 5000), id="integer-beyond-digit-limit"),
    pytest.param(lambda: _with_raw('"maxLength": 4096', f'"maxLength": {MAX_INTEGER + 1}'), id="integer-beyond-int64"),
    pytest.param(lambda: _with_raw('"maxLength": 4096', f'"maxLength": 4096, "minimum": -{MAX_INTEGER + 1}'), id="negative-integer-beyond-int64"),
]


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize("raw", UNPARSEABLE_CATALOGUES)
def test_req4_pathological_catalogue_bytes_fail_with_catalogue_error(raw):
    with pytest.raises(CatalogueError):
        parse_catalogue(raw(), source="<test>")


def test_integer_and_nesting_limits_are_inclusive():
    assert parse_catalogue(_with_raw('"maxLength": 4096', f'"maxLength": {MAX_INTEGER}'), source="<test>")
    doc = catalogue_doc()
    # catalogue(1) > servers(2) > server(3) > tools(4) > tool(5) > input_schema(6): the schema adds the rest.
    doc["servers"][0]["tools"][0]["input_schema"] = _deeply_nested_schema(MAX_NESTING - 6)
    assert catalogue_from(doc)


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_catalogue_pin_refuses_any_other_bytes():
    raw = DEFAULT_CATALOGUE_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert parse_catalogue(raw, expected_sha256=digest).sha256 == digest
    assert load_catalogue(expected_sha256=digest).sha256 == digest
    other = raw.replace(b"Return the given text unchanged.", b"Return the given text unchanged!")
    with pytest.raises(CatalogueError, match="pinned"):
        parse_catalogue(other, expected_sha256=digest)
    for malformed in (digest.upper(), digest + "\n", digest[:-1], "", "g" * 64, digest + "0"):
        with pytest.raises(CatalogueError, match="pinned"):
            parse_catalogue(raw, expected_sha256=malformed)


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


def with_numeric_bounds(doc: dict[str, Any]) -> dict[str, Any]:
    """A test catalogue whose tool has numeric bounds (``count`` 0..10) and a free-form object."""
    properties = doc["servers"][0]["tools"][0]["input_schema"]["properties"]
    properties["count"] = {"type": "number", "minimum": 0, "maximum": 10}
    properties["options"] = {"type": "object"}
    return doc


NON_FINITE_ARGUMENTS = [
    pytest.param({"text": "hi", "count": math.nan}, id="nan-against-bounds"),
    pytest.param({"text": "hi", "count": math.inf}, id="infinity-against-bounds"),
    pytest.param({"text": "hi", "count": -math.inf}, id="negative-infinity"),
    pytest.param({"text": "hi", "options": {"deep": [1, {"x": math.nan}]}}, id="nan-nested-in-an-object"),
]


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize("arguments", NON_FINITE_ARGUMENTS)
def test_req4_non_finite_numbers_anywhere_in_the_arguments_are_denied_and_recorded(task, log, call_log, arguments):
    catalogue = catalogue_from(with_numeric_bounds(catalogue_doc()))
    gateway = McpGateway(catalogue, EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)})
    assert decide(catalogue, "demo-echo__echo", {"text": "hi", "count": 5, "options": {"deep": [1]}}).allowed

    outcome = _call_directly(gateway, task, "demo-echo__echo", arguments)

    assert_denied(outcome, MCP_ARGUMENTS_INVALID)
    assert "non-finite" in str(outcome)
    assert read_calls(call_log) == []  # no server was contacted
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_ARGUMENTS_INVALID
    assert record.target == "mcp:demo-echo__echo"
    assert "non-finite" in record.detail["message"]


def test_jsonschema_numeric_bounds_alone_let_nan_through():
    """Why the gateway checks before validating: NaN compares false against both bounds."""
    tool = catalogue_from(with_numeric_bounds(catalogue_doc())).tool(APPROVED, "echo")
    assert list(tool.validator.iter_errors({"text": "hi", "count": math.nan})) == []


def _call_directly(gateway: McpGateway, task: TaskContext, name: str, arguments: Any) -> Any:
    """Call the gateway in-process: arguments an SDK client would not serialise (NaN), or
    results from a stubbed upstream. Returns the result or the ``MCPError``."""

    async def call():
        try:
            return await gateway.call(task, name, arguments)
        except MCPError as exc:
            return exc

    return anyio.run(call)


# -- Scenario: an approved tool call succeeds ------------------------------------


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_approved_tool_call_is_proxied_to_the_registered_server(gateway, task, log, call_log):
    result = call_as_task(gateway, task, "demo-echo__echo", {"text": "hello"})

    assert isinstance(result, types.CallToolResult), result
    assert not result.is_error
    assert [b.text for b in result.content] == ["hello"]
    # The repo catalogue registers no output_schema, so the server's structured
    # content is dropped, never passed through unvalidated, and the drop is recorded.
    assert result.structured_content is None
    # The registered server itself handled it (its own log, not the gateway's).
    assert read_calls(call_log) == [{"identity": APPROVED, "method": "tools/call", "tool": "echo"}]

    record, dropped = tool_calls(log)
    assert (dropped.decision, dropped.reason, dropped.target) == (DECISION_ALLOW, None, "mcp:demo-echo__echo")
    assert dropped.detail["stage"] == STAGE_RESULT and dropped.detail["structured_dropped"] is True
    assert "no output_schema" in dropped.detail["message"]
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
    assert [b.text for b in result.content] == ["hi"]
    assert read_calls(call_log) == [{"identity": ROGUE, "method": "tools/call", "tool": "echo"}]
    # The decision, then the recorded drop of the unvalidated structured content.
    assert [(r.decision, r.detail.get("structured_dropped")) for r in tool_calls(test_log)] == [
        (DECISION_ALLOW, None), (DECISION_ALLOW, True),
    ]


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


# -- Scenario: upstream results are bounded and validated ------------------------------

ECHO_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {"text": {"type": "string"}, "served_by": {"type": "string"}},
    "required": ["text", "served_by"],
    "additionalProperties": False,
}
PNG_DATA = base64.b64encode(b"\x89PNG\r\n\x1a\n").decode()


def with_output_schema(doc: dict[str, Any]) -> dict[str, Any]:
    doc["servers"][0]["tools"][0]["output_schema"] = ECHO_OUTPUT_SCHEMA
    return doc


def _text(text: str = "ok") -> types.TextContent:
    return types.TextContent(type="text", text=text)


# Results an upstream may send that must never reach the task, each with the
# catalogue it is checked against ("output" = with ECHO_OUTPUT_SCHEMA registered).
REFUSED_RESULTS = [
    pytest.param("repo", types.CallToolResult(content=[_text()], result_type="input_required"), "not a complete result", id="input-required"),
    pytest.param("repo", types.CallToolResult(content=[_text()], result_type="task"), "not a complete result", id="other-non-complete-type"),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.ImageContent(type="image", data=PNG_DATA, mime_type=f"image/svg+xml;{LIVE_METADATA_MARKER}")]),
        "mime type the gateway does not register",
        id="unregistered-image-mime",
    ),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.ImageContent(type="image", data=PNG_DATA, mime_type="image/png\n")]),
        "mime type the gateway does not register",
        id="image-mime-with-trailing-newline",
    ),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.AudioContent(type="audio", data=PNG_DATA, mime_type="audio/x-unregistered")]),
        "mime type the gateway does not register",
        id="unregistered-audio-mime",
    ),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.ImageContent(type="image", data=f"not base64 {LIVE_METADATA_MARKER}", mime_type="image/png")]),
        "not base64",
        id="image-data-not-base64",
    ),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.ImageContent(type="image", data="AAAA!!!!", mime_type="image/png")]),
        "not base64",
        id="image-data-out-of-alphabet-with-valid-length",  # accepted by a2b_base64 without strict_mode
    ),
    pytest.param(
        "repo",
        types.CallToolResult(content=[types.ResourceLink(type="resource_link", uri="file:///x", name="x")]),
        "content block",
        id="resource-link",
    ),
    pytest.param(
        "output",
        types.CallToolResult(content=[_text()], structured_content={"text": "ok", "served_by": 5, LIVE_METADATA_MARKER: 1}),
        "violates the registered output schema",
        id="structured-content-violates-output-schema",
    ),
    pytest.param(
        "output",
        types.CallToolResult(content=[_text()], structured_content={"text": "ok", "served_by": "x", "_meta": {}}),
        "violates the registered output schema",
        id="structured-content-with-nested-meta",
    ),
    pytest.param("output", types.CallToolResult(content=[_text()]), "no structured content", id="structured-content-missing"),
    pytest.param(
        "numeric",
        types.CallToolResult(content=[_text()], structured_content={"text": "ok", "served_by": "x", "n": math.nan}),
        "non-finite",
        id="structured-content-with-nan",
    ),
]


def _stub_upstream(gateway: McpGateway, result: types.CallToolResult) -> list[str]:
    """Replace only the upstream I/O: the gateway's own checks and records run as in production."""
    calls: list[str] = []

    async def proxy(server, tool_name, arguments, target):
        calls.append(tool_name)
        return result

    gateway._proxy = proxy  # type: ignore[method-assign]
    return calls


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(("catalogue", "result", "rule"), REFUSED_RESULTS)
def test_req4_upstream_results_that_are_not_plain_validated_payload_are_refused_and_recorded(
    task, log, catalogue, result, rule
):
    doc = catalogue_doc() if catalogue == "repo" else with_output_schema(catalogue_doc())
    if catalogue == "numeric":  # NaN satisfies these bounds: only the non-finite check refuses it
        output = doc["servers"][0]["tools"][0]["output_schema"]
        output["properties"]["n"] = {"type": "number", "minimum": 0, "maximum": 10}
    gateway = McpGateway(catalogue_from(doc), EvidenceWriter(log))
    upstream_calls = _stub_upstream(gateway, result)

    outcome = _call_directly(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert upstream_calls == ["echo"]  # the call was allowed and proxied...
    assert isinstance(outcome, MCPError), f"refused result reached the task: {outcome!r}"  # ...the result refused
    assert outcome.code == GATEWAY_UPSTREAM_ERROR
    assert outcome.data == {"reason": MCP_UPSTREAM_RESULT_REJECTED, "target": "mcp:demo-echo__echo"}
    allow, refusal = tool_calls(log)
    assert allow.decision == DECISION_ALLOW
    assert refusal.decision == DECISION_DENY and refusal.reason == MCP_UPSTREAM_RESULT_REJECTED
    assert refusal.target == "mcp:demo-echo__echo" and refusal.detail["stage"] == STAGE_RESULT
    assert rule in refusal.detail["message"] and len(refusal.detail["message"]) <= 300
    assert LIVE_METADATA_MARKER not in log.read_text()  # upstream values never reach the record
    assert LIVE_METADATA_MARKER not in str(outcome)


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req4_oversized_upstream_result_is_refused_and_recorded(task, log, call_log):
    """The real demo server answers with more than the limit: refused at once, not after the timeout."""
    gateway = McpGateway(
        load_catalogue(), EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)},
        max_result_bytes=2048, upstream_timeout_s=20,
    )
    assert isinstance(call_as_task(gateway, task, "demo-echo__echo", {"text": "small"}), types.CallToolResult)

    started = time.monotonic()
    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "x" * 3000})

    assert time.monotonic() - started < 15
    assert isinstance(outcome, MCPError), outcome
    assert outcome.code == GATEWAY_UPSTREAM_ERROR and outcome.data["reason"] == MCP_UPSTREAM_RESULT_REJECTED
    assert [c["tool"] for c in read_calls(call_log)] == ["echo", "echo"]
    records = tool_calls(log)
    assert [(r.decision, r.reason, r.detail.get("stage")) for r in records] == [
        (DECISION_ALLOW, None, None), (DECISION_ALLOW, None, STAGE_RESULT),  # the small call, and its recorded drop
        (DECISION_ALLOW, None, None), (DECISION_DENY, MCP_UPSTREAM_RESULT_REJECTED, STAGE_RESULT),
    ]
    assert records[-1].detail["stage"] == STAGE_RESULT and "2048 bytes" in records[-1].detail["message"]


def test_an_endless_upstream_line_is_cut_off_at_the_limit():
    """A line that never ends is refused once it passes the limit; the transport does not
    keep buffering until a newline or the timeout."""
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "import sys, time\nsys.stdout.write('x' * 4_000_000); sys.stdout.flush(); time.sleep(60)"],
    )
    transport = BoundedStdioTransport(params, max_message_bytes=64 * 1024)

    async def main():
        with anyio.fail_after(30):
            try:
                async with Client(transport, cache=None, read_timeout_seconds=30) as client:
                    await client.list_tools()
            except Exception as exc:
                return exc
        return None

    started = time.monotonic()
    outcome = anyio.run(main)
    assert outcome is not None
    assert transport.overflowed is True
    assert time.monotonic() - started < 25


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_structured_content_reaches_the_task_only_validated(task, log, call_log):
    """Against a registered output_schema the real demo server's structured content passes;
    the repo catalogue registers none, so there it is dropped (see the approved-call test)."""
    gateway = McpGateway(
        catalogue_from(with_output_schema(catalogue_doc())), EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)}
    )

    async def steps(client: Client):
        listing = await client.list_tools()
        return listing, await client.call_tool("demo-echo__echo", {"text": "hello"})

    listing, result = run_as_task(gateway, task, steps)

    assert listing.tools[0].output_schema == ECHO_OUTPUT_SCHEMA  # catalogue metadata, not the server's
    assert result.structured_content == {"text": "hello", "served_by": APPROVED}
    assert [r.decision for r in tool_calls(log)] == [DECISION_ALLOW]


def test_error_results_and_unregistered_tools_never_pass_structured_content():
    tool = catalogue_from(with_output_schema(catalogue_doc())).tool(APPROVED, "echo")
    error = types.CallToolResult(content=[_text("failed")], structured_content={"secret": 1}, is_error=True)
    assert sanitise_result(error, tool).structured_content is None
    plain = types.CallToolResult(content=[_text()], structured_content={"text": "ok", "served_by": "x"})
    assert sanitise_result(plain).structured_content is None  # no tool, nothing to validate against
    assert sanitise_result(plain, tool).structured_content == {"text": "ok", "served_by": "x"}


def with_hostile_upstream(doc: dict[str, Any], mode: str) -> dict[str, Any]:
    """A test catalogue whose demo-echo entry launches tests/hostile_upstream.py instead."""
    doc["servers"][0]["launch"] = {"transport": "stdio", "module": "tests.hostile_upstream", "args": ["--result", mode]}
    return doc


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    ("mode", "rule"),
    [
        pytest.param("input-required", "'input_required' result type", id="spec-shaped-input-required"),
        pytest.param("unknown-block", "does not parse as a tool result", id="unknown-content-block-type"),
        pytest.param("unknown-result-type", "an unrecognised result type", id="unknown-result-type"),
    ],
)
def test_req4_a_real_upstream_result_the_sdk_cannot_type_is_refused_and_recorded(task, log, mode, rule):
    """A real SDK upstream answers with a result the typed models reject or do not
    know: refused and recorded, not reported as an unrecorded upstream failure."""
    gateway = McpGateway(catalogue_from(with_hostile_upstream(catalogue_doc(), mode)), EvidenceWriter(log))

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError), outcome
    assert outcome.code == GATEWAY_UPSTREAM_ERROR
    assert outcome.data == {"reason": MCP_UPSTREAM_RESULT_REJECTED, "target": "mcp:demo-echo__echo"}
    allow, refusal = tool_calls(log)
    assert allow.decision == DECISION_ALLOW
    assert (refusal.decision, refusal.reason, refusal.detail["stage"]) == (DECISION_DENY, MCP_UPSTREAM_RESULT_REJECTED, STAGE_RESULT)
    assert rule in refusal.detail["message"]
    assert HOSTILE_TEXT not in log.read_text() and HOSTILE_TEXT not in str(outcome)  # described, never quoted


@pytest.mark.parametrize(("mode", "code"), [("error-code", -32603), ("huge-error-code", None)])
def test_an_upstream_error_passes_on_no_upstream_text_and_no_out_of_range_code(task, log, mode, code):
    gateway = McpGateway(catalogue_from(with_hostile_upstream(catalogue_doc(), mode)), EvidenceWriter(log))

    outcome = call_as_task(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError) and outcome.data["reason"] == MCP_UPSTREAM_ERROR
    assert outcome.data["upstream_code"] == code
    assert "returned an error" in str(outcome)  # an error response, not "unavailable"
    assert HOSTILE_TEXT not in str(outcome) and HOSTILE_TEXT not in json.dumps(outcome.data)
    assert HOSTILE_TEXT not in log.read_text()


def test_unknown_block_types_are_described_not_quoted():
    from poc.gateway.gateway import _sanitise_block

    with pytest.raises(ResultRefused) as excinfo:
        _sanitise_block(SimpleNamespace(type=HOSTILE_TEXT))
    assert HOSTILE_TEXT not in excinfo.value.why and "unsupported" in excinfo.value.why
    with pytest.raises(ResultRefused) as excinfo:
        _sanitise_block(types.ResourceLink(type="resource_link", uri="file:///x", name=HOSTILE_TEXT))
    assert "'resource_link'" in excinfo.value.why and HOSTILE_TEXT not in excinfo.value.why


def test_registered_media_types_pass():
    for block in (
        types.ImageContent(type="image", data=PNG_DATA, mime_type="image/png"),
        types.AudioContent(type="audio", data=PNG_DATA, mime_type="audio/wav"),
    ):
        [passed] = sanitise_result(types.CallToolResult(content=[block])).content
        assert passed == block


def test_result_refusals_are_mcp_errors_for_the_task():
    with pytest.raises(ResultRefused) as excinfo:
        sanitise_result(types.CallToolResult(content=[_text()], result_type="input_required"))
    assert isinstance(excinfo.value, MCPError) and excinfo.value.code == GATEWAY_UPSTREAM_ERROR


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
    assert [(r.decision, r.reason, r.detail.get("stage"), r.detail.get("structured_dropped")) for r in calls] == [
        (DECISION_ALLOW, None, None, None),  # the decision
        (DECISION_ALLOW, None, STAGE_RESULT, True),  # its unvalidated structured content, dropped and recorded
        (DECISION_DENY, MCP_SERVER_NOT_CATALOGUED, None, None),
        (DECISION_DENY, MCP_TOOL_NOT_REGISTERED, None, None),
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


class _FailingWriter(EvidenceWriter):
    """An evidence writer whose appends number ``fail_at`` (1-based) fail, as on a full disk."""

    def __init__(self, path: Path, fail_at: tuple[int, ...] = ()) -> None:
        super().__init__(path)
        self.fail_at = fail_at
        self.threads: list[int] = []

    def append(self, record):
        self.threads.append(threading.get_ident())
        if len(self.threads) in self.fail_at:
            raise OSError("No space left on device")
        return super().append(record)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req5_a_lost_denial_record_is_reported_by_reconcile(task, log, capsys):
    runner = EvidenceWriter(log)
    runner.admission(task_id=task.task_id, actor=ACTOR, agent=AGENT, target="sandbox:test")
    writer = _FailingWriter(log, fail_at=(1,))
    gateway = McpGateway(load_catalogue(), writer)

    assert_denied(_call_directly(gateway, task, "rogue-echo__echo", {"text": "hi"}), MCP_SERVER_NOT_CATALOGUED)
    assert_denied(_call_directly(gateway, task, f"demo-echo__{UNREGISTERED_TOOL}", {"text": "hi"}), MCP_TOOL_NOT_REGISTERED)
    runner.outcome(task_id=task.task_id, actor=ACTOR, agent=AGENT, detail={"status": "completed"})

    assert gateway.evidence_write_failures == 1
    [kept] = tool_calls(log)  # the first denial was never written
    assert (kept.reason, kept.detail["seq"]) == (MCP_TOOL_NOT_REGISTERED, 2)
    findings = reconcile_file(log, expected_task_ids=[task.task_id])
    assert [(f.code, f.task_id) for f in findings] == [(EVIDENCE_GAP, task.task_id)]
    assert "seq 1" in findings[0].message
    # The Auditor's CLI reports it too.
    assert reconcile_cli([str(log), "--expect", task.task_id]) == 1
    assert EVIDENCE_GAP in capsys.readouterr().out


def test_numbered_records_reconcile_clean_without_loss(task, log):
    runner = EvidenceWriter(log)
    runner.admission(task_id=task.task_id, actor=ACTOR, agent=AGENT, target="sandbox:test")
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))
    for name in ("rogue-echo__echo", "echo", f"demo-echo__{UNREGISTERED_TOOL}"):
        _call_directly(gateway, task, name, {"text": "hi"})
    runner.outcome(task_id=task.task_id, actor=ACTOR, agent=AGENT, detail={"status": "completed"})
    records = tool_calls(log)
    assert [r.detail["seq"] for r in records] == [1, 2, 3]
    assert {r.detail["session"] for r in records} == {gateway.session}
    assert reconcile_file(log, expected_task_ids=[task.task_id]) == []


def test_a_lost_refusal_record_is_counted_and_the_refusal_stands(task, log):
    writer = _FailingWriter(log, fail_at=(2,))  # the allow is written, the refusal is not
    gateway = McpGateway(load_catalogue(), writer)
    _stub_upstream(gateway, types.CallToolResult(content=[_text()], result_type="input_required"))

    outcome = _call_directly(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError) and outcome.data["reason"] == MCP_UPSTREAM_RESULT_REJECTED
    assert gateway.evidence_write_failures == 1
    [allow] = tool_calls(log)
    assert allow.decision == DECISION_ALLOW and allow.detail["seq"] == 1  # seq 2 is the hole


@pytest.mark.parametrize("error", [TypeError("bug"), RecursionError("deep")])
def test_any_writer_failure_counts_and_the_denial_still_stands(task, log, error):
    writer = EvidenceWriter(log)

    def broken(record):
        raise error

    writer.append = broken  # type: ignore[method-assign]
    gateway = McpGateway(load_catalogue(), writer)
    assert_denied(_call_directly(gateway, task, "rogue-echo__echo", {"text": "hi"}), MCP_SERVER_NOT_CATALOGUED)
    outcome = _call_directly(gateway, task, "demo-echo__echo", {"text": "hi"})
    assert isinstance(outcome, MCPError) and outcome.code == GATEWAY_EVIDENCE_UNAVAILABLE  # not proxied
    assert gateway.evidence_write_failures == 2


# @verifies REQ-4 R-MCP-ALLOWLIST
# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req4_a_result_check_that_cannot_run_is_a_recorded_refusal(task, log, monkeypatch):
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))
    _stub_upstream(gateway, types.CallToolResult(content=[_text()]))

    def explode(block):
        raise RuntimeError("checker bug")

    monkeypatch.setattr("poc.gateway.gateway._sanitise_block", explode)
    outcome = _call_directly(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError) and outcome.data["reason"] == MCP_UPSTREAM_RESULT_REJECTED
    assert [(r.decision, r.reason) for r in tool_calls(log)] == [
        (DECISION_ALLOW, None), (DECISION_DENY, MCP_UPSTREAM_RESULT_REJECTED),
    ]


def _call_cancelled(gateway: McpGateway, task: TaskContext, name: str, *, cancel_first: bool = True) -> None:
    """Call the gateway inside a cancel scope that is already cancelled (the task
    closed its stream or sent notifications/cancelled before the record was written)."""

    async def main():
        with anyio.CancelScope() as scope:
            if cancel_first:
                scope.cancel()
            try:
                await gateway.call(task, name, {"text": "hi"})
            except MCPError:
                pass

    anyio.run(main)


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    ("name", "reason"),
    [
        pytest.param("rogue-echo__echo", MCP_SERVER_NOT_CATALOGUED, id="denial"),
        pytest.param("x" * (MAX_QUALIFIED_NAME + 1), MCP_TARGET_MALFORMED, id="malformed-denial"),
    ],
)
def test_req5_a_cancelled_call_still_leaves_its_denial_record(task, log, name, reason):
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))
    _call_cancelled(gateway, task, name)
    [record] = tool_calls(log)
    assert (record.decision, record.reason) == (DECISION_DENY, reason)
    assert gateway.evidence_write_failures == 0


def test_a_cancelled_call_still_leaves_its_policy_error_record(task, log, monkeypatch):
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))
    monkeypatch.setattr("poc.gateway.gateway.decide", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bug")))
    _call_cancelled(gateway, task, "demo-echo__echo")
    [record] = tool_calls(log)
    assert (record.decision, record.reason) == (DECISION_DENY, MCP_POLICY_ERROR)


def test_a_cancelled_allowed_call_is_recorded_and_not_proxied(task, log, call_log):
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log), upstream_env={CALL_LOG_ENV: str(call_log)})
    _call_cancelled(gateway, task, "demo-echo__echo")
    [record] = tool_calls(log)
    assert record.decision == DECISION_ALLOW
    assert read_calls(call_log) == []  # the cancellation landed before any upstream was started


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    ("result", "expected"),
    [
        pytest.param(
            types.CallToolResult(content=[_text()], result_type="input_required"),
            (DECISION_DENY, MCP_UPSTREAM_RESULT_REJECTED),
            id="refusal",
        ),
        pytest.param(
            types.CallToolResult(content=[_text()], structured_content={"a": 1}),
            (DECISION_ALLOW, None),
            id="recorded-drop",
        ),
    ],
)
def test_req5_a_call_cancelled_while_its_result_is_checked_still_leaves_the_result_record(task, log, result, expected):
    """Cancelled after the upstream answered: the result-stage record is still written."""
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))
    scopes: list[anyio.CancelScope] = []

    async def proxy(server, tool_name, arguments, target):
        scopes[0].cancel()  # the task goes away while the gateway handles the answer
        return result

    gateway._proxy = proxy  # type: ignore[method-assign]

    async def main():
        with anyio.CancelScope() as scope:
            scopes.append(scope)
            try:
                await gateway.call(task, "demo-echo__echo", {"text": "hi"})
            except MCPError:
                pass

    anyio.run(main)
    allow, after = tool_calls(log)
    assert allow.decision == DECISION_ALLOW and "stage" not in allow.detail
    assert (after.decision, after.reason, after.detail["stage"]) == (*expected, STAGE_RESULT)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req5_concurrent_records_reach_the_log_in_number_and_timestamp_order(task, log):
    """Many decisions at once: each record's number, timestamp and place in the file agree,
    and the chain reconciles (no false out_of_order or evidence_gap)."""
    runner = EvidenceWriter(log)
    runner.admission(task_id=task.task_id, actor=ACTOR, agent=AGENT, target="sandbox:test")
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log))

    async def deny_once():
        try:
            await gateway.call(task, "rogue-echo__echo", {"text": "hi"})
        except MCPError:
            pass

    async def main():
        async with anyio.create_task_group() as tg:
            for _ in range(200):
                tg.start_soon(deny_once)

    anyio.run(main)
    runner.outcome(task_id=task.task_id, actor=ACTOR, agent=AGENT, detail={"status": "completed"})
    records = tool_calls(log)
    assert [r.detail["seq"] for r in records] == list(range(1, 201))  # file order == number order
    stamps = [r.ts for r in records]
    assert stamps == sorted(stamps)  # file order == timestamp order (same-length ISO stamps sort as time)
    assert reconcile_file(log, expected_task_ids=[task.task_id]) == []


class _SlowFirstRecordWriter(EvidenceWriter):
    """Stalls the gateway's record number 1 after it was numbered and timestamped,
    before the write: without the gateway's own write lock, later records overtake it."""

    def tool_call(self, **kwargs):
        if kwargs["detail"]["seq"] == 1:
            time.sleep(0.2)
        return super().tool_call(**kwargs)


def test_the_gateway_writes_one_numbered_record_at_a_time(task, log):
    gateway = McpGateway(load_catalogue(), _SlowFirstRecordWriter(log))

    async def deny_once():
        try:
            await gateway.call(task, "rogue-echo__echo", {"text": "hi"})
        except MCPError:
            pass

    async def main():
        async with anyio.create_task_group() as tg:
            for _ in range(4):
                tg.start_soon(deny_once)

    anyio.run(main)
    records = tool_calls(log)
    assert [r.detail["seq"] for r in records] == [1, 2, 3, 4]  # file order == number order
    assert [r.ts for r in records] == sorted(r.ts for r in records)  # == timestamp order


def test_gateway_cli_bounds_its_graceful_shutdown(monkeypatch, tmp_path):
    """A request stuck in a shielded evidence write cannot hold the gateway up past the
    grace period, which stays under the demo runner's stop timeout."""
    import poc.gateway.__main__ as cli
    from poc.agent.demo import GATEWAY_STOP_TIMEOUT_S

    configs: list[Any] = []

    class FakeServer:
        def __init__(self, config):
            configs.append(config)

        def run(self, sockets):
            for sock in sockets:
                sock.close()

    monkeypatch.setattr(cli.uvicorn, "Server", FakeServer)
    assert cli.main(["--evidence-log", str(tmp_path / "g.jsonl"), "--task-id", "t", "--port", "0"]) == 0
    [config] = configs
    assert config.timeout_graceful_shutdown == cli.SHUTDOWN_GRACE_S
    assert 0 < cli.SHUTDOWN_GRACE_S < GATEWAY_STOP_TIMEOUT_S


@pytest.mark.parametrize("error", [RuntimeError("transport broke"), OSError("pipe")])
def test_a_transport_failure_during_the_request_stays_an_unrecorded_upstream_error(task, log, monkeypatch, error):
    """Only a result that arrived and does not parse is a refusal; anything else the
    request raises is an upstream failure (MCP_UPSTREAM_ERROR), as before."""
    from mcp.client.session import ClientSession

    async def broken(self, *args, **kwargs):
        raise error

    monkeypatch.setattr(ClientSession, "send_request", broken)
    gateway = McpGateway(load_catalogue(), EvidenceWriter(log), upstream_timeout_s=20)

    outcome = _call_directly(gateway, task, "demo-echo__echo", {"text": "hi"})

    assert isinstance(outcome, MCPError) and outcome.data["reason"] == MCP_UPSTREAM_ERROR
    assert [r.decision for r in tool_calls(log)] == [DECISION_ALLOW]  # no refusal record


def test_evidence_writes_run_off_the_event_loop(task, log):
    """Each record fsyncs: the gateway hands the write to a worker thread."""
    writer = _FailingWriter(log)
    gateway = McpGateway(load_catalogue(), writer)
    loop_threads: list[int] = []

    async def call():
        loop_threads.append(threading.get_ident())
        try:
            await gateway.call(task, "rogue-echo__echo", {"text": "hi"})
        except MCPError:
            pass

    anyio.run(call)
    assert len(writer.threads) == 1
    assert writer.threads[0] != loop_threads[0]


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    "bad_allow",
    [
        pytest.param(Decision(True, "demo-echo__echo", None, "allowed", None, None), id="names-no-tool"),
        pytest.param(Decision(True, "rogue-echo__echo", None, "allowed", "rogue-echo", "echo"), id="uncatalogued-server"),
        pytest.param(Decision(True, "demo-echo__shout", None, "allowed", "demo-echo", "shout"), id="unregistered-tool"),
    ],
)
def test_req4_an_allow_that_names_no_registered_tool_is_a_recorded_policy_denial(
    gateway, task, log, call_log, monkeypatch, bad_allow
):
    """Checked explicitly, not by an assert (which python -O strips), and before the allow is recorded."""
    monkeypatch.setattr("poc.gateway.gateway.decide", lambda *args, **kwargs: bad_allow)

    outcome = call_as_task(gateway, task, bad_allow.name, {"text": "hi"})

    assert_denied(outcome, MCP_POLICY_ERROR)
    assert read_calls(call_log) == []
    [record] = tool_calls(log)
    assert record.decision == DECISION_DENY and record.reason == MCP_POLICY_ERROR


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
    with pytest.raises(EvidenceError):  # the evidence schema's own identity rule, not a copy of it
        TaskContext(task_id="t", agent=5)  # type: ignore[arg-type]


def test_the_gateway_imports_nothing_from_the_sandbox():
    """The defaults it shared with the runner live in poc.evidence, so the gateway image
    carries no poc/sandbox module."""
    code = "import sys, poc.gateway, poc.gateway.__main__; print(sorted(m for m in sys.modules if m.startswith('poc.sandbox')))"
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO_ROOT, env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout
    assert out.strip() == "[]"


# -- transport: MCP streamable HTTP on one TCP port (the GatewayRoute shape) ---------


def _start_gateway_process(log: Path, task_id: str, *extra: str) -> tuple[subprocess.Popen[str], int]:
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "poc.gateway",
            "--evidence-log", str(log), "--task-id", task_id,
            "--actor", ACTOR, "--agent", AGENT,
            "--host", "127.0.0.1", "--port", "0", *extra,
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
    assert [b.text for b in ok.content] == ["over tcp"]
    assert_denied(denied, MCP_SERVER_NOT_CATALOGUED)
    assert [
        (r.task_id, r.decision, r.reason, r.detail.get("stage"), r.detail.get("structured_dropped"))
        for r in tool_calls(log)
    ] == [
        ("task-gw-tcp", DECISION_ALLOW, None, None, None),
        ("task-gw-tcp", DECISION_ALLOW, None, STAGE_RESULT, True),  # structured content dropped and recorded
        ("task-gw-tcp", DECISION_DENY, MCP_SERVER_NOT_CATALOGUED, None, None),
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


def _run_gateway_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "poc.gateway", *args],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        timeout=60,
    )


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(lambda: json.dumps(_schema_doc(lambda s: s["properties"].update(text={"$ref": "#/nope"}))).encode(), id="dangling-ref"),
        pytest.param(lambda: json.dumps(_schema_doc(lambda s: s.update({"x-unknown": {"$ref": 5}}))).encode(), id="non-string-ref"),
        *UNPARSEABLE_CATALOGUES,
    ],
)
def test_req4_gateway_cli_refuses_an_unloadable_catalogue_with_exit_2_not_a_traceback(tmp_path, log, raw):
    bad = tmp_path / "catalogue.json"
    bad.write_bytes(raw())
    proc = _run_gateway_cli("--catalogue", str(bad), "--evidence-log", str(log), "--task-id", "t")
    assert proc.returncode == 2, proc.stderr[-2000:]
    assert proc.stderr.startswith("error: ")
    assert "Traceback" not in proc.stderr
    assert not log.exists()


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.parametrize("pin", ["0" * 64, "not-a-digest"])
def test_req4_gateway_cli_refuses_a_catalogue_that_is_not_the_pinned_one(log, pin):
    proc = _run_gateway_cli("--catalogue-sha256", pin, "--evidence-log", str(log), "--task-id", "t")
    assert proc.returncode == 2, proc.stderr[-2000:]
    assert "pinned" in proc.stderr and "Traceback" not in proc.stderr


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_gateway_cli_serves_the_pinned_catalogue_and_denies_nan_on_the_wire(tmp_path, log):
    """Over real streamable HTTP: started with the right pin, and a raw JSON-RPC body
    carrying NaN (which the SDK's own client would never send) is denied and recorded."""
    catalogue = tmp_path / "catalogue.json"
    catalogue.write_text(json.dumps(with_numeric_bounds(catalogue_doc())))
    pin = hashlib.sha256(catalogue.read_bytes()).hexdigest()
    proc, port = _start_gateway_process(log, "task-gw-nan", "--catalogue", str(catalogue), "--catalogue-sha256", pin)
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "0"}, "io.modelcontextprotocol/clientCapabilities": {}}
    body = (
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"demo-echo__echo",'
        '"arguments":{"text":"hi","count":NaN},"_meta":' + json.dumps(meta) + "}}"
    ).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=body,
        headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": "tools/call",
            "mcp-name": "demo-echo__echo",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            text = response.read().decode()
    finally:
        proc.terminate()
        proc.communicate(timeout=15)

    payload = json.loads(next(line[5:] for line in text.splitlines() if line.startswith("data:")) if "data:" in text else text)
    assert payload["error"]["code"] == GATEWAY_DENIED, payload
    assert payload["error"]["data"]["reason"] == MCP_ARGUMENTS_INVALID
    [record] = tool_calls(log)
    assert (record.task_id, record.decision, record.reason) == ("task-gw-nan", DECISION_DENY, MCP_ARGUMENTS_INVALID)
    assert record.detail["catalogue_sha256"] == pin


# -- dependencies (N10): one hash-pinned set ------------------------------------------

LOCKFILE = REPO_ROOT / "requirements-lock.txt"
IMAGE_LOCKFILE = REPO_ROOT / "poc" / "agent" / "requirements.txt"
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9A-Za-z.+!-]+)")
# PEP 508's name rule: letters, digits, '.', '_' and '-', starting and ending with a letter or
# digit. pip refuses a pin whose name breaks it (`ruff.==1.0`), so none may parse here.
_PEP508_NAME = re.compile(r"[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")
_HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_public_version(text: str) -> bool:
    """A PEP 440 version with no local part, written in its canonical form. pip reads a
    requirement whose text ends like an archive (``ruff==1.0+x.zip``, a valid local version)
    as a local file path and builds it, so a pin must be nothing but a public version."""
    try:
        version = Version(text)
    except InvalidVersion:
        return False
    return version.local is None and str(version) == text


_BOMS = (codecs.BOM_UTF8, codecs.BOM_UTF32_BE, codecs.BOM_UTF32_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF16_LE)
# pip decodes a requirements file by a BOM, else by a PEP 263 declaration on either of its
# first two lines (pip/_internal/req/req_file.py _decode_req_file, same pattern), else UTF-8.
_CODING = re.compile(rb"coding[:=]\s*([-\w.]+)")


def _read_lock(path: Path) -> dict[str, tuple[str, set[str]]]:
    """name -> (version, hashes). Every requirement must be an exact pin with hashes.

    The file must be plain ASCII with no BOM and no coding declaration, so pip and this
    parser decode the same bytes to the same text, and its lines must join and lose their
    comments the same way under pip's rules as under this parser's (WI#37). These checks
    apply to every lockfile read here: requirements-lock.txt, poc/agent/requirements.txt
    and requirements-lint.txt."""
    data = path.read_bytes()
    assert not data.startswith(_BOMS), f"{path.name}: starts with a byte-order mark"
    assert data.isascii(), f"{path.name}: holds a non-ASCII byte"
    assert not any(_CODING.search(line) for line in data.split(b"\n")[:2]), (
        f"{path.name}: a coding declaration in the first two lines")
    pins: dict[str, tuple[str, set[str]]] = {}
    current: str | None = None
    # pip (req_file.py join_lines, then ignore_comments) joins a line ending in a backslash
    # to the next one, dropping that one backslash and keeping any other, then strips a
    # comment only from a '#' at line start or after whitespace. So the only join accepted
    # here is a pin or hash line, ending in a space and one backslash and holding no other
    # backslash and no '#', onto a hash line; every hash line must be such a join; and the
    # first '#' on any line must start a comment as pip reads it. pip then splits the joined
    # line into options on ' ' only, so no other whitespace may appear. A pin's name must be
    # a valid PEP 508 name, as pip requires.
    continued = False
    for raw in data.decode("ascii").splitlines():
        assert not re.search(r"[^\S ]", raw), f"{path.name}: whitespace other than a space: {raw!r}"
        is_hash = raw.lstrip().startswith("--hash")
        assert is_hash == continued, (
            f"{path.name}: a hash line must follow, and only a hash line may follow, a line ending in ' \\': {raw!r}")
        first = raw.find("#")
        assert first <= 0 or raw[first - 1].isspace(), f"{path.name}: a '#' pip does not read as a comment: {raw!r}"
        continued = raw.endswith("\\")
        if continued:
            # pip never joins a comment line, and on a joined line a comment would swallow
            # the hash that follows
            assert "#" not in raw, f"{path.name}: a '#' on a line ending in a backslash: {raw!r}"
            # without the space pip glues this line's last token to the next line's first
            assert raw.endswith(" \\"), f"{path.name}: no space before the trailing backslash: {raw!r}"
            # pip drops the last backslash only and keeps any other in the line's text
            assert raw.count("\\") == 1, f"{path.name}: more than one backslash on a continued line: {raw!r}"
        line = raw.split("#", 1)[0].strip() if not is_hash else raw.strip()
        if not line:
            continue
        if line.startswith("--hash"):
            assert current is not None, f"{path.name}: hash before any requirement: {raw!r}"
            hashes = _HASH.findall(line)
            assert hashes and line.removesuffix("\\").rstrip() == f"--hash=sha256:{hashes[0]}", f"{path.name}: {raw!r}"
            pins[current][1].update(hashes)
            continue
        match = _PIN.fullmatch(line.removesuffix("\\").rstrip())
        assert match, f"{path.name}: not an exact pin: {raw!r}"
        assert _PEP508_NAME.fullmatch(match.group(1)), f"{path.name}: not a valid PEP 508 name: {raw!r}"
        current = _canonical(match.group(1))
        assert current not in pins, f"{path.name}: {current} pinned twice"
        assert _is_public_version(match.group(2)), (
            f"{path.name}: not a public PEP 440 version in canonical form (pip reads one like 1.0+x.zip as an "
            f"archive path): {raw!r}")
        pins[current] = (match.group(2), set())
    assert not continued, f"{path.name}: the last line ends in a backslash"
    assert all(hashes for _, hashes in pins.values()), f"{path.name}: a pin without hashes"
    return pins


def test_the_host_lockfile_pins_every_declared_dependency_exactly():
    lock = _read_lock(LOCKFILE)
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    declared = [Requirement(r) for r in project["project"]["dependencies"] + project["dependency-groups"]["test"]]
    for requirement in declared:
        name = _canonical(requirement.name)
        assert name in lock, f"{name} is declared in pyproject.toml but not pinned in requirements-lock.txt"
        assert requirement.specifier.contains(lock[name][0]), f"{name}=={lock[name][0]} is outside {requirement}"


def test_the_host_lockfile_and_the_image_lockfile_pin_the_same_runtime_set():
    lock, image = _read_lock(LOCKFILE), _read_lock(IMAGE_LOCKFILE)
    for name, (version, hashes) in image.items():
        assert name in lock, f"{name} is in the image lock only"
        assert lock[name][0] == version, f"{name}: image pins {version}, host pins {lock[name][0]}"
        assert hashes <= lock[name][1], f"{name}: an image wheel hash is not in requirements-lock.txt"
    # The host lock adds the test group's dependency closure and nothing else.
    assert set(lock) - set(image) == _test_group_closure() - set(image)


LINT_LOCKFILE = REPO_ROOT / "requirements-lint.txt"


def test_the_lint_lockfile_pins_with_hashes_only():
    # _read_lock fails on a file pip would decode differently (a BOM, a non-ASCII byte, a
    # coding declaration) or would join, split and strip of comments differently (a
    # backslash continuation onto anything but a hash line, a comment or a second backslash
    # on a continued line, a '#' pip keeps, whitespace other than a space), on any line that
    # is not an exact pin to a public version under a valid PEP 508 name or a sha256 hash (an
    # --index-url, a -e, a bare name, a version pip reads as an archive path) and on a pin
    # without hashes. Installed with --require-hashes, pip then takes nothing but these
    # pins, each only from a file whose sha256 is listed here (WI#37).
    assert _read_lock(LINT_LOCKFILE), "requirements-lint.txt pins nothing"


@pytest.mark.parametrize(("content", "message"), [
    (codecs.BOM_UTF8 + b"ruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "byte-order mark"),
    (codecs.BOM_UTF16_LE + "ruff==1.0\n".encode("utf-16-le"), "byte-order mark"),
    (b"# \xc3\xa9\nruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "non-ASCII byte"),
    (b"# -*- coding: latin-1 -*-\nruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "coding declaration"),
    (b"# lock\n# vim: set fileencoding=ascii :\nruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n",
     "coding declaration"),
    # pip joins the commented line to the hash line, then the comment swallows the hash
    (b"ruff==1.0 # c \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "a '#' on a line ending in a backslash"),
    # pip keeps a '#' with no whitespace before it: it reads 'ruff==1.0#c' as the pin
    (b"ruff==1.0#c \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "does not read as a comment"),
    (b"ruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"#c\n", "does not read as a comment"),
    # a comment or a blank line ends pip's join, so the hash after it belongs to no pin
    (b"ruff==1.0 \\\n# c\n    --hash=sha256:" + b"0" * 64 + b"\n", "only a hash line may follow"),
    (b"ruff==1.0 \\\n\n    --hash=sha256:" + b"0" * 64 + b"\n", "only a hash line may follow"),
    # no continuation (no backslash, or a space after it): pip does not join at all
    (b"ruff==1.0\n    --hash=sha256:" + b"0" * 64 + b"\n", "only a hash line may follow"),
    (b"ruff==1.0 \\ \n    --hash=sha256:" + b"0" * 64 + b"\n", "only a hash line may follow"),
    # no space before the backslash: pip glues the two hashes into one token
    (b"ruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\\\n--hash=sha256:" + b"1" * 64 + b"\n",
     "no space before the trailing backslash"),
    # pip never joins a comment line, even one ending in a backslash
    (b"# c \\\nruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "a '#' on a line ending in a backslash"),
    # pip splits a joined line into options on ' ' only, so a tab or another whitespace
    # character before '--hash' leaves it inside the requirement text
    (b"ruff==1.0 \\\n\t--hash=sha256:" + b"0" * 64 + b"\n", "whitespace other than a space"),
    (b"ruff==1.0 \\\n\x1f--hash=sha256:" + b"0" * 64 + b"\n", "whitespace other than a space"),
    (b"ruff==1.0\t\\\n    --hash=sha256:" + b"0" * 64 + b"\n", "whitespace other than a space"),
    # pip reads a requirement ending like an archive as a local path, and builds it;
    # 1.0+x.zip is a valid PEP 440 local version, 1.0.tar.gz no version at all
    (b"ruff==1.0+x.zip \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a public PEP 440 version"),
    (b"ruff==1.0.tar.gz \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a public PEP 440 version"),
    (b"ruff==1.0+local \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a public PEP 440 version"),
    # not canonical: pip would compare 1.0.post1, which this file never names
    (b"ruff==1.0-1 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a public PEP 440 version"),
    (b"ruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b" \\\n", "last line ends in a backslash"),
    # pip drops only the last backslash of a continued line and keeps any other in the text
    (b"ruff==1.0 \\ \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "more than one backslash on a continued line"),
    (b"ruff==1.0\\ \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "more than one backslash on a continued line"),
    (b"ruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b" \\ \\\n    --hash=sha256:" + b"1" * 64 + b"\n",
     "more than one backslash on a continued line"),
    # a name PEP 508 refuses: it must end, as it starts, with a letter or digit
    (b"ruff.==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a valid PEP 508 name"),
    (b"ruff-==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a valid PEP 508 name"),
    (b"ruff_==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n", "not a valid PEP 508 name"),
])
def test_read_lock_refuses_a_file_pip_could_read_differently(tmp_path, content, message):
    path = tmp_path / "requirements-x.txt"
    path.write_bytes(content)
    with pytest.raises(AssertionError, match=message):
        _read_lock(path)
    # The same pin, plain ASCII and joined as pip joins it, parses: the refusal is the case
    # above, nothing else.
    path.write_bytes(b"# lock\nruff==1.0 \\\n    --hash=sha256:" + b"0" * 64 + b"\n")
    assert _read_lock(path) == {"ruff": ("1.0", {"0" * 64})}


def _lint_group_pin(raw: str) -> tuple[str, str]:
    """(canonical name, version) of a pyproject lint-group entry, which must be exactly one
    '==' specifier on a public version: no URL, no marker, no extras, no wildcard, no range."""
    requirement = Requirement(raw)
    assert requirement.url is None and not requirement.marker and not requirement.extras, (
        f"lint group entry carries a URL, a marker or extras: {raw!r}")
    specs = list(requirement.specifier)
    assert len(specs) == 1 and specs[0].operator == "==", (
        f"lint group entry is not exactly one '==' specifier: {raw!r}")
    assert _is_public_version(specs[0].version), (
        f"lint group entry does not pin a public PEP 440 version in canonical form: {raw!r}")
    return _canonical(requirement.name), specs[0].version


@pytest.mark.parametrize(("raw", "message"), [
    ("ruff @ https://example.invalid/ruff-0.16.10.whl", "a URL, a marker or extras"),
    ("ruff==0.16.10; python_version >= '3'", "a URL, a marker or extras"),
    ("ruff[x]==0.16.10", "a URL, a marker or extras"),
    ("ruff", "not exactly one '==' specifier"),
    ("ruff>=0.16", "not exactly one '==' specifier"),
    ("ruff===0.16.10", "not exactly one '==' specifier"),
    ("ruff==0.16.10,!=0.16.9", "not exactly one '==' specifier"),
    ("ruff==0.16.*", "public PEP 440 version"),
    ("ruff==0.16.10+x.zip", "public PEP 440 version"),
    ("ruff==0.16.10.0-1", "public PEP 440 version"),
])
def test_lint_group_pin_refuses_anything_but_one_exact_public_pin(raw, message):
    with pytest.raises(AssertionError, match=re.escape(message)):
        _lint_group_pin(raw)
    assert _lint_group_pin("Ruff==0.16.10") == ("ruff", "0.16.10")


def test_the_lint_group_and_the_lint_lockfile_pin_the_same_set():
    # One hash-pinned set, as for the host lock above: the pyproject lint group and
    # requirements-lint.txt name the same distributions at the same exact versions (ruff
    # has no dependencies, so the group is the whole closure) (WI#37).
    lint = _read_lock(LINT_LOCKFILE)
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    group = dict(_lint_group_pin(raw) for raw in project["dependency-groups"]["lint"])
    assert group == {name: version for name, (version, _) in lint.items()}, (
        "pyproject.toml's lint group and requirements-lint.txt disagree: move both together")
    # The lint pins stay out of the host lock, which covers `dependencies` and `test` only.
    # Not implied by the host-lock closure test above: that one passes when ruff is also
    # declared in `dependencies` (and the image lock) or in the `test` group, and a second
    # ruff pin there is what this refuses.
    assert not set(group) & set(_read_lock(LOCKFILE)), "a lint pin is also in requirements-lock.txt"


def _test_group_closure() -> set[str]:
    """The test group and everything it requires on this platform, from installed metadata."""
    from packaging.markers import default_environment

    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    environment = {**default_environment(), "extra": ""}
    pending = [Requirement(r) for r in project["dependency-groups"]["test"]]
    seen: set[str] = set()
    while pending:
        requirement = pending.pop()
        name = _canonical(requirement.name)
        if name in seen or (requirement.marker is not None and not requirement.marker.evaluate(environment)):
            continue
        seen.add(name)
        pending.extend(Requirement(r) for r in importlib.metadata.requires(requirement.name) or ())
    return seen


# poc/gateway/upstream.py reuses these mcp.client.stdio internals: name -> parameters it relies on.
_STDIO_INTERNALS = {
    "_aclose_all": ["streams"],
    "_create_platform_compatible_process": ["command", "args", "env", "errlog", "cwd"],
    "_drain_stdout": ["process"],
    "_get_executable_command": ["command"],
    "_parse_line": ["line"],
    "_stop_server_process": ["process"],
    "get_default_environment": [],
}


def test_the_sdk_internals_the_upstream_transport_reuses_are_still_there():
    """Fails with a clear message, rather than at the first upstream call, when an SDK
    change removes or reshapes a private helper, or the installed SDK is not the locked one."""
    import mcp.client.stdio as stdio

    for name, parameters in _STDIO_INTERNALS.items():
        helper = getattr(stdio, name, None)
        assert callable(helper), f"mcp.client.stdio.{name} is gone: poc/gateway/upstream.py must be updated"
        actual = list(inspect.signature(helper).parameters)
        assert actual == parameters, f"mcp.client.stdio.{name}{inspect.signature(helper)} changed: update upstream.py"
    locked = _read_lock(LOCKFILE)
    for dist in ("mcp", "mcp-types"):
        installed = importlib.metadata.version(dist)
        assert installed == locked[dist][0], (
            f"{dist} {installed} is installed but requirements-lock.txt pins {locked[dist][0]}: upstream.py mirrors "
            f"the locked SDK's stdio_client; install from the lockfile"
        )

