"""The approved MCP catalogue: the allowlist the gateway enforces (R-MCP-ALLOWLIST).

The catalogue is a versioned JSON file in git (``catalogue/mcp-catalogue.json``).
It is the only source the gateway uses to decide which servers and tools exist
and what their metadata says. The format is strict, and anything unexpected is
rejected at load time, so a catalogue the gateway cannot fully understand is
never enforced partially::

    {"catalogue_version": str,
     "description":       str,
     "servers": [
       {"id":          lowercase label, e.g. "demo-echo" (no "_", see TOOL_SEPARATOR),
        "version":     str,
        "description": str,
        "launch":      {"transport": "stdio", "module": python module, "args": [str, ...]},
        "tools": [
          {"name":         str matching TOOL_NAME,
           "title":        str (optional),
           "description":  str,
           "input_schema": JSON Schema object (validated as Draft 2020-12)}]}]}

The task sees each tool as ``<server id>__<tool name>`` (``qualified_name``). A
server id cannot contain ``_``, so splitting on the first ``__`` is unambiguous.
A qualified name is at most ``MAX_QUALIFIED_NAME`` characters.

The JSON itself must be plain: a duplicate key, a ``NaN``/``Infinity`` constant
or a number that overflows to infinity (``1e400``) is rejected. An input schema
may only use local references (``$ref`` and ``$dynamicRef`` starting with
``#``). Its root ``$schema``, if present, must name Draft 2020-12
(``SCHEMA_DIALECT``, optionally with a trailing ``#``), and no ``$schema`` may
appear below the root, so every part of the schema is read as Draft 2020-12.
In that dialect the identifier keywords are ``$id``, ``$anchor`` and
``$dynamicAnchor``, and the schema may not contain any of them (an older
dialect's ``id`` is then an ordinary unknown keyword). These load checks reject
the identifier keywords jsonschema 2020-12 knows about. They do not prove that
no other construct could change what a ``#`` reference resolves to.

The guarantee that does not depend on them: the validator resolves references
against an empty registry (``schema_validator``), so validating arguments
never fetches a schema from a URL or file. A reference that resolves to
anything outside the schema fails, and the gateway denies the call. The
catalogue bytes alone decide what arguments are accepted.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

import referencing
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.protocols import Validator

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOGUE_PATH = REPO_ROOT / "catalogue" / "mcp-catalogue.json"

TOOL_SEPARATOR = "__"
TRANSPORT_STDIO = "stdio"
TRANSPORTS = (TRANSPORT_STDIO,)

# Matched with fullmatch: "$" would also accept a trailing newline.
SERVER_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
MAX_QUALIFIED_NAME = 128  # the gateway rejects longer requested names unparsed
_REF_KEYWORDS = ("$ref", "$dynamicRef")
# Keywords that set a base URI or name a schema; any of them could rebase a "#" reference.
_IDENTIFIER_KEYWORDS = ("$id", "$anchor", "$dynamicAnchor")
# The only dialect a root "$schema" may name. Another dialect would make jsonschema
# validate (part of) the schema under rules where other keywords are identifiers,
# e.g. draft-04's "id".
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_ACCEPTED_DIALECTS = (SCHEMA_DIALECT, SCHEMA_DIALECT + "#")

_TOP_KEYS = {"catalogue_version", "description", "servers"}
_SERVER_KEYS = {"id", "version", "description", "launch", "tools"}
_LAUNCH_KEYS = {"transport", "module", "args"}
_TOOL_KEYS = {"name", "description", "input_schema"}
_TOOL_OPTIONAL_KEYS = frozenset({"title"})


class CatalogueError(ValueError):
    """The catalogue file is unreadable or violates the catalogue format."""


@dataclass(frozen=True)
class StdioLaunch:
    """How the gateway starts a catalogued server: ``python -m <module> <args>``."""

    module: str
    args: tuple[str, ...] = ()
    transport: str = TRANSPORT_STDIO


@dataclass(frozen=True)
class CatalogueTool:
    name: str
    description: str
    input_schema: dict[str, Any]  # private copy; use schema() to hand it out
    validator: Validator = field(repr=False, compare=False)
    title: str | None = None

    def schema(self) -> dict[str, Any]:
        """A fresh copy of the registered input schema (callers may mutate it)."""
        return copy.deepcopy(self.input_schema)


@dataclass(frozen=True)
class CatalogueServer:
    id: str
    version: str
    description: str
    launch: StdioLaunch
    tools: Mapping[str, CatalogueTool]


@dataclass(frozen=True)
class Catalogue:
    version: str
    description: str
    servers: Mapping[str, CatalogueServer]
    sha256: str  # digest of the exact bytes loaded; ties every decision to one revision
    source: str

    def server(self, server_id: str) -> CatalogueServer | None:
        return self.servers.get(server_id)

    def tool(self, server_id: str, tool_name: str) -> CatalogueTool | None:
        server = self.servers.get(server_id)
        return None if server is None else server.tools.get(tool_name)


def qualified_name(server_id: str, tool_name: str) -> str:
    """The name the task sees for a catalogued tool."""
    return f"{server_id}{TOOL_SEPARATOR}{tool_name}"


def split_qualified_name(name: str) -> tuple[str, str] | None:
    """``"demo-echo__echo"`` -> ``("demo-echo", "echo")``; ``None`` if malformed."""
    server_id, sep, tool_name = name.partition(TOOL_SEPARATOR)
    if not sep or not server_id or not tool_name:
        return None
    return server_id, tool_name


# -- loading -------------------------------------------------------------------


def _keys(where: str, data: Any, required: set[str], optional: frozenset[str] = frozenset()) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise CatalogueError(f"{where} must be an object, got {type(data).__name__}")
    missing = sorted(required - set(data))
    extra = sorted(set(data) - required - optional)
    if missing:
        raise CatalogueError(f"{where} is missing: {', '.join(missing)}")
    if extra:
        raise CatalogueError(f"{where} has unknown keys: {', '.join(extra)}")
    return data


def _text(where: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CatalogueError(f"{where} must be a non-empty string, got {value!r}")
    return value


def _parse_launch(where: str, data: Any) -> StdioLaunch:
    data = _keys(where, data, _LAUNCH_KEYS)
    if data["transport"] not in TRANSPORTS:
        raise CatalogueError(f"{where}.transport must be one of {TRANSPORTS}, got {data['transport']!r}")
    module = data["module"]
    if not isinstance(module, str) or not _MODULE.fullmatch(module):
        raise CatalogueError(f"{where}.module must be a dotted python module name, got {module!r}")
    args = data["args"]
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise CatalogueError(f"{where}.args must be a list of strings")
    return StdioLaunch(module=module, args=tuple(args), transport=data["transport"])


def _non_local_ref(node: Any) -> str | None:
    """The first ``$ref``/``$dynamicRef`` in ``node`` that does not start with ``#``.

    Walks the whole document, including ``enum``/``const`` values, so it errs
    towards rejecting.
    """
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key in _REF_KEYWORDS and isinstance(value, str) and not value.startswith("#"):
                return value
            found = _non_local_ref(value)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _non_local_ref(item)
            if found is not None:
                return found
    return None


def _identifier_keyword(node: Any, root: bool = True) -> str | None:
    """The first identifier keyword in ``node`` (``$schema`` counts below the root).

    Walks the whole document, like ``_non_local_ref``, so a property that is
    literally named ``$id`` is rejected too.
    """
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key in _IDENTIFIER_KEYWORDS or (key == "$schema" and not root):
                return key
            found = _identifier_keyword(value, root=False)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _identifier_keyword(item, root=False)
            if found is not None:
                return found
    return None


def schema_validator(schema: Mapping[str, Any]) -> Validator:
    """The Draft 2020-12 validator for a registered input schema.

    It resolves references against an empty registry, so no reference is ever
    retrieved from outside the schema, even if a schema got past the load checks.
    """
    return Draft202012Validator(schema, registry=referencing.Registry())


def _parse_tool(where: str, data: Any) -> CatalogueTool:
    data = _keys(where, data, _TOOL_KEYS, _TOOL_OPTIONAL_KEYS)
    name = data["name"]
    if not isinstance(name, str) or not TOOL_NAME.fullmatch(name):
        raise CatalogueError(f"{where}.name must match {TOOL_NAME.pattern}, got {name!r}")
    schema = data["input_schema"]
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        raise CatalogueError(f"{where}.input_schema must be a JSON Schema with type 'object'")
    if "$schema" in schema and schema["$schema"] not in _ACCEPTED_DIALECTS:
        # Checked first: under another dialect the identifier check below would be incomplete.
        raise CatalogueError(
            f"{where}.input_schema $schema must be {SCHEMA_DIALECT!r}, since another dialect has other "
            f"schema identifiers; got {schema['$schema']!r}"
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise CatalogueError(f"{where}.input_schema is not a valid JSON Schema: {exc.message}") from exc
    ref = _non_local_ref(schema)
    if ref is not None:
        raise CatalogueError(f"{where}.input_schema may only use local '#...' references, got {ref!r}")
    keyword = _identifier_keyword(schema)
    if keyword is not None:
        raise CatalogueError(f"{where}.input_schema may not declare schema identifiers, got {keyword!r}")
    title = data.get("title")
    schema = copy.deepcopy(dict(schema))
    return CatalogueTool(
        name=name,
        description=_text(f"{where}.description", data["description"]),
        input_schema=schema,
        validator=schema_validator(schema),
        title=None if title is None else _text(f"{where}.title", title),
    )


def _parse_server(where: str, data: Any) -> CatalogueServer:
    data = _keys(where, data, _SERVER_KEYS)
    server_id = data["id"]
    if not isinstance(server_id, str) or not SERVER_ID.fullmatch(server_id):
        raise CatalogueError(f"{where}.id must match {SERVER_ID.pattern}, got {server_id!r}")
    tools_data = data["tools"]
    if not isinstance(tools_data, list) or not tools_data:
        raise CatalogueError(f"{where}.tools must be a non-empty list")
    tools: dict[str, CatalogueTool] = {}
    for i, entry in enumerate(tools_data):
        tool = _parse_tool(f"{where}.tools[{i}]", entry)
        if tool.name in tools:
            raise CatalogueError(f"{where}: duplicate tool {tool.name!r}")
        qualified = qualified_name(server_id, tool.name)
        if len(qualified) > MAX_QUALIFIED_NAME:
            raise CatalogueError(f"{where}: {qualified!r} is longer than {MAX_QUALIFIED_NAME} characters")
        tools[tool.name] = tool
    return CatalogueServer(
        id=server_id,
        version=_text(f"{where}.version", data["version"]),
        description=_text(f"{where}.description", data["description"]),
        launch=_parse_launch(f"{where}.launch", data["launch"]),
        tools=MappingProxyType(tools),
    )


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise CatalogueError(f"catalogue: duplicate key {key!r}")
        obj[key] = value
    return obj


def _no_constant(name: str) -> Any:
    raise CatalogueError(f"catalogue: {name} is not valid JSON")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise CatalogueError(f"catalogue: number {text[:40]!r} is out of range")
    return value


def parse_catalogue(raw: bytes, source: str = "<memory>") -> Catalogue:
    """Parse and validate catalogue bytes; raises ``CatalogueError`` on any defect."""
    try:
        data = json.loads(
            raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant, parse_float=_finite_float
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogueError(f"{source}: not valid JSON: {exc}") from exc
    data = _keys("catalogue", data, _TOP_KEYS)
    servers_data = data["servers"]
    if not isinstance(servers_data, list):
        raise CatalogueError("catalogue.servers must be a list")
    servers: dict[str, CatalogueServer] = {}
    for i, entry in enumerate(servers_data):
        server = _parse_server(f"catalogue.servers[{i}]", entry)
        if server.id in servers:
            raise CatalogueError(f"catalogue: duplicate server id {server.id!r}")
        servers[server.id] = server
    return Catalogue(
        version=_text("catalogue.catalogue_version", data["catalogue_version"]),
        description=_text("catalogue.description", data["description"]),
        servers=MappingProxyType(servers),
        sha256=hashlib.sha256(raw).hexdigest(),
        source=source,
    )


def load_catalogue(path: str | os.PathLike[str] = DEFAULT_CATALOGUE_PATH) -> Catalogue:
    """Load the catalogue file; raises ``CatalogueError`` if unreadable or invalid."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise CatalogueError(f"cannot read catalogue {path}: {exc}") from exc
    return parse_catalogue(raw, source=str(path))


__all__ = [
    "DEFAULT_CATALOGUE_PATH",
    "MAX_QUALIFIED_NAME",
    "REPO_ROOT",
    "SCHEMA_DIALECT",
    "SERVER_ID",
    "TOOL_NAME",
    "TOOL_SEPARATOR",
    "TRANSPORT_STDIO",
    "Catalogue",
    "CatalogueError",
    "CatalogueServer",
    "CatalogueTool",
    "StdioLaunch",
    "load_catalogue",
    "parse_catalogue",
    "qualified_name",
    "schema_validator",
    "split_qualified_name",
]
