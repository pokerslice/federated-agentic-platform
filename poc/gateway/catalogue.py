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
          {"name":          str matching TOOL_NAME,
           "title":         str (optional),
           "description":   str,
           "input_schema":  JSON Schema object (validated as Draft 2020-12),
           "output_schema": JSON Schema object (optional; same rules as input_schema)}]}]}

The task sees each tool as ``<server id>__<tool name>`` (``qualified_name``). A
server id cannot contain ``_``, so splitting on the first ``__`` is unambiguous.
A qualified name is at most ``MAX_QUALIFIED_NAME`` characters.

The JSON itself must be plain: a duplicate key, a ``NaN``/``Infinity`` constant,
a number that overflows to infinity (``1e400``), an integer outside the signed
64-bit range (``MAX_INTEGER``) or nesting deeper than ``MAX_NESTING`` levels is
rejected. Every way the bytes can fail to parse ends as ``CatalogueError``,
never as another exception. A schema (input or output) may only use local
references (``$ref`` and ``$dynamicRef`` whose value is a string starting with
``#``), and every one of them must resolve inside the schema when the
catalogue is loaded. These walks cover the whole schema document, ``enum`` and
``const`` values included, so they err towards rejecting: a property literally
named ``$ref`` is rejected too. Its root ``$schema``, if present, must name Draft 2020-12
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
anything outside the schema fails, and the gateway denies the call, except a
reference to one of jsonschema's bundled metaschemas, which always resolves
offline (nothing is fetched). The load checks reject both forms of reference
anyway. The catalogue bytes alone decide what arguments are accepted.

``load_catalogue`` can pin the file: given ``expected_sha256``, bytes with any
other SHA-256 are refused before they are parsed. The demo runner pins the
digest of the catalogue blob committed at ``HEAD`` (``--catalogue-sha256``).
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
from referencing.jsonschema import DRAFT202012

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOGUE_PATH = REPO_ROOT / "catalogue" / "mcp-catalogue.json"

TOOL_SEPARATOR = "__"
TRANSPORT_STDIO = "stdio"
TRANSPORTS = (TRANSPORT_STDIO,)

# Matched with fullmatch: "$" would also accept a trailing newline.
SERVER_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
MAX_QUALIFIED_NAME = 128  # the gateway rejects longer requested names unparsed
MAX_NESTING = 64  # objects/arrays nested deeper than this are rejected (the repo catalogue uses 8)
MAX_INTEGER = 2**63 - 1  # integers outside -MAX_INTEGER..MAX_INTEGER are rejected
_MAX_INTEGER_DIGITS = len(str(MAX_INTEGER))  # checked before int() runs on the text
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
_TOOL_OPTIONAL_KEYS = frozenset({"title", "output_schema"})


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
    output_schema: dict[str, Any] | None = None  # private copy; use output_schema_copy()
    output_validator: Validator | None = field(default=None, repr=False, compare=False)

    def schema(self) -> dict[str, Any]:
        """A fresh copy of the registered input schema (callers may mutate it)."""
        return copy.deepcopy(self.input_schema)

    def output_schema_copy(self) -> dict[str, Any] | None:
        """A fresh copy of the registered output schema, or ``None`` if none is registered."""
        return None if self.output_schema is None else copy.deepcopy(self.output_schema)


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


def _non_string_ref(node: Any) -> tuple[str, Any] | None:
    """The first ``$ref``/``$dynamicRef`` in ``node`` whose value is not a string.

    Walks the whole document, like ``_non_local_ref``. Under a keyword the
    metaschema does not know, ``check_schema`` never looks at such a value,
    and validation would fail on it only once a reference leads there.
    """
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key in _REF_KEYWORDS and not isinstance(value, str):
                return key, value
            found = _non_string_ref(value)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _non_string_ref(item)
            if found is not None:
                return found
    return None


def _string_refs(node: Any) -> list[str]:
    """Every string ``$ref``/``$dynamicRef`` value in ``node`` (whole document)."""
    refs: list[str] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            for key, value in item.items():
                if key in _REF_KEYWORDS and isinstance(value, str):
                    refs.append(value)
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(item)
    return refs


def _unresolvable_ref(schema: Mapping[str, Any]) -> str | None:
    """The first local reference in ``schema`` that does not resolve to a schema inside it.

    Resolved the way the validator resolves it: against the schema as the root
    resource of an empty registry (``schema_validator``). Any failure to
    resolve, of whatever exception type, counts as unresolvable, and so does a
    reference that lands on something that is not a schema (an object or a
    boolean), such as a string inside ``required``.
    """
    resolver = referencing.Registry().resolver_with_root(DRAFT202012.create_resource(schema))
    for ref in _string_refs(schema):
        try:
            contents = resolver.lookup(ref).contents
        except Exception:
            return ref
        if not isinstance(contents, (Mapping, bool)):
            return ref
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


def _parse_schema(where: str, schema: Any) -> dict[str, Any]:
    """A private copy of a registered schema that passed every load check."""
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        raise CatalogueError(f"{where} must be a JSON Schema with type 'object'")
    if "$schema" in schema and schema["$schema"] not in _ACCEPTED_DIALECTS:
        # Checked first: under another dialect the identifier check below would be incomplete.
        raise CatalogueError(
            f"{where} $schema must be {SCHEMA_DIALECT!r}, since another dialect has other "
            f"schema identifiers; got {schema['$schema']!r}"
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise CatalogueError(f"{where} is not a valid JSON Schema: {exc.message}") from exc
    ref = _non_local_ref(schema)
    if ref is not None:
        raise CatalogueError(f"{where} may only use local '#...' references, got {ref[:200]!r}")
    bad = _non_string_ref(schema)
    if bad is not None:
        raise CatalogueError(f"{where} {bad[0]} must be a string, got {type(bad[1]).__name__}")
    keyword = _identifier_keyword(schema)
    if keyword is not None:
        raise CatalogueError(f"{where} may not declare schema identifiers, got {keyword!r}")
    # After the identifier check: with no identifiers, every "#" reference is
    # resolved against this schema's root, which is what the lookup assumes.
    dangling = _unresolvable_ref(schema)
    if dangling is not None:
        raise CatalogueError(f"{where} has a reference that does not resolve inside it: {dangling[:200]!r}")
    return copy.deepcopy(dict(schema))


def _parse_tool(where: str, data: Any) -> CatalogueTool:
    data = _keys(where, data, _TOOL_KEYS, _TOOL_OPTIONAL_KEYS)
    name = data["name"]
    if not isinstance(name, str) or not TOOL_NAME.fullmatch(name):
        raise CatalogueError(f"{where}.name must match {TOOL_NAME.pattern}, got {name!r}")
    schema = _parse_schema(f"{where}.input_schema", data["input_schema"])
    output = None if "output_schema" not in data else _parse_schema(f"{where}.output_schema", data["output_schema"])
    title = data.get("title")
    return CatalogueTool(
        name=name,
        description=_text(f"{where}.description", data["description"]),
        input_schema=schema,
        validator=schema_validator(schema),
        title=None if title is None else _text(f"{where}.title", title),
        output_schema=output,
        output_validator=None if output is None else schema_validator(output),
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


def _bounded_int(text: str) -> int:
    # The digit count is checked on the text first: int() on a huge literal is
    # slow, and past sys.get_int_max_str_digits() it raises ValueError.
    if len(text.removeprefix("-")) > _MAX_INTEGER_DIGITS or abs(value := int(text)) > MAX_INTEGER:
        raise CatalogueError(f"catalogue: integer {text[:40]!r}{'...' if len(text) > 40 else ''} is out of range")
    return value


def _nested_deeper_than(data: Any, limit: int) -> bool:
    """Whether objects/arrays in ``data`` nest more than ``limit`` levels (iterative)."""
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (Mapping, list)):
            if depth > limit:
                return True
            children = node.values() if isinstance(node, Mapping) else node
            stack.extend((child, depth + 1) for child in children)
    return False


def parse_catalogue(raw: bytes, source: str = "<memory>", expected_sha256: str | None = None) -> Catalogue:
    """Parse and validate catalogue bytes; raises ``CatalogueError`` on any defect.

    With ``expected_sha256``, bytes with another SHA-256 are refused unparsed.
    Whatever goes wrong while parsing or checking (``RecursionError``,
    ``ValueError``, ``TypeError``, ...) is reported as ``CatalogueError``, so a
    catalogue that cannot be fully understood is refused, never half-loaded.
    """
    sha256 = _pinned_digest(raw, source, expected_sha256)
    try:
        return _parse(raw, source, sha256)
    except CatalogueError:
        raise
    except RecursionError as exc:
        raise CatalogueError(f"{source}: nested too deeply") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogueError(f"{source}: not valid JSON: {str(exc)[:200]}") from exc
    except (ValueError, TypeError) as exc:
        raise CatalogueError(f"{source}: cannot be loaded: {str(exc)[:200]}") from exc


def _pinned_digest(raw: Any, source: str, expected_sha256: str | None) -> str:
    if not isinstance(raw, (bytes, bytearray)):
        raise CatalogueError(f"{source}: catalogue content must be bytes, got {type(raw).__name__}")
    sha256 = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is None:
        return sha256
    if not isinstance(expected_sha256, str) or not SHA256_HEX.fullmatch(expected_sha256):
        raise CatalogueError(f"the pinned catalogue sha256 must be 64 lowercase hex digits, got {expected_sha256!r:.80}")
    if sha256 != expected_sha256:
        raise CatalogueError(f"{source}: sha256 {sha256} is not the pinned {expected_sha256}")
    return sha256


def _parse(raw: bytes, source: str, sha256: str) -> Catalogue:
    data = json.loads(
        raw,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_no_constant,
        parse_float=_finite_float,
        parse_int=_bounded_int,
    )
    if _nested_deeper_than(data, MAX_NESTING):
        raise CatalogueError(f"{source}: nested more than {MAX_NESTING} levels deep")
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
        sha256=sha256,
        source=source,
    )


def load_catalogue(
    path: str | os.PathLike[str] = DEFAULT_CATALOGUE_PATH, expected_sha256: str | None = None
) -> Catalogue:
    """Load the catalogue file; raises ``CatalogueError`` if unreadable, invalid or not the pinned digest."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise CatalogueError(f"cannot read catalogue {path}: {exc}") from exc
    return parse_catalogue(raw, source=str(path), expected_sha256=expected_sha256)


__all__ = [
    "DEFAULT_CATALOGUE_PATH",
    "MAX_INTEGER",
    "MAX_NESTING",
    "MAX_QUALIFIED_NAME",
    "REPO_ROOT",
    "SCHEMA_DIALECT",
    "SHA256_HEX",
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
