"""MCP gateway: approved-catalogue enforcement (R-MCP-ALLOWLIST, SAD section 7).

``catalogue`` loads and validates the allowlist (``catalogue/mcp-catalogue.json``).
``gateway`` decides each call against it, records the decision as evidence, and
proxies allowed calls. ``python -m poc.gateway`` serves it over MCP streamable
HTTP on one TCP port. ``demo_server`` is the mock MCP server the PoC registers.
"""

from .catalogue import (
    DEFAULT_CATALOGUE_PATH,
    MAX_QUALIFIED_NAME,
    TOOL_SEPARATOR,
    Catalogue,
    CatalogueError,
    CatalogueServer,
    CatalogueTool,
    StdioLaunch,
    load_catalogue,
    parse_catalogue,
    qualified_name,
    split_qualified_name,
)
from .gateway import (
    DENIAL_REASONS,
    GATEWAY_DENIED,
    GATEWAY_EVIDENCE_UNAVAILABLE,
    GATEWAY_NAME,
    GATEWAY_UPSTREAM_ERROR,
    MCP_ARGUMENTS_INVALID,
    MCP_EVIDENCE_UNAVAILABLE,
    MCP_POLICY_ERROR,
    MCP_SERVER_NOT_CATALOGUED,
    MCP_TARGET_MALFORMED,
    MCP_TOOL_NOT_REGISTERED,
    MCP_UPSTREAM_ERROR,
    MCP_UPSTREAM_RESULT_REJECTED,
    TARGET_PREFIX,
    Decision,
    McpGateway,
    TaskContext,
    decide,
    sanitise_result,
    target_for,
)

__all__ = [
    "DEFAULT_CATALOGUE_PATH",
    "DENIAL_REASONS",
    "GATEWAY_DENIED",
    "GATEWAY_EVIDENCE_UNAVAILABLE",
    "GATEWAY_NAME",
    "GATEWAY_UPSTREAM_ERROR",
    "MAX_QUALIFIED_NAME",
    "MCP_ARGUMENTS_INVALID",
    "MCP_EVIDENCE_UNAVAILABLE",
    "MCP_POLICY_ERROR",
    "MCP_SERVER_NOT_CATALOGUED",
    "MCP_TARGET_MALFORMED",
    "MCP_TOOL_NOT_REGISTERED",
    "MCP_UPSTREAM_ERROR",
    "MCP_UPSTREAM_RESULT_REJECTED",
    "TARGET_PREFIX",
    "TOOL_SEPARATOR",
    "Catalogue",
    "CatalogueError",
    "CatalogueServer",
    "CatalogueTool",
    "Decision",
    "McpGateway",
    "StdioLaunch",
    "TaskContext",
    "decide",
    "load_catalogue",
    "parse_catalogue",
    "qualified_name",
    "sanitise_result",
    "split_qualified_name",
    "target_for",
]
