"""Docker sandbox substrate (dev/test; what pytest runs against).

The package exports the substrate and the names a caller configures or matches
on. Pure helpers (argv builders, probe parsing, egress derivation, the bounded
reader) stay in ``adapter`` and ``network`` and are imported from there.
"""

from .adapter import (
    ADMISSION_TIMEOUT_S,
    AGENT_UID,
    MAX_MISSED_PROBES,
    MIN_ENGINE_VERSION,
    OUTPUT_LIMIT_BYTES,
    REAP_AFTER_S,
    SANDBOX_LABEL,
    SUPERVISOR_SHELL,
    SUPERVISOR_UID,
    TASK_ID_LABEL,
    WORKDIR,
    DockerSubstrate,
)
from .network import (
    INHIBIT_IPV4_OPTION,
    NETWORK_GATEWAY,
    NETWORK_LABEL,
    NETWORK_NONE,
    GatewayBinding,
    GatewayRoute,
    network_name,
)

__all__ = [
    "ADMISSION_TIMEOUT_S",
    "AGENT_UID",
    "INHIBIT_IPV4_OPTION",
    "MAX_MISSED_PROBES",
    "MIN_ENGINE_VERSION",
    "NETWORK_GATEWAY",
    "NETWORK_LABEL",
    "NETWORK_NONE",
    "OUTPUT_LIMIT_BYTES",
    "REAP_AFTER_S",
    "SANDBOX_LABEL",
    "SUPERVISOR_SHELL",
    "SUPERVISOR_UID",
    "TASK_ID_LABEL",
    "WORKDIR",
    "DockerSubstrate",
    "GatewayBinding",
    "GatewayRoute",
    "network_name",
]
