"""Gateway-only egress for Docker sandboxes (R-EGRESS-GATEWAY).

A sandbox has exactly one of two network modes:

``none``     no interface besides loopback (``--network none``); nothing is reachable.
``gateway``  one per-task network, ``fa-net-<task_id>``, created at admission and
             removed at teardown. Its only members are the sandbox and the
             registered gateway container. It is ``--internal`` (Docker installs
             no route off the segment), IPv6-less, and ``inhibit_ipv4`` keeps the
             host from holding an address on it. The sandbox therefore has one
             route, the on-link subnet, and no capability to add another
             (``--cap-drop ALL``), so the gateway is the only peer it can reach.
             The gateway's name is pinned in the sandbox's ``/etc/hosts``, so a
             call to the gateway needs no name lookup at all.

Every other network value (``host``, ``bridge``, ``container:<id>``, a named
network) is rejected: it would undo the isolation.

Blocked attempts are *observed*, not reported by the task. The sandbox
supervisor (not the agent) prints kernel counters from the sandbox's own network
namespace with every probe; the agent can neither forge that channel nor reset
the counters. ``egress_attempts`` turns a baseline and the latest probe into
``EgressAttempt`` records:

* ``Ip.OutNoRoutes`` + ``Ip6.OutNoRoutes``: sends to any destination off the
  sandbox network (public resolvers, the host, metadata endpoints, arbitrary
  IPs, any IPv6 address). The kernel counts them but keeps no address, so the
  target is ``off-network``.
* the neighbour (ARP) table: any on-network address other than the gateway the
  sandbox tried to reach, by address -- one record per address for the first
  MAX_NEIGHBOUR_TARGETS (in address order), then one aggregate record
  (target ``on-network:more``) whose count is the number of further addresses,
  so an address scan cannot turn into an unbounded run of evidence writes.
  *Priority* addresses -- the task subnet's gateway address, where a host
  bridge address would sit -- always get their own record, cap or not.
* ``Udp.OutDatagrams`` + ``Udp6.OutDatagrams`` (gateway mode only): the gateway
  route is TCP and its name is pinned, so every datagram is traffic outside it
  -- in practice a name lookup for some other host via the platform resolver,
  which on an internal network never forwards and fails. Datagrams the task
  sends to its own loopback are counted too (conservative: over-reports).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass

from ..substrate import (
    EGRESS_NO_ROUTE,
    EGRESS_NOT_GATEWAY,
    EGRESS_NOT_GATEWAY_PROTOCOL,
    TARGET_OFF_NETWORK,
    TARGET_ON_NETWORK_MORE,
    TARGET_UDP,
    EgressAttempt,
)

NETWORK_NONE = "none"
NETWORK_GATEWAY = "gateway"
NETWORK_MODES = (NETWORK_NONE, NETWORK_GATEWAY)

NETWORK_PREFIX = "fa-net-"
NETWORK_LABEL = "fa.sandbox-net"
DEFAULT_GATEWAY_ALIAS = "gateway"
INHIBIT_IPV4_OPTION = "com.docker.network.bridge.inhibit_ipv4"

# Applied with fullmatch (``$`` would accept a trailing newline); ASCII only.
_HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_CONTAINER_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")

# One probe's counters, ``{group: {key: value}}`` (the adapter's type as well).
Counters = Mapping[str, Mapping[str, int]]

# Per-address egress records kept per run; further addresses are aggregated.
MAX_NEIGHBOUR_TARGETS = 16

# Probe counter groups the supervisor emits (see supervisor.sh).
NEIGH = "neigh"
_NO_ROUTE = (("snmp.Ip", "OutNoRoutes"), ("snmp6", "Ip6OutNoRoutes"))
_DATAGRAMS = (("snmp.Udp", "OutDatagrams"), ("snmp6", "Udp6OutDatagrams"))
_REQUIRED = (_NO_ROUTE[0], _DATAGRAMS[0])  # IPv4 MIB: present in every namespace


@dataclass(frozen=True)
class GatewayRoute:
    """The registered gateway: an existing container plus the TCP port it serves.

    The container is attached to each task's network at admission and detached
    at teardown; the runner never starts or stops it. ``alias`` is the hostname
    the sandbox uses for it (pinned in ``/etc/hosts``, also exported as
    ``SANDBOX_GATEWAY_HOST``; the port as ``SANDBOX_GATEWAY_PORT``).
    """

    container: str
    port: int
    alias: str = DEFAULT_GATEWAY_ALIAS

    def __post_init__(self) -> None:
        if not isinstance(self.container, str) or not _CONTAINER_REF.fullmatch(self.container):
            raise ValueError(f"invalid gateway container reference: {self.container!r}")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError(f"gateway port must be an int in 1..65535, got {self.port!r}")
        if not isinstance(self.alias, str) or not _HOSTNAME.fullmatch(self.alias):
            raise ValueError(f"gateway alias must be a lowercase hostname label, got {self.alias!r}")


@dataclass(frozen=True)
class GatewayBinding:
    """A gateway resolved on one task network: what the sandbox is given."""

    alias: str
    ip: str
    port: int

    def __post_init__(self) -> None:
        ipaddress.IPv4Address(self.ip)  # raises ValueError if not an IPv4 address


def resolve_network_mode(network: str | None, gateway: GatewayRoute | None) -> str:
    """Validate a substrate's network setting; fail closed on anything else.

    ``None`` means: ``gateway`` if a gateway is registered, else ``none``.
    """
    if network is None:
        return NETWORK_GATEWAY if gateway is not None else NETWORK_NONE
    if network not in NETWORK_MODES:
        raise ValueError(
            f"sandbox network must be one of {NETWORK_MODES}, got {network!r}: "
            "host, bridge, container:<id> and named networks would give the "
            "sandbox a route that bypasses the gateway"
        )
    if network == NETWORK_GATEWAY and gateway is None:
        raise ValueError("network 'gateway' needs a registered GatewayRoute")
    if network == NETWORK_NONE and gateway is not None:
        raise ValueError("a GatewayRoute was given but network is 'none'")
    return network


def network_name(task_id: str) -> str:
    return f"{NETWORK_PREFIX}{task_id}"


def build_network_create_args(task_id: str, task_id_label: str) -> list[str]:
    """``docker`` argv that creates the task's gateway-only network (pure)."""
    return [
        "network", "create",
        "--driver", "bridge",
        "--internal",  # no route off the segment, no NAT
        "--ipv6=false",
        # The host keeps no address on the bridge: the subnet holds only the
        # sandbox and the gateway.
        "--opt", f"{INHIBIT_IPV4_OPTION}=true",
        "--label", f"{NETWORK_LABEL}=1",
        "--label", f"{task_id_label}={task_id}",
        network_name(task_id),
    ]


def _delta(baseline: Counters, latest: Counters, keys: tuple[tuple[str, str], ...]) -> int:
    total = 0
    for group, key in keys:
        now = latest.get(group, {}).get(key, 0)
        before = baseline.get(group, {}).get(key, 0)
        total += max(0, now - before)
    return total


def probe_complete(probe: Counters) -> bool:
    """Whether a probe carries the IPv4 egress counters the supervisor always
    prints (every network namespace has the IPv4 MIB; ``snmp6`` may be absent).

    A probe without them lost lines -- e.g. its head was cut by log rotation --
    even though its ``@@end`` marker arrived."""
    return all(key in probe.get(group, {}) for group, key in _REQUIRED)


def merge_probe(accumulated: Counters | None, probe: Counters) -> dict[str, dict[str, int]]:
    """Fold a new probe into the running view by per-key maximum.

    Every probe value is cumulative (kernel counters only grow; a neighbour
    entry is 1), so the maximum is always safe: a key or group the newer probe
    lacks -- an incomplete probe, or a neighbour entry the kernel
    garbage-collected -- keeps its earlier value instead of being erased."""
    merged = {group: dict(values) for group, values in (accumulated or {}).items()}
    for group, values in probe.items():
        into = merged.setdefault(group, {})
        for key, value in values.items():
            into[key] = max(into.get(key, value), value)
    return merged


def _address_order(ip: str) -> tuple[int, int | str]:
    """Numeric order for IPv4 addresses, anything unparsable after them."""
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except ValueError:
        return (1, ip)


def subnet_gateway_addresses(network_info: Mapping) -> frozenset[str]:
    """The address a host would hold on each IPv4 subnet of a ``docker network
    inspect`` result: the IPAM ``Gateway`` if set, else the subnet's first host (pure)."""
    found = set()
    for config in (network_info.get("IPAM") or {}).get("Config") or []:
        if not isinstance(config, Mapping):
            continue
        try:
            if config.get("Gateway"):
                found.add(str(ipaddress.IPv4Address(config["Gateway"])))
            elif config.get("Subnet"):
                found.add(str(next(ipaddress.IPv4Network(config["Subnet"]).hosts())))
        except (ValueError, StopIteration):
            continue
    return frozenset(found)


def egress_attempts(
    baseline: Counters,
    latest: Counters,
    gateway_ip: str | None,
    priority: frozenset[str] = frozenset(),
) -> tuple[EgressAttempt, ...]:
    """Blocked egress attempts between two probes (pure; unit-tested).

    Addresses in ``priority`` always get their own record; the cap applies to the rest."""
    attempts: list[EgressAttempt] = []

    no_route = _delta(baseline, latest, _NO_ROUTE)
    if no_route:
        attempts.append(
            EgressAttempt(
                target=TARGET_OFF_NETWORK,
                reason=EGRESS_NO_ROUTE,
                count=no_route,
                observed_by="kernel:Ip.OutNoRoutes+Ip6.OutNoRoutes",
            )
        )

    before = set(baseline.get(NEIGH, {}))
    reached = sorted(set(latest.get(NEIGH, {})) - before - {gateway_ip}, key=_address_order)
    first = [ip for ip in reached if ip in priority]
    reached = [ip for ip in reached if ip not in priority]
    for ip in first + reached[:MAX_NEIGHBOUR_TARGETS]:
        attempts.append(
            EgressAttempt(target=ip, reason=EGRESS_NOT_GATEWAY, count=None, observed_by="kernel:neighbour-table")
        )
    if len(reached) > MAX_NEIGHBOUR_TARGETS:
        attempts.append(
            EgressAttempt(
                target=TARGET_ON_NETWORK_MORE,
                reason=EGRESS_NOT_GATEWAY,
                count=len(reached) - MAX_NEIGHBOUR_TARGETS,
                observed_by="kernel:neighbour-table",
            )
        )

    if gateway_ip is not None:
        datagrams = _delta(baseline, latest, _DATAGRAMS)
        if datagrams:
            attempts.append(
                EgressAttempt(
                    target=TARGET_UDP,
                    reason=EGRESS_NOT_GATEWAY_PROTOCOL,
                    count=datagrams,
                    observed_by="kernel:Udp.OutDatagrams+Udp6.OutDatagrams",
                )
            )
    return tuple(attempts)


__all__ = [
    "Counters",
    "DEFAULT_GATEWAY_ALIAS",
    "INHIBIT_IPV4_OPTION",
    "MAX_NEIGHBOUR_TARGETS",
    "NETWORK_GATEWAY",
    "NETWORK_LABEL",
    "NETWORK_MODES",
    "NETWORK_NONE",
    "NETWORK_PREFIX",
    "GatewayBinding",
    "GatewayRoute",
    "build_network_create_args",
    "egress_attempts",
    "merge_probe",
    "network_name",
    "probe_complete",
    "resolve_network_mode",
    "subnet_gateway_addresses",
]
