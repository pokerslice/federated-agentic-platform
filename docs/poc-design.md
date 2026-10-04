# PoC Design — Sandboxed Execution + Approved MCP Integration

**Slice of:** `security-architecture.md` (SAD v0.1) — §6 *Runtime Isolation
Requirements* and §7 *Controlled Tool Data and Action Plane* (MCP allowlist half).
**Goal:** demonstrate, entirely locally, that an agent (a) only executes inside an
ephemeral constrained sandbox and (b) can only reach MCP servers registered in an
approved catalogue — every other route is denied **and leaves evidence**.

## What the PoC must prove

1. **Ephemeral sandbox per task** — each agent run gets a fresh container that is
   destroyed afterwards; nothing persists inside it.
2. **Isolation limits enforced** — non-root, read-only rootfs, CPU/memory/pids/time
   caps, no host access.
3. **Default-deny egress** — the sandbox has no network route except the MCP
   gateway. A direct call to any other endpoint (a "provider bypass") fails.
4. **Approved-MCP-only** — the gateway resolves tool calls against a registered,
   versioned catalogue; a request to an uncatalogued server or tool is denied
   with a reason code.
5. **Evidence** — every admission, allowed call, and denial appends one JSON line
   with a shared correlation id: actor, agent, task id, server, tool, decision.
   (A thin foretaste of SAD §15 — full evidence chain is a later slice.)

## Components

```
poc/
├── sandbox/     # runner: creates task identity + ephemeral sandbox, applies
│                #   limits, attaches ONLY the gateway route, tears down.
│                #   Substrate interface with two adapters: docker/ and aca/
├── gateway/     # MCP gateway: the sandbox's sole egress; validates the target
│                #   against the catalogue, proxies approved calls, denies rest
├── agent/       # minimal agent stub (MCP client) that exercises the paths:
│                #   one approved call, one uncatalogued call, one raw-egress try
└── evidence/    # append-only JSONL writer + reconciliation check
catalogue/
└── mcp-catalogue.json   # the allowlist: registered servers, versions, tools
infra/
└── *.bicep      # ACA environment, VNet+NSG, ACR, Log Analytics, identities
```

### Mapping to SAD controls

| SAD control | PoC realisation |
|---|---|
| Ephemeral sandbox per task (§6) | `docker run --rm` per task, fresh short-lived task id |
| Non-root, no host access (§6) | non-root UID, `--read-only`, `--cap-drop=ALL`, no mounts |
| CPU/mem/time/step limits (§6) | `--cpus --memory --pids-limit` + runner wall-clock kill |
| Default-deny egress (§6) | Docker: internal network containing only sandbox + gateway. ACA: VNet-injected internal environment + subnet NSG allowing only the gateway |
| Ephemeral central execution (§6/§12) | ACA: one Job execution per task, no persistent runtime |
| No credentials in agent (§6/§7) | gateway holds any server credential; sandbox gets none |
| MCP catalogue as allowlist (§7) | `catalogue/mcp-catalogue.json`, versioned in git, gated path |
| Tool metadata is controlled content (§7) | gateway serves tool schemas from the catalogue, not from arbitrary endpoints |
| Denials create security events (§3) | evidence JSONL `decision:"deny"` lines + reconciliation test |

## Sandbox runner (`poc/sandbox/`)

Implemented for R-SANDBOX-EPHEMERAL and R-SANDBOX-LIMITS (WI#7). Docker substrate
only; the ACA adapter plugs into the same interface in a later story.

**Interface** (`poc/sandbox/substrate.py`), substrate-neutral:

| Operation | Contract |
|---|---|
| `admit(spec) -> SandboxHandle` | issues a fresh `TaskIdentity` (uuid4 hex, never reused) and creates a sandbox for that task alone; returns once it is ready |
| `run(handle) -> RunResult` | runs the task command, enforces the limits, records the outcome |
| `teardown(handle)` | destroys the sandbox; idempotent; returns only once it is gone |
| `inspect(task_id=None) -> [SandboxInfo]` | the operator's sandbox inventory |

`SandboxRunner.run_task(spec)` drives admit → run → teardown, with teardown in
`finally`, so the sandbox is gone whether the task completed, failed, was killed,
or the substrate raised.

**Recorded outcome** (`RunResult.outcome`): `completed` (exit 0, within limits) ·
`failed` (non-zero exit, within limits) · `killed:<limit>` with `<limit>` one of
`memory | pids | cpu | time`. When several limits trip, the most specific resource
wins (memory > pids > cpu > time); all of them are listed in `limits_exceeded`.

**Limits** (`Limits`): `cpus` (rate cap: throttles, does not kill) ·
`memory_mb` (swap disabled; breach = OOM kill) · `pids` (whole sandbox, including
the 2-process supervisor) · `timeout_s` (wall clock) · optional `cpu_seconds`
(processor-time budget; breach terminates the task).

**Docker adapter** (`poc/sandbox/docker/`):

- One `docker run --detach --rm` container per task, named `fa-sbx-<task_id>` and
  labelled `fa.sandbox=1` and `fa.task-id=<task_id>`. The task id is also in the
  environment as `SANDBOX_TASK_ID`, and the hostname is `sbx-<task_id[:12]>`.
- Isolation is set by the container runtime before any task code runs:
  `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, no bind or
  volume mounts, `--network none` unless a gateway is registered (see *Gateway-only
  egress* below), `--cpus/--memory/--memory-swap/--pids-limit`. The only writable path is
  a private tmpfs `/work` (`noexec,nosuid,nodev`, 16 MiB), so nothing written
  outlives the container.
- Two non-root uids. PID 1 is a supervisor shell (`supervisor.sh`) running as uid
  10000. The task is `docker exec`'d as uid 10001, so with no `CAP_KILL` it cannot
  signal or tamper with the supervisor.
- Limit detection reads the kernel's own counters, never anything the task reports.
  Every poll interval the runner sends `SIGUSR1` to the supervisor. The supervisor
  prints the sandbox's cgroup v2 counters (`memory.events`, `pids.events`,
  `cpu.stat`) to the container log, using shell builtins only, so this still works
  when the task has exhausted its pids. Any breach, or the wall clock running out,
  kills the whole container.
- Self-destruct: the supervisor exits `timeout_s + 30s` after admission, even if the
  runner itself dies, and `--rm` then removes the container.
- The image must provide a POSIX `sh` (with `trap` and `read`) and `sleep`. The
  default image is `alpine:3.20`. The probe needs cgroup v2 with a private cgroup
  namespace, which is Docker's default on cgroup v2 hosts and on Docker Desktop.

**Gateway-only egress** (R-EGRESS-GATEWAY, WI#8; `poc/sandbox/docker/network.py`):

- `DockerSubstrate(network=...)` accepts only `none` or `gateway`. `host`, `bridge`,
  `container:<id>` and named networks raise `ValueError`. Passing
  `gateway=GatewayRoute(container, port)` selects `gateway`.
- In gateway mode each task gets its own network, `fa-net-<task_id>`: `--internal`,
  IPv6 off, `com.docker.network.bridge.inhibit_ipv4=true` (the host holds no address
  on it). At admission the registered gateway container is attached to it. The
  sandbox gets the gateway pinned in `/etc/hosts` and as
  `SANDBOX_GATEWAY_HOST`/`SANDBOX_GATEWAY_PORT` (no credentials). Admission fails
  closed unless the network is internal and hostless, and its members are exactly
  the sandbox and the gateway. Teardown detaches the gateway and removes the network.
- Inside the sandbox the only route is the on-link subnet. Off-network sends fail
  with `Network unreachable`, and other on-network addresses fail with `Host is
  unreachable`. External names get SERVFAIL, because Docker's resolver does not
  forward for internal-only containers. With `--cap-drop ALL`, the agent cannot add
  routes, addresses or interfaces, open raw sockets, or rewrite
  `/etc/hosts`/`/etc/resolv.conf`.
- Bypass attempts are observed by the supervisor, not reported by the agent. Each
  probe also prints kernel counters from the sandbox's network namespace:
  `Ip/Ip6 OutNoRoutes`, `Udp/Udp6 OutDatagrams`, and the neighbour table. Deltas
  against an admission-time baseline become `RunResult.egress_attempts`. Given an
  `EvidenceWriter`, `SandboxRunner` records each one as an `egress_attempt` denial
  (`EGRESS_NO_ROUTE` / `EGRESS_NOT_GATEWAY` / `EGRESS_NOT_GATEWAY_PROTOCOL`)
  between the task's admission and outcome records.
- Known limits: off-network attempts are counted, but the kernel keeps no address
  for them (target `off-network`). A name lookup is recorded as datagram traffic
  (target `udp`), not by name. Datagrams a task sends to its own loopback are also
  counted. If the runner crashes, the task network is left behind (the container
  still self-destructs).

## MCP gateway (`poc/gateway/`)

Implemented for REQ-4 R-MCP-ALLOWLIST (WI#9), using the official `mcp` SDK (2.x).

**Catalogue** (`catalogue/mcp-catalogue.json`, loaded by `poc/gateway/catalogue.py`)
is the allowlist. It has a `catalogue_version`, and each server entry has an `id`,
a `version`, a `launch` entry (`stdio` transport: `python -m <module> <args>`) and its
registered `tools` (name, optional title, description, `input_schema`). The loader is
strict and fails closed: an unknown key, an unsupported transport, an invalid JSON Schema
or a duplicate (entry or JSON key), a `NaN`/`Infinity` constant or a number that
overflows to infinity (`1e400`), or a qualified tool name over 128 characters is a
`CatalogueError`, and the gateway refuses to serve. An input schema may only use local
references (`$ref`/`$dynamicRef` starting with `#`). Its root `$schema`, if present,
must be `https://json-schema.org/draft/2020-12/schema` (a trailing `#` is allowed),
and no `$schema` may appear below the root, so the whole schema is read as Draft
2020-12. In that dialect the identifier keywords are `$id`, `$anchor` and
`$dynamicAnchor`, and the schema may not contain any of them. An older dialect's
`id` is then an ordinary unknown keyword. These load checks reject the identifier
keywords jsonschema knows for Draft 2020-12. They do not prove that nothing else
could change what a `#` reference resolves to. The guarantee that does not depend
on them is the validator: it resolves references against an empty registry, so
validating arguments never fetches a schema from a URL or file, and a reference
that resolves outside the schema fails and the call is denied
(`MCP_POLICY_ERROR`). The catalogue bytes alone define the argument rules. Every decision records the catalogue's sha256 digest. It registers exactly one server, `demo-echo`
(`poc/gateway/demo_server.py`, mock only).

**Naming.** The task sees each tool as `<server id>__<tool>`, for example
`demo-echo__echo`. Server ids are lowercase labels without `_`, so the first `__`
separates the two parts. The task names only a tool. It can never give a server
address, command or URL; the catalogue maps the name to a server.

**Decision** (`decide`, pure). A call is allowed only if the server is catalogued, the
tool is registered for that server, and the arguments validate against the registered
`input_schema`. Otherwise it is denied with JSON-RPC error `-32010` and a reason code in
`error.data.reason`:

| Reason code | Meaning |
|---|---|
| `MCP_TARGET_MALFORMED` | name is not `<server>__<tool>`, is over 128 characters, or is not valid Unicode text (checked before the name is parsed) |
| `MCP_SERVER_NOT_CATALOGUED` | no such server in the catalogue |
| `MCP_TOOL_NOT_REGISTERED` | server catalogued, tool not registered for it |
| `MCP_ARGUMENTS_INVALID` | arguments violate the registered input schema (the message names the rule and its schema path, never a value or property key the task sent) |
| `MCP_POLICY_ERROR` | the decision itself failed (an unexpected error while checking); the call is denied |

**Evidence.** Every decision is one `tool_call` record written through `EvidenceWriter`:
decision `allow`/`deny`, target `mcp:<requested name>`, a reason code on every denial, and
detail `{server, tool, catalogue_version, catalogue_sha256, server_version?}` (plus
`message` on a denial). Every task-chosen string in a record or error message is bounded
(target name 200 characters, server/tool 128, message 300) and unpaired surrogates are
written as `\udXXX` escapes, so a task can neither grow the log without bound nor make a
record unwritable. When the recorded target is not `mcp:` plus the requested name
verbatim (it was cut or escaped), the detail adds `name_altered: true` and `name_sha256`
(SHA-256 of the name's UTF-8 bytes, lone surrogates encoded as-is), so two distinct
names never leave indistinguishable records. The allow
record is written *before* the call is proxied. If it cannot be written, the call is not
made (`-32012`, `MCP_EVIDENCE_UNAVAILABLE`). A denial stands even if its record cannot be
written. These records sit between the runner's admission and outcome records, and the
chain reconciles.

**Controlled metadata (SAD §7).** `tools/list` is answered from the catalogue alone. The
gateway never sends `tools/list` to a server. It proxies with a bare `tools/call` request,
because `ClientSession.call_tool` would list the server's tools to validate the result.
The SDK's connection handshake (`server/discover` / `initialize`) still runs, but the
server info and instructions it returns are never forwarded to the task. Only content, structured content and the error
flag of a result go back to the task: upstream `_meta`, annotations and server
instructions are dropped, and resource-link/embedded-resource blocks are refused
(`-32011`, `MCP_UPSTREAM_RESULT_REJECTED`). Upstream failures and timeouts return `-32011`
`MCP_UPSTREAM_ERROR`. They are not recorded as a second event; the write-ahead allow
record is the evidence.

**Upstreams.** Each allowed call starts a fresh stdio server process, which ends with the
call. No session state is shared between calls or tasks. The process gets the SDK's
minimal default environment plus `PYTHONPATH` (and any operator-set `upstream_env`). It
receives no credentials and nothing the task sent other than the tool arguments.

**Transport to the task: MCP streamable HTTP over one TCP port** (`/mcp`):
`python -m poc.gateway --evidence-log LOG --task-id ID [--host H] [--port 8080]`. This
matches the WI#8 route: TCP only, gateway pinned in the sandbox's `/etc/hosts`, and the
sandbox connects to `http://$SANDBOX_GATEWAY_HOST:$SANDBOX_GATEWAY_PORT/mcp`. No name
lookup and no datagrams are needed, so a gateway call adds nothing to the egress
counters. The CLI binds exactly one listening socket. Each gateway session is bound to
one task (`TaskContext`) when it is created, never by anything the task sends.

**Deployment requirements for the containerised gateway (WI#11/WI#13).** These come from
the WI#8 egress review and are not yet enforced here, because this story ships no image:

- The gateway container is attached to every task network at once, and a sandbox can
  reach any port the container listens on. The image must listen only on the gateway
  service port: no debug, metrics or admin listeners, and no sidecar ports.
- The container must not route between task networks: IPv4 and IPv6 forwarding off
  (`net.ipv4.ip_forward=0`, `net.ipv6.conf.all.forwarding=0`, and never set either
  `sysctl` to 1). Add a startup assertion or test for both when the image is built.
- A gateway serving several tasks needs a per-task binding derived from the platform
  (for example, the task network the connection arrives on), not from a task-supplied
  header. Until then, run one gateway process per task (`--task-id`).

Known limits: catalogued servers are pinned by module and arguments, not by an
image/content digest. The server's self-reported version is not checked against the
catalogue `version`. Catalogued upstream servers currently run as the gateway's own
user, with its filesystem view: there is no process isolation between the gateway and
the servers it launches yet (that lands with the containerised gateway, WI#11/WI#13).
Until then, keep every catalogue `launch.module` inside the `poc.*` namespace. Only `tools/*` is exposed; resources, prompts and completion
requests get method-not-found.

Tests are in `tests/test_sandbox.py`, `tests/test_egress.py` and `tests/test_gateway.py`.
Tests marked `docker` need a running daemon; they run by default and fail rather than
skip without one. `tests/test_gateway.py` needs no Docker, but one test binds a local TCP
port. Setup: `python3 -m venv .venv && .venv/bin/pip install pytest "mcp>=2.3,<3"
jsonschema uvicorn`, then `.venv/bin/pytest -q`.

## Technology choices

- **Python 3.12 + official `mcp` SDK** for gateway and agent stub (streamable HTTP
  between sandbox and gateway; stdio from gateway to catalogued servers, which is
  the only launch transport the catalogue accepts today).
- **Two sandbox substrates behind one interface** (SAD §12's local/central split,
  and input to SAD open decision #1 on runtime topology):
  - **Docker** (dev/test): one `internal: true` network shared by sandbox and
    gateway is the egress control. Fast, free, offline — what `pytest` runs against.
  - **ACA Jobs** (production-shaped): one Container Apps Job execution per agent
    task in a VNet-injected internal ACA environment; the gateway is an
    internal-only ACA app in the same environment; subnet NSG denies all other
    egress. Managed identity, no stored credentials. Subscription:
    `development-platfrom-st`, dedicated resource group.
- **Bicep** for all Azure resources (RG-scoped: VNet + NSG, ACA environment,
  ACR, Log Analytics, managed identities). Infra is a gated path once it exists.
- **pytest** acceptance tests drive the runner end-to-end and assert on the
  evidence log (Screenplay-style: actor = the task, questions = evidence lines);
  an Azure e2e suite reruns the same scenarios against the ACA substrate.
- Everything mock/local at the tool layer: the "approved" MCP server is a trivial
  demo server (e.g. an echo/filesystem-scoped server) registered in the catalogue;
  a second, identical but *unregistered* server exists purely to be denied.

## Acceptance (PoC exit criteria)

- `pytest` green against the Docker substrate, covering: approved call succeeds;
  uncatalogued server denied; unknown tool on an approved server denied; direct
  egress from sandbox fails; container gone after run; evidence reconciles (every
  task id has admission + terminal outcome, every denial has a reason code).
- The same scenario set green once against the **ACA substrate** (Azure e2e run),
  with the job execution gone after the task and NSG-level egress denial observed.
- A single `make demo` / `bash poc/run-demo.sh` that runs one task and prints the
  evidence chain for it (substrate selectable, docker default).

## Later slices (out of scope here)

Policy-as-code (OPA decision contract, §10.1) replacing the gateway's inline
catalogue check · approval binding for write actions (§7) · model gateway (§8) ·
full OTel evidence chain (§15).
