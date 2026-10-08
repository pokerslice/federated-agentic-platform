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
├── main.bicep        # subscription scope: creates rg-lf-agent-poc + modules
├── constants.bicep   # single source: region, RG name, tags ('global' for private DNS only)
├── modules/*.bicep   # VNet+NSG, ACA environment, ACR + private endpoint, Log Analytics, identities
└── deploy.sh         # operator-run only (dry run by default)
```

### Mapping to SAD controls

| SAD control | PoC realisation |
|---|---|
| Ephemeral sandbox per task (§6) | `docker run --rm` per task, fresh short-lived task id |
| Non-root, no host access (§6) | non-root UID, `--read-only`, `--cap-drop=ALL`, no mounts |
| CPU/mem/time/step limits (§6) | `--cpus --memory --pids-limit` + runner wall-clock kill |
| Default-deny egress (§6) | Docker: internal network containing only sandbox + gateway. ACA: VNet-injected internal environment + subnet NSG limiting egress to the gateway path, the registry's private endpoint (443) and the ACA platform service tags (not gateway-only yet; see *Azure runtime*, residual risks; to be closed by WI#16) |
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
the WI#8 egress review. The demo's gateway container (WI#11, see *Agent stub and end-to-end
demo* below) enforces the forwarding rule (a sysctl) and the per-task binding, but only
*detects* violations of the listener rule. The ACA gateway app (WI#13) must meet all three
again:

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
the servers it launches yet. The WI#11 demo container isolates both from the host, not
from each other; per-server isolation remains open (WI#13).
Until then, keep every catalogue `launch.module` inside the `poc.*` namespace. Only `tools/*` is exposed; resources, prompts and completion
requests get method-not-found.

Tests are in `tests/test_sandbox.py`, `tests/test_egress.py`, `tests/test_gateway.py`,
`tests/test_demo.py` and `tests/test_infra.py`. Tests marked `docker` need a running daemon, and tests marked
`azure` need an active `az login` session (read-only calls only). Both kinds run by default
and fail rather than skip when what they need is missing. `tests/test_gateway.py` needs no
Docker, but one test binds a local TCP port. Setup: `python3 -m venv .venv &&
.venv/bin/pip install pytest "mcp>=2.3,<3" jsonschema uvicorn`, then `.venv/bin/pytest -q`.

## Agent stub and end-to-end demo (`poc/agent/`, `poc/run-demo.sh`)

Implemented in WI#11. `bash poc/run-demo.sh [--evidence-dir DIR]` runs one agent task through
every path. It then prints the task's evidence chain, the reconciliation result
(`python -m poc.evidence RUNNER_LOG --gateway-log GATEWAY_LOG --expect TASK_ID`) and an
enforcement check. Exit status: 0 if the task completed, its chain reconciles and every path
was enforced; 1 if any of those did not hold; 2 if setup, evidence reading or cleanup failed.
After a cleanup failure the chain is still printed. `--substrate` accepts only `docker` until
the ACA adapter lands (WI#13). SIGTERM unwinds through the same cleanup as a normal exit.

- **Agent stub** (`poc/agent/stub.py`, `python -m poc.agent`; tool and step names are in
  `poc/agent/plan.py`). This is an MCP client (official SDK, streamable HTTP) that runs
  inside the sandbox. The platform gives it the gateway address
  (`SANDBOX_GATEWAY_HOST`/`SANDBOX_GATEWAY_PORT`) and its task identity
  (`SANDBOX_TASK_ID`, `SANDBOX_ISSUED_AT`), and no credentials. It reports what
  `tools/list` returned (the full entries, server info and instructions). It then calls
  `demo-echo__echo` (approved), `rogue-echo__echo` (server not catalogued) and
  `demo-echo__shout` (a tool the demo server serves but the catalogue does not register).
  Finally it opens a TCP connection straight to `1.1.1.1:443`; the target must be an IP
  literal, so no name lookup is involved. Each step runs on its own, and one failing does not
  skip the others. Only the gateway's denial code (`-32010`) counts as `denied`; any other
  error is `error`. One JSON line per step is the task's own account, not evidence.
- **Nothing mocked in between** (`poc/agent/demo.py`). The real `SandboxRunner` drives
  `DockerSubstrate` with the gateway-only task network. The gateway is
  `python -m poc.gateway` with the repo catalogue, running in its own container.
- **Two evidence files, one per writer.** The runner's `runner.jsonl` (admission, observed
  bypass attempts, outcome) stays on the host and is never mounted into any container. The
  gateway writes `gateway.jsonl` (tool-call decisions). That file is the only host path its
  container sees, through a bind mount of the single file. The evidence directory's path is
  refused if it contains a character that could change the `--mount` spec. Reconciliation
  merges the two files by timestamp and enforces who may write what: `tool_call` only from
  the gateway file; `admission`, `egress_attempt` and `outcome` only from the runner file. A
  record in the wrong file is a `wrong_writer` finding and never joins the chain. A timestamp
  that goes backwards within one file is an `out_of_order` finding. Each file now has a
  single writer, so no file is appended to from both sides of the Docker Desktop VM. A line
  that cannot be read (not UTF-8, not JSON, nested too deeply, an unpaired surrogate) is a
  `malformed_record` finding in either file, never a crash. The merge assumes the host clock
  (runner) and the Docker VM clock (gateway) agree to well under the second between
  admission and the first tool call. A larger skew shows up as false `out_of_order`
  findings: it fails loudly and is never silently accepted.
  **Residual risk:** the gateway file is only as trustworthy as the gateway container.
  Whoever controls the container (the gateway or a catalogued upstream server it launches)
  can rewrite or drop its own `tool_call` records, though not the runner's records. Closing
  that needs the records hash-chained or HMAC'd with a key held outside the container. That
  is not implemented here.
- **One gateway process per task.** The gateway CLI is bound to one task id, and the task id
  is issued inside `admit`. `GatewayBoundSubstrate` therefore starts the gateway process
  right after the inner `admit`. It stops the process as soon as the task process has ended,
  before the runner records the outcome. That holds even when the run itself raises, in which
  case the gateway is stopped before the runner records the `error` outcome. If the process
  cannot start, the sandbox is torn down, and the runner log records a denied admission and
  an `aborted` outcome (`GATEWAY_UNAVAILABLE`). If stopping it fails after the task ran:
  - the task's result is kept;
  - the task is failed, with a denied `egress_attempt` whose reason is `GATEWAY_STOP_FAILED`;
  - the demo still prints the chain and exits 2.
- **Gateway container.** PID 1 sleeps until a deadline (the task budget plus 300 s), then the
  container exits and `--rm` removes it even if the demo is killed. The container runs as the
  host's non-root uid (a fixed non-root uid if the host user is root) and is read-only, with
  `--cap-drop ALL`, `no-new-privileges` and no published ports. It sits on its own internal
  home network. Both images also default to a non-root `USER`. IP forwarding is set to 0 for
  IPv4 and IPv6, because Docker leaves it on in a container's namespace. After start, the
  demo `docker inspect`s the container and its network and compares them exactly
  (`gateway_config_problems`). The container is checked on 35 `HostConfig` fields: security
  options, sysctls, tmpfs, capabilities, mounts, namespaces, devices, runtime, memory and
  pids, among others. It also checks the user, the attached networks, and the network's
  driver, internal flag, IPv6 setting and members (exactly the gateway). Anything else fails
  closed. Only three normalisations are applied:
  - an unset collection, reported as `null` or as empty depending on field and version,
    counts as unset;
  - a mount's empty or false fields are dropped before comparing;
  - Docker's default `MaskedPaths`/`ReadonlyPaths` differ between versions, so a core set
    must be present rather than one list being pinned.

  Daemon defaults are pinned as this Docker (Desktop, cgroup v2) reports them, for example
  `IpcMode`/`CgroupnsMode` `private`. A daemon configured otherwise fails closed. Forwarding
  is read back at start and again in `serve`, once the task network is attached.
- **Listening sockets: detection, not enforcement.** Nothing stops a process in the gateway
  container from opening a socket. The demo reads the container's `/proc/net` tables (TCP,
  UDP and UDP-Lite for v4 and v6, raw, SCTP endpoints, packet sockets bound to a protocol)
  at three points:
  - at start, where nothing may be exposed;
  - right after the gateway process starts, where only TCP on the gateway port may be
    exposed;
  - again at stop, where anything else fails the task and is recorded as a denied
    `egress_attempt` with reason `GATEWAY_EXPOSED_SOCKET`.

  Loopback-bound sockets, such as Docker's embedded resolver, and Docker's own protocol-0
  packet socket cannot receive anything from a task network and are ignored. Raw and packet
  sockets also need `CAP_NET_RAW`, which the container lacks. A socket opened and closed
  between two checks is not seen. At stop, the container's own Python repeatedly sends
  `kill(-1, SIGKILL)`, which reaches every process but PID 1 and the caller, and then lists
  survivors. It repeats until none is left, so processes forked meanwhile die too. If
  anything is still alive after 10 s, the stop fails. A process's state is read after the
  *last* `") "` of `/proc/<pid>/stat`, so a process cannot pass for a zombie by its name.
- **Probes cannot be steered or silenced.** Contained code can write to the gateway
  container's tmpfs (`HOME=/tmp`), so the host never runs anything there that such files
  could influence:
  - tools and interpreters are named by absolute path on the read-only image (`/bin/sh`,
    `/bin/cat`, `/usr/local/bin/python3`);
  - every Python the host starts is isolated (`-I`: no `PYTHON*` environment, no user site
    directory, so no planted `.pth`/`sitecustomize`/`usercustomize`), and `/app` is put on
    `sys.path` by an explicit bootstrap. This covers the gateway itself, the survivor
    listing and kill, and the agent stub in the sandbox.
  - every probe ends its output with a terminator carrying a per-call nonce. Output that is
    empty, cut short or garbled is a failure, never "nothing found";
  - after each task the container's `/tmp` is emptied, and the stop fails unless it is
    empty, so nothing written during one task is present for the next.

  Remaining gap: the catalogued upstream servers are started by the gateway code
  (`poc/gateway`), not by the host, and are not isolated this way. Inside one task, a
  compromised upstream can therefore influence a later upstream launch. That falls under
  the residual risk above: the gateway container is one trust domain.
- **Interrupted runs.** SIGTERM unwinds through the same cleanup as a normal exit: the
  gateway is stopped, the sandbox is torn down, and the container and networks are removed.
  This is tested by signalling `poc/run-demo.sh` mid-task. SIGKILL cleanup is best effort:
  - the gateway container exits at its deadline and `--rm` removes it;
  - the sandbox self-destructs;
  - networks are left behind until the next demo run, which first removes stale resources
    by label: gateway containers and home networks past their `fa.gateway.deadline` label,
    and task networks whose sandbox is gone and that are older than 300 s.

  Live resources from a concurrent run are never touched.
- **Images** (`poc/agent/Dockerfile`, targets `agent` and `gateway`). Each `COPY` names its
  files one by one: the agent image holds `poc/agent/{__init__,__main__,plan,stub}.py`. The
  gateway image holds the catalogue, `poc/gateway`, `poc/evidence` and the two `poc/sandbox`
  modules it imports. The `.dockerignore` allows exactly those files, so stray or untracked
  files cannot enter. The base image is `python:3.12-slim`, pinned by digest. There is no
  `# syntax=` frontend directive. Wheels are installed with `--require-hashes` from
  `poc/agent/requirements.txt`, which pins a sha256 for every Linux x86_64/aarch64 wheel. The
  hashes come from PyPI's metadata when the pins were set (trust on first use). The tag is
  a digest of exactly the build inputs. The first run builds both images, which needs
  network access.

`tests/test_demo.py` runs `poc/run-demo.sh` once and asserts every scenario on the merged
evidence and on Docker's own inventory. Where a scenario is about what the task received
(result, denials, failed connection, tool metadata), it also checks the task's output.
Separately, a live gateway container is `docker inspect`ed from the test, and each
fail-closed check (config, forwarding at start and in `serve`, sockets at start, `serve` and
stop, for every socket table) is driven to fail on its own. Known limits: the gateway serves
one task at a time (one port, one process). Images are kept after a demo run, and the test
removes only the images it built.

## Azure runtime (`infra/`)

Authored in WI#12. This section covers the network, environment and identity half of the
ACA substrate. The sandbox jobs, the gateway app and the ACA adapter are WI#13's.

**Templates.** `infra/main.bicep` is subscription-scoped. It creates the one resource group
and deploys five modules into it:

| Module | Creates |
|---|---|
| `modules/network.bicep` | VNet `vnet-lf-agent-poc` (10.40.0.0/16); subnet `snet-aca-infra` (10.40.0.0/24, delegated to `Microsoft.App/environments`); subnet `snet-private-endpoints` (10.40.1.0/27, no delegation, private-endpoint network policies `Enabled`); NSG `nsg-lf-aca-infra` on both subnets |
| `modules/containerAppsEnv.bicep` | ACA environment `cae-lf-agent-poc`: VNet-injected, `internal: true`, Consumption workload profile, no zone redundancy, mTLS between apps; diagnostic setting to Log Analytics |
| `modules/acr.bicep` | ACR (Premium, public network access disabled, no trusted-service bypass, export policy disabled, admin user disabled), named `acrlfagentpoc<uniqueString>`; AcrPull for both identities; its private endpoint `pe-<registry>` (group `registry`) in `snet-private-endpoints`, on static IPs 10.40.1.4 (login server) and 10.40.1.5 (data endpoint); private DNS zone `privatelink.azurecr.io` linked to the VNet (no auto-registration) and the endpoint's DNS zone group (WI#17) |
| `modules/logAnalytics.bicep` | Workspace `log-lf-agent-poc`: PerGB2018, 30-day retention, 1 GB/day cap, local (shared-key) auth disabled |
| `modules/identities.bicep` | User-assigned identities `id-lf-sandbox-pull` and `id-lf-gateway` |

The region (`swedencentral`), the resource group name (`rg-lf-agent-poc`) and the tags
are set only in `infra/constants.bicep`, and every template imports them from there. So is
`globalLocation` (`global`), the location ARM requires for the private DNS zone and its
VNet link; no other resource may use it.
`tests/test_infra.py::test_region_is_single_sourced` fails if any other template
hardcodes them or defaults a location. ACA also creates a platform-managed
infrastructure resource group, `rg-lf-agent-poc-aca-infra`. It belongs to the
environment and is deleted with it.

**Egress (subnet NSG).** `DenyAllOutbound` (priority 4096) overrides Azure's default
`AllowVnetOutBound` and `AllowInternetOutBound`. Egress is limited to the gateway path,
the registry's private endpoint, and the ACA platform service tags in the table. The
gateway path is intra-subnet, because the internal-only gateway app and its internal load
balancer live in the environment's subnet. The platform tags are tenant-wide, so this NSG
is **not** gateway-only (see the residual risks below):

| Priority | Outbound rule | Destination | Why |
|---|---|---|---|
| 100 | `AllowGatewayPathIntraSubnet` | ACA subnet, any port | the gateway path (sandbox job to gateway app); ACA also needs it internally |
| 150/151 | `AllowAcrRegistryEndpointOutbound`, `AllowAcrDataEndpointOutbound` | 10.40.1.4, 10.40.1.5 :443 (the registry private endpoint's two static IPs) | image pulls through the registry's private endpoint (WI#17) |
| 200 | `AllowAzureDnsOutbound` | `168.63.129.16:53` | ACA platform: Azure DNS (also resolves `privatelink.azurecr.io`) |
| 210/211 | `AllowPlatformMcr*` | `MicrosoftContainerRegistry`, `AzureFrontDoor.FirstParty` :443 | ACA platform: system images |
| 220 | `AllowPlatformEntraIdOutbound` | `AzureActiveDirectory` :443 | managed-identity tokens |
| 230 | `AllowPlatformAzureMonitorOutbound` | `AzureMonitor` :443 | `azure-monitor` log destination |
| 4096 | `DenyAllOutbound` | `*` | default deny |

There is no `AzureContainerRegistry.<region>` rule and no `Storage.<region>` rule. Either
would open every tenant's registries or storage accounts in the region to task code. The
registry is Premium with public network access disabled and no trusted-service bypass, so
its only path is the private endpoint. The endpoint serves both the login server and the
regional data endpoint (`<registry>.swedencentral.data.azurecr.io`), so image layers come
through it too, not from blob storage behind a public endpoint. The `privatelink.azurecr.io`
zone, linked to the VNet, resolves both names to the endpoint's private IPs. The registry's
export policy is disabled, so no export pipeline can copy its artifacts out.

The endpoint has a static IP for each of its two members (`ipConfigurations`: member
`registry` on 10.40.1.4, member `registry_data_swedencentral` on 10.40.1.5). `main.bicep`
derives both from `privateEndpointSubnetPrefix` in one place (`cidrHost(prefix, 3)` and
`cidrHost(prefix, 4)`, the first two addresses Azure does not reserve), so they always
lie inside that subnet. It passes the same values to the NSG rules and the endpoint. The
443 rules target exactly these two addresses, not the whole /27. A private endpoint that
someone creates in that subnet outside the template, to any target in any tenant, is
therefore not reachable from task code.

Inbound allows intra-subnet traffic, `AzureLoadBalancer` probes, and
`AllowAcrRegistryEndpointInbound`/`AllowAcrDataEndpointInbound` (priorities 120/121: ACA
subnet to the endpoint's two IPs, TCP 443 only). The private-endpoint subnet has private-endpoint network policies `Enabled`,
so the NSG applies to the endpoint. `DenyAllInbound` (priority 4096) blocks everything else.
The environment has no public endpoint. Both subnets carry the same NSG. Its rules are
written against the subnet prefixes, so the private-endpoint subnet gets no egress of its
own: the source of every Allow rule is the ACA subnet, except the inbound load-balancer
probe rule, whose destination is the ACA subnet.
`tests/test_infra.py` pins this exact rule set, including each rule's priority,
protocol, source and destination ports and prefixes, in both directions. Adding,
removing, widening, narrowing or renaming any rule fails the tests, and so does a rule
declared as a separate child `securityRules` resource.

**No stored credentials.** The templates have no secure parameters, no `list*()` calls,
and no keys or connection strings in any output. The ACR admin user is off, so
images are pulled with managed identity and AcrPull. Logs reach the workspace through a
diagnostic setting (destination `azure-monitor`), which avoids the `log-analytics`
destination and its workspace shared key, so the workspace can keep local auth disabled.

**Deployment is operator-executed.** Agents and tests never deploy. Only the operator
runs `infra/deploy.sh`. With no arguments it is a dry run: `bicep build` plus a
subscription-scope `az deployment sub what-if`, which is read-only and creates nothing.
`infra/deploy.sh --apply` runs `az deployment sub create --confirm-with-what-if`, which
asks for an interactive y/N before anything is created. Every call passes
`--subscription development-platfrom-st` (override with `LF_POC_SUBSCRIPTION`). The script
never runs `az account set`. Teardown (also deletes the ACA-managed infrastructure RG):

```
az group delete -n rg-lf-agent-poc --subscription development-platfrom-st
```

**Validation.** `tests/test_infra.py` compiles every template, treating warnings as
failures, and checks the compiled JSON. Every security property is asserted on the
compiled tree that `main.bicep` deploys (`main.bicep` plus every nested module template),
never on a module file compiled or read on its own. A module-file check can be bypassed:
`main.bicep` can point at a weakened copy of a module while the original file stays
unchanged as a decoy. The build helper enforces this structurally. It compiles
`main.bicep` trees only, refuses any other file, and refuses a module renamed to
`main.bicep` because the result is not a subscription-scope template. The compile-only
test (every template compiles without a warning) uses a separate helper that returns
diagnostics, never the compiled template. The tree checks are:

- the resource types, the number of declarations of each, their API versions and the
  top-level keys each resource may carry equal an explicit allowlist. So a public IP,
  NAT gateway, route table, peering, child subnet or second NSG fails, and so do a newer
  API version, a `condition` that could switch a resource off, and a `kind`, `zones` or
  `identity` key;
- every module deployment carries its template inline (no `templateLink`), evaluates its
  expressions in its own (inner) scope, and deploys in `Incremental` mode, so nothing is
  deployed that the tree check did not see;
- NSG rules exist only inline in the one NSG, pinned exactly (above). The values the
  rule expressions depend on are pinned too: the subnet prefixes, which are main's
  `infraSubnetPrefix` and `privateEndpointSubnetPrefix` parameters with their pinned
  defaults, and the endpoint's two IPs, which are main's `registryEndpointIp` and
  `registryDataEndpointIp` variables (pinned to `cidrHost` of the private-endpoint prefix,
  host indexes 3 and 4) passed unchanged to the network module. The VNet has exactly two subnets, `snet-aca-infra` then
  `snet-private-endpoints` (names resolved from what `main.bicep` passes, order pinned).
  The ACA subnet's properties are pinned, so it cannot attach a route table or NAT gateway
  by id. The private-endpoint subnet is pinned to exactly its prefix, the one NSG and
  private-endpoint network policies `Enabled`, with no delegation. The VNet's address
  space and keys are pinned, so it cannot set custom DNS servers;
- every role assignment is AcrPull, scoped to the registry, for exactly the two
  identities. The identity lookup is pinned to the PoC resource group, so it cannot
  resolve a same-named identity in another group;
- the environment has exactly the expected properties: internal, injected into the one
  pinned subnet, mTLS between apps on, no zone redundancy, the Consumption workload
  profile only, app logs sent with the `azure-monitor` destination (no workspace shared
  key), and the platform resource group `rg-lf-agent-poc-aca-infra`. Its subnet must be
  wired from the network module's output for the subnet named `snet-aca-infra`, selected
  by name rather than by position, not from a literal id, another output or the
  private-endpoint subnet;
- the one diagnostic setting is on the environment and sends to the PoC workspace
  only: exactly `ContainerAppConsoleLogs` and `ContainerAppSystemLogs`, both enabled,
  and no storage account, event hub, partner or other sink;
- the registry is Premium and has exactly these properties: admin user off,
  `publicNetworkAccess` `Disabled`, `networkRuleBypassOptions` `None`,
  `dataEndpointEnabled` false, zone redundancy `Disabled` and exactly the policy
  `exportPolicy` `disabled`. Anything else fails, for example anonymous pull, a network
  rule set or another policy;
- the registry's private link: exactly one private endpoint, declared with the registry,
  whose one connection targets exactly that registry with group `registry` (no manual
  connection). Its subnet is wired from the network module's output for
  `snet-private-endpoints`, selected by name. Its `ipConfigurations` are exactly the two
  members (`registry`, `registry_data_<location>`) on main's two endpoint IPs, passed
  unchanged (the same values the NSG rules use). Exactly one private DNS zone,
  `privatelink.azurecr.io`, with one VNet link to exactly the PoC VNet (wired from the
  network module's VNet id output) and auto-registration off. The endpoint's DNS zone
  group writes into exactly that zone;
- the workspace has local (shared-key) auth off, the `PerGB2018` SKU, a retention of at
  least 30 days, and no other property, so `publicNetworkAccessForIngestion`/`Query`
  stay unset;
- the only identities are the two user-assigned managed identities, declared in one
  module that declares nothing else (no federated credential), and no resource
  carries an `identity` block;
- no `list*()` call, secure parameter or output, or credential-named output anywhere in
  the tree. No key anywhere in it is credential-shaped (it must not contain `key`,
  `secret`, `password`, `token`, `credential`, `certificate`, `connectionString`, `sas`,
  `customerId`, `instrumentation` and so on), and no value is. Credential-shaped values
  are connection strings (`InstrumentationKey=`, `AccountKey=`, `SharedAccessKey`,
  `SharedAccessSignature=`, `AccessKey=`, `Password=`, `Pwd=`, `client_secret=`), SAS
  tokens and Functions keys in URLs (`?sig=`/`&sig=`, `?code=`/`&code=`), PEM blocks,
  bearer tokens and JWTs. No key or value in today's tree matches. Main's output names
  are pinned exactly, so a new output (a new disclosure surface) fails;
- the one resource group, every module deployed into it, no deeper nesting, and every
  resource with a location in the PoC region, taken from `constants.bicep`. The one
  exception is by exact type: private DNS zones and their VNet links must be `global`
  (`globalLocation` from `constants.bicep`). Any other resource with `global` fails, and
  so does a DNS zone placed in a region.

Three source checks read the Bicep sources that `main.bicep` reaches through `module` and
`import`, wherever they live (a module outside `infra/` included), plus every `.bicep`
file in `infra/`:

- no `#disable-next-line` or `#disable-diagnostics` directive, and no `bicepconfig.json`
  in any directory Bicep searches for one, so no warning can be silenced;
- the region guard: placement literals appear only in `constants.bicep`;
- the stored-credentials scan: no `list*()` call, secure parameter or credential-shaped
  property in the source.

`test_tree_contract_rejects_mutation` proves each of these checks bites: it compiles
mutated scratch copies of `infra/` and expects the intended check to fail with the
intended message. Examples are a child Internet-egress rule, an Owner assignment in
another module, a third AcrPull identity, a public IP, mTLS off, or an extra storage sink
on the diagnostic setting. Every mutation must still compile, with exactly the warnings
recorded for it, so the check (not Bicep) is what rejects it. Decoy cases copy a module,
weaken the copy and point `main.bicep` at it. The original module file is left unchanged,
so a check that read it on its own would still pass. Decoys cover:

- the registry: admin user on, SKU changed, `publicNetworkAccess` `Enabled`, trusted-service
  bypass `AzureServices`, export policy `enabled`, a network rule set, dedicated data endpoints, identity lookup in
  another resource group, the registry or its private endpoint moved to `global`;
- the private link: the endpoint pointed at another registry, another group id, a manual
  connection, its `ipConfigurations` removed, a third IP configuration, a changed member
  name, the DNS zone renamed, placed in a region, or with auto-registration on, and
  the zone group pointed at another zone;
- the workspace: local auth on, SKU changed, short retention, public query access,
  another region, a `listKeys()` output, a connection-string value;
- the environment: zone-redundant, a dedicated workload profile, the `log-analytics`
  destination, a custom domain, a `customerId` or `daprAIInstrumentationKey` property, a
  system-assigned identity, a newer API version, the diagnostic setting behind
  `if (false)`;
- a federated credential on an identity;
- the network: the `AzureContainerRegistry.SwedenCentral` rule re-added, a
  `Storage.SwedenCentral` rule added, a 443 rule widened to any port, the whole VNet or
  back to the whole private-endpoint subnet, a rule to an extra endpoint IP, the inbound
  443 rule opened to any source, a third subnet, the private-endpoint
  subnet's network policies `Disabled` or its NSG detached.

Wiring cases change `main.bicep`: a foreign subnet id literal, a second subnet output
wired instead, the environment on the private-endpoint subnet, the private endpoint in the
ACA subnet or a foreign subnet, the DNS zone linked to a foreign VNet or to the NSG id
output, an endpoint IP derived from the ACA prefix (outside the private-endpoint subnet),
a literal endpoint IP passed to the registry module, a shared platform resource group, a
subnet prefix that is not main's parameter, a changed prefix default (both subnets), a
module in another resource group. Edits of the scratch `infra/` that are not decoys remove
the private endpoint (with its zone group) or the DNS zone's VNet link, swap the two
subnets' order or their names, or swap the endpoint's two IPs. Source cases
cover a `#disable-next-line` directive, a `bicepconfig.json` that silences a warning, and
modules placed outside `infra/`. Bicep only ever emits an inline template, inner scope
and `Incremental` mode for a local module, so `templateLink`, outer scope and `Complete`
mode are synthetic edits of the compiled tree. The coverage test derives from these
tables that every check has a case, and that only the inline-deployment check rests on
synthetic edits alone.

A meta-test, `test_no_module_file_assertions_outside_the_tree`, scans every test source
under `tests/`, including subfolders. It is a guard against mistakes, not a proof: the
structural restriction on the build helper is what makes module-file assertions
impossible through it. It flags:

- a `_build` of anything other than a `main.bicep` tree (outside a
  `pytest.raises(ValueError)` refusal test);
- use of the template paths, the build directory, Bicep or the source readers outside a
  pinned set of functions (the set is pinned again in the test, so widening it takes two
  deliberate edits);
- rebinding or shadowing of those names or of any name it exempts, or defining them in
  another test file. A chained or multi-target assignment (`A = B = ...`) is exempt only
  if every target is;
- directory listings (`glob`, `rglob`, `iterdir`, `os.walk`, `os.scandir`,
  `os.listdir`) outside the pinned scopes and one pinned listing exception (a test in
  `test_egress.py` that checks a temporary directory stays empty), since a listing finds
  template files by shape rather than by name;
- `globals()`/`vars()`/`locals()`, attribute access to or imports of the protected names;
- template-path, Bicep-source-shaped or helper-naming string literals, including ones
  assembled from literal pieces with `+`, adjacent literals, `''.join([...])`,
  `.format(...)` or `%`.

Planted examples show it catches each of these: a test in a subfolder, a `TEMPLATES`
loop with `read_text`, reuse of `_` in the compile-only test, a glob of the build
directory, a subprocess with a split Bicep path, `globals()["_build"]`, `getattr` with a
split name, a module copied to `main.bicep`, rebinding `TEMPLATES` or `MAIN`, `rglob`
and `os.walk` searches, imports from another test file, a build helper of the same name
defined in another test file, and `monkeypatch` of `MAIN`. What
it cannot see, such as arbitrary string building or a test that hand-writes a fake
`main.bicep`, is left to review.

Three more planted cases come from the security review: a `glob('*/*/acr.*')` from a
test's own path, `''.join(['bi', 'cep'])`, and a chained assignment that borrows an
exempt name. The `format`, `%`, imported-`walk` and rebinding variants are planted as well.

**Bicep version pin.** The suite is pinned to Bicep CLI 0.38.5. Two pins depend on the
Bicep version: the `Microsoft.Resources/deployments` API version that Bicep emits for
modules, and the linter codes each mutation is expected to produce.
`test_bicep_cli_is_the_pinned_version` fails on any other version with a "re-pin
deliberately" message. To re-pin, compile `infra/main.bicep` with both versions, review
the diff, then update `BICEP_VERSION`, that API version and `MUTATION_WARNINGS` together.

`deploy.sh` is run against a stub `az` on `PATH` that records its arguments. With no
arguments the only deployment call is the what-if; `--apply` adds `deployment sub create
--confirm-with-what-if` for the same deployment. The script's output must carry the
stub's canned answers, so a stub that silently stops answering fails the test. No real
`az` is involved.

The what-if contract is accepted both before the first deploy (every change is
`Create`) and on an already-deployed resource group (`NoChange`/`Modify`, plus `Ignore`
for resources that are not in the template). Every change must fall inside
`rg-lf-agent-poc`. A `Delete` or `Unsupported` change fails, and so does a created or
managed resource type outside the allowlist. The NSG contract, the diagnostic setting,
the AcrPull assignments, the environment (internal, mTLS, zone redundancy, workload
profile, logs destination, its subnet equal to the VNet's subnet named `snet-aca-infra`, its platform
resource group), the registry SKU name and admin user, the workspace SKU name, and the
absence of `identity` blocks are re-checked against the resolved values. So are the two
subnets (selected by name, since a read-back need not keep the declared order; their
prefixes, the NSG on both, the private-endpoint subnet's network policies), the
endpoint IPs (the pinned 10.40.1.4/10.40.1.5, inside the private-endpoint prefix, and the
NSG rules' destinations), the registry's public network access, trusted-service bypass,
export policy and every other pinned property, and the private link (the endpoint's one
connection to exactly the registry with group `registry`, in the private-endpoint subnet,
with exactly the two members on those IPs; the `privatelink.azurecr.io` zone linked to the
PoC VNet without auto-registration; the zone group writing into that zone). Only private DNS
zones and their links may be `global`. Negative cases cover each of these, including a
re-added `AzureContainerRegistry` or added `Storage` rule. SKUs are
compared by name only, because a deployed read-back carries extra fields such as
`lastSkuUpdate`. The live
what-if payload does not include the workspace's `features`, so it cannot show
`disableLocalAuth`. The what-if check tests that setting only when the payload includes
it. Until then the tree check is the only evidence for it, and live evidence comes after
deployment (WI#16/WI#17). These positive and negative cases run without a login against
a synthetic what-if payload.
The `azure`-marked test applies the same contract to the live read-only subscription
what-if.

The already-deployed state is **simulated**: nothing has been deployed, so the live
what-if only ever returns the first-deploy answer, and the deployed variant is derived
from it (relabelled changes, resolved principal ids, read-back defaults). It stays
simulated until an operator runs a real what-if after `deploy.sh --apply`.

**Residual risks and requirements for WI#13.**

- **On ACA, this NSG alone does NOT satisfy R-EGRESS-GATEWAY's gateway-only
  property** (open; WI#16). An NSG applies to the whole subnet, so the platform
  allowances above (`AzureActiveDirectory`, `AzureMonitor`, `AzureFrontDoor.FirstParty`,
  `MicrosoftContainerRegistry`, Azure DNS at `168.63.129.16`) are reachable from task code
  in a sandbox too. They are tenant-wide service tags, so each is an exfiltration channel:
  for example ingestion into an attacker-owned App Insights resource, or DNS tunnelling.
  **The templates alone do not deliver gateway-only egress on ACA.**
- **ACR data path: closed in the templates; unproven until WI#13 deploys.** The Basic registry served image layers from blob
  storage, which the `AzureContainerRegistry` tag most likely did not cover, so pulls would
  have failed, and a `Storage.SwedenCentral` rule would have opened every storage account in
  the region to task code. The registry is now Premium with a private endpoint, public
  network access disabled and no trusted-service bypass. The `AzureContainerRegistry.SwedenCentral`
  rule is gone (it also allowed a push to an attacker's registry), and pulls, layers
  included, go to the private endpoint's two IPs on 443 only. Nothing has been deployed,
  so a real pull through the endpoint is still to be shown (WI#13).
- **WI#13 first-deploy acceptance items for the registry.**
  - Confirm both A records in the `privatelink.azurecr.io` zone: the login server
    (`<registry>` -> 10.40.1.4) and the data endpoint (`<registry>.swedencentral.data` ->
    10.40.1.5). Confirm that the endpoint accepted the two `memberName` values
    (`registry`, `registry_data_swedencentral`); what-if does not validate them.
  - Read back `dataEndpointEnabled`. The template requests `false`, but ACR may enable
    dedicated data endpoints itself once a private endpoint exists. If it reads back
    `true`, the deployed-state what-if fails and a redeploy shows `Modify`. Re-pin it
    deliberately to `true` then (template, `EXPECTED_REGISTRY_PROPERTIES` and the what-if).
    Do not loosen the pin.
- **Operator decisions (2026-10-04).**
  - Egress: Azure Firewall with a UDR, FQDN rules and an Azure DNS security policy
    (board WI#16). The alternative, an explicit risk acceptance, was not taken. Routing
    note for WI#16: with private-endpoint network policies `Enabled`, a UDR wider than /32
    that covers the endpoint (for example the VNet range or the private-endpoint subnet
    sent to the firewall) overrides the endpoint's /32 route. WI#16's route tables must
    keep the endpoint's /32s, or the VNet-local route, more specific than any route to the
    firewall, `0.0.0.0/0` included, or ACA-to-endpoint pulls hairpin through the firewall.
  - ACR: Premium with a private endpoint and public network access disabled (board
    WI#17, done). It replaced the Basic registry and its public endpoint.
  - WI#13 must not run ACA jobs before both WI#16 and WI#17 have landed.
- **Registry cost and deployment.** Premium costs about USD 50 a month (Basic was about
  USD 5), plus about USD 7 a month for the private endpoint and its traffic, and under
  USD 1 for the private DNS zone. Nothing is deployed by this change. Deployment stays
  operator-gated (`infra/deploy.sh --apply`).
- **Getting images into the registry.** With public network access disabled and no
  trusted-service bypass, nothing outside the VNet can push: not the operator's machine,
  not `az acr build` on shared ACR Tasks agents, not `az acr import`. WI#13 has to choose a
  push path: a build agent or jump host inside the VNet, or an ACR Tasks agent pool in the
  VNet (Premium; extra cost). Turning public access back on, even with an IP allowlist,
  fails the tree contract, so it would be a deliberate, reviewed change. Microsoft
  Defender image scanning, which relies on the trusted-service bypass, cannot reach the
  registry either. Rules for that push path:
  - no pull-through cache (`cacheRules`, `credentialSets`): it would make the registry
    fetch arbitrary upstream content on demand;
  - never AcrPush (or any write role) on `id-lf-gateway`, `id-lf-sandbox-pull` or any
    identity attachable in the ACA environment. The AcrPull-for-exactly-two-identities pin
    stays; a push identity is a separate, reviewed pin;
  - the build agent, jump host or ACR Tasks agent pool gets its own subnet and its own NSG,
    never the ACA subnet, the private-endpoint subnet or the current NSG, whose rules are
    written per prefix;
  - no runtime `az acr update` toggles of public network access or the trusted-service
    bypass, not even temporarily for a push.
- **Out-of-template registry changes are not controlled (open; WI#16 or later).** The
  templates pin what they deploy, not what someone creates beside it at runtime: Premium
  child resources (geo-replications, tokens and scope maps, export pipelines, cache rules,
  connected registries, agent pools), runtime toggles of registry properties, extra role
  assignments, and private endpoints created outside the template. The 443 rules target
  only the endpoint's two IPs, so an extra private endpoint in the private-endpoint subnet
  is unreachable from task code, but nothing stops it from being created. Only Azure Policy
  (deny/audit on the resource group) controls these at runtime.
- The intra-subnet rule also covers other replicas in the environment. Sandbox jobs must
  not listen on any port. The gateway is the only app with ingress.
- `id-lf-sandbox-pull` holds AcrPull on the whole registry. The registry is reachable
  only through its private endpoint, which is reachable from the ACA subnet, so task code
  can still reach the registry's login server. A token for that identity would let task
  code pull every image in the registry. WI#13 must attach it to sandbox jobs for image
  pull only (ACA `identitySettings` lifecycle `None`), so task code never gets a token for
  it, and must pin that lifecycle with a test.
- Showing NSG-level egress denial (the ACA acceptance criterion) needs VNet flow logs.
  They are not provisioned here.
- **Pins that WI#13 must update in the same PR** (the tree contract fails otherwise, and
  it must be updated deliberately rather than loosened). WI#17 updated its own pins: the
  registry SKU and exact property set (`EXPECTED_REGISTRY_SKU`,
  `EXPECTED_REGISTRY_PROPERTIES`, here and in the what-if), the new private-link check, the
  resource-type, count and apiVersion allowlists, the two subnets by name and in order
  (`EXPECTED_SUBNET_NAMES`, also in the what-if), the NSG rule set, the type-scoped `global`
  exception in `_check_placement` (`GLOBAL_LOCATION_TYPES`) and `EXPECTED_MAIN_PARAMS`
  (`privateEndpointSubnetPrefix`). Main's outputs did not change.
  - WI#13 (gateway app and sandbox jobs): `_check_identities` forbids any `identity` block
    today. Replace that with the precise rule: `UserAssigned` only, the gateway app with
    exactly `id-lf-gateway`, the sandbox jobs with exactly `id-lf-sandbox-pull` (image
    pull only, `identitySettings` lifecycle `None`), and never `SystemAssigned`. The
    credential check has no exception for ACA's `passwordSecretRef`: it names a registry
    password, and this registry has none (admin user off). WI#13 pulls with the managed
    identity and must not add one. `RESOURCE_KEYS` forbids a top-level `identity` key
    on any resource, so it changes with the identity rule. `CREDENTIAL_KEY` also matches
    `secrets`, `secretRef` and `keyVaultUrl`, so ACA secrets of any kind (including Key
    Vault references) fail until a deliberate, reviewed exception is added. The
    resource-type, apiVersion and environment property allowlists, `EXPECTED_MAIN_PARAMS`
    and `EXPECTED_MAIN_OUTPUTS` also need the new app and job types.
- The workspace's 1 GB daily ingestion cap (cost) means logs above the cap are dropped
  for the rest of the day. That is a pre-existing design choice, not pinned as a security
  property here.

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
    internal-only ACA app in the same environment; the subnet NSG limits egress to
    the gateway path, the registry's private endpoint and the ACA platform service
    tags, which on its own is not gateway-only (see *Azure runtime*, residual risks;
    Azure Firewall is to close it in WI#16). Managed identity, no stored credentials. Subscription:
    `development-platfrom-st`, dedicated resource group.
- **Bicep** for all Azure resources (a subscription-scoped `main.bicep` that creates
  the one RG, and RG-scoped modules for VNet + NSG, ACA environment, ACR, Log
  Analytics and managed identities; see *Azure runtime* above). `infra/**` is a
  gated path in `.claude/gate.json`.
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
