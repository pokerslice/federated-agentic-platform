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
├── mcp-catalogue.json   # the allowlist: registered servers, versions, tools
└── images.json          # the image allowlist: the only image digests a sandbox may run
infra/
├── main.bicep        # subscription scope: creates rg-fap-agent-poc + modules
├── constants.bicep   # single source: region, RG names (incl. the Network Watcher's), tags ('global' for private DNS only)
├── modules/*.bicep   # VNet+NSGs+routes, ACA environments, ACRs + private endpoints, Log Analytics,
│                     #   identities, firewall, DNS resolver policy, flow log + storage, probe job,
│                     #   push host (pushHost.bicep: the VM and its NIC, WI#27)
├── push-host/
│   └── cloud-init.yaml  # the push host's first-boot customData, pinned by sha256 (WI#27)
└── deploy.sh         # operator-run only (dry run by default)
```

### Mapping to SAD controls

| SAD control | PoC realisation |
|---|---|
| Ephemeral sandbox per task (§6) | one `docker run` per task, removed at teardown (or, after a runner crash, by the next start-up reaper), fresh short-lived task id |
| Non-root, no host access (§6) | non-root UID, `--read-only`, `--cap-drop=ALL`, no mounts |
| CPU/mem/time/step limits (§6) | `--cpus --memory --pids-limit` + runner wall-clock kill |
| Default-deny egress (§6) | Docker: internal network containing only sandbox + gateway. ACA (templates; not deployed yet): two layers. The sandbox subnet's NSG allows only its own subnet, the gateway (443), its registry's private endpoint and the two ACA platform image tags; its route table sends everything else to Azure Firewall Basic, which allows the sandbox subnet four platform FQDNs (SNI, 443) and denies the rest; the VNet's DNS resolver policy blocks every name outside an exact allowlist (WI#16). Accepted and unverified residuals: see *Azure runtime* |
| Ephemeral central execution (§6/§12) | ACA: one Job execution per task, no persistent runtime |
| No credentials in agent (§6/§7) | control: the gateway holds any server credential and nothing hands one to a sandbox. Guardrail only: admission refuses credential-*shaped* env names (a name heuristic; it cannot see a credential under an innocent name) |
| Known code only (§6/§7) | **sandboxes on the Docker substrate**: admission runs only digest-pinned images on `catalogue/images.json`, by resolved image id. **Deployed infrastructure** (WI#27): the tree contract fails unless every container image the Bicep tree references is a registry@sha256 digest on the same file. **Publishing** (WI#27, templates; not deployed): only the push host in its own subnet can push to the two private registries, and a pushed digest is inert until a tracked change lists it (R-IMAGE-ALLOWLIST, partial; gateway images WI#30, ACA admission WI#13) |
| MCP catalogue as allowlist (§7) | `catalogue/mcp-catalogue.json`, versioned in git, gated path |
| Tool metadata is controlled content (§7) | gateway serves tool schemas from the catalogue, not from arbitrary endpoints |
| Denials create security events (§3) | evidence JSONL `decision:"deny"` lines + reconciliation test. ACA (designed; unshown until the first deploy): the firewall deny log and the DNS Block log in the capped egress evidence workspace (`log-fap-sandbox-egress`), while it is under its cap, plus a VNet flow log, whose coverage of ACA traffic is unverified (WI#16; see *Azure runtime* for what is unrecorded today) |

## Sandbox runner (`poc/sandbox/`)

Implemented for R-SANDBOX-EPHEMERAL and R-SANDBOX-LIMITS (WI#7), hardened at
admission for R-IMAGE-ALLOWLIST (WI#25), and made robust and observable at run time
(WI#15: OOM, probe and teardown handling, unobserved-egress marker). Docker substrate
only; the ACA adapter plugs into the same interface in a later story.

**Minimum engine: Docker Engine 26.0.2** (`MIN_ENGINE_VERSION`). Admission asks the
engine for its own version (`docker version`, `Server.Version`) on every task. It
refuses (`ENGINE_BELOW_FLOOR`) anything older than 26.0.2, any pre-release of any
version (a `-` suffix such as `26.1.0-rc1` or `27.0.0-dev`, or build metadata naming
one, matched as a whole word, so `+rc1` and `+dev` are refused but `+arc1` is
not), and anything that is not ASCII `MAJOR.MINOR.PATCH[+metadata]`. Distro build
metadata such as `+dfsg1` is accepted. An engine that does not answer (daemon down,
CLI missing or not executable, a timeout) is refused as `ENGINE_UNREACHABLE`. 26.0.2
fixes CVE-2024-32473 (IPv6 left enabled on interfaces of a network created with IPv6
off) and carries the fix for CVE-2024-29018 (external DNS lookups from `--internal`
networks). Gateway-only egress below depends on both.

*Why the floor is not raised for CVE-2025-54410.* That issue affects Linux hosts
running firewalld: a firewalld reload removes the iptables rules Docker uses to
isolate bridge networks from each other. Sandbox isolation here does not rest on
those rules. The task network is `--internal`, so the sandbox has no route off its
subnet. The host holds no address on that network (`inhibit_ipv4`), and its only
other member is the gateway. With `--cap-drop ALL` the sandbox cannot add a route.
Losing the inter-bridge iptables rules therefore opens no path out of the sandbox,
because the isolation is enforced by routing. The PoC also runs on Docker Desktop,
which has no firewalld. A Linux deployment with firewalld should still run a fixed
engine.

**Interface** (`poc/sandbox/substrate.py`), substrate-neutral:

| Operation | Contract |
|---|---|
| `admit(spec) -> SandboxHandle` | issues a fresh `TaskIdentity` (uuid4 hex, never reused) and creates a sandbox for that task alone; returns once it is ready |
| `run(handle) -> RunResult` | runs the task command, enforces the limits, records the outcome |
| `teardown(handle)` | destroys the sandbox; idempotent; returns only once it is gone |
| `inspect(task_id=None) -> [SandboxInfo]` | the operator's sandbox inventory |

`SandboxRunner.run_task(spec)` drives admit → run → teardown. Teardown always runs,
so the sandbox is gone whether the task completed, failed, was killed, or the
substrate raised. A teardown that fails after an error never replaces that error: it
is added to it as a note (admission's own cleanup of a half-made sandbox does the
same). If the task ran to a `RunResult` but recording its outcome or the teardown then
fails, the runner raises `PostRunError` with the result in `.result`, so the failure
is loud and the result is not lost (a chain left without its outcome is a
reconciliation finding). The demo catches `PostRunError` by name (WI#31) and reports each
step after the result that failed, each with that step's own error and none of the
others'. The runner raises it with the failing step's error as its cause. The demo's
substrate keeps each step of its teardown that raised (stopping the gateway, removing the
sandbox), so a stop error is never lost when the removal fails too, and a cause that is
not the teardown's own error is the outcome step's. Whether the outcome record is in the
runner's log is read from that log, because a write can fail after the record reached the
file. A failed outcome step is still followed by the teardown, which can fail too, and a
`PostRunError` that neither step accounts for is still reported. Each such failure makes
the demo exit 2 with the task's result kept. Any other `SandboxError`
from the run is not taken as a failure after the result: the run is aborted and cleaned
up, and the error propagates. When `run` itself raises, the runner records the blocked
egress the substrate observed until then (`SandboxSubstrate.observed_egress`) before
the `error` outcome. If admission is refused (`AdmissionRefused`), nothing was
created. Given an evidence writer, the runner records the refusal as that task's
chain: an `admission` denial whose `target` names what was refused (the image
reference, `env:<NAME>`, `engine:<version>`, `engine:unreachable`) and whose
`reason` is one of `IMAGE_NOT_PINNED`, `IMAGE_NOT_ALLOWLISTED`,
`IMAGE_ALLOWLIST_UNAVAILABLE`, `IMAGE_NOT_RESOLVED`, `IMAGE_CONFIG_REFUSED`,
`CREDENTIAL_ENV_NAME`, `ENGINE_BELOW_FLOOR`, `ENGINE_UNREACHABLE` or
`ADMISSION_ERROR`, closed by an outcome with status `refused`. Every refusal leaves
this record. Any unexpected failure inside admission (an exception admission did not
anticipate) is itself a refusal, `ADMISSION_ERROR`, never an admission. Caller-supplied
text (the image reference, error messages) is cut to 300 characters
(`MAX_SHOWN_CHARS`) before it reaches an exception or the evidence log.

**Admission** (WI#25). The Docker adapter's `admit` runs these checks in order. Each
one refuses before any container or network exists, and the first two before the
engine is asked anything:

1. **No credential-shaped env names** (a guardrail, not the control: credentials
   are kept out of sandboxes by holding them in the gateway, and a name heuristic
   cannot see a credential passed under an innocent name). A `TaskSpec.env` name is
   refused if it contains `SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL`, `PRIVATE_KEY`
   or `CONNECTION_STRING`, or if one of its words (split on anything that is not an
   ASCII letter or digit) is `TOKEN`, `KEY`,
   `APIKEY`, `PAT`, `PASS`, `PWD`, `AUTH`, `OAUTH`, `BEARER`, `COOKIE`, `SAS`, `JWT`
   or `CREDS` (case-insensitive; `credential_env_names`). So `GITHUB_TOKEN`,
   `OPENAI_API_KEY` and `DB_PASSWORD` are refused, and `TOKENIZERS_PARALLELISM` is
   not. The denial names the variable, never its value. `build_exec_args` refuses
   such a name as well, so one can never reach a `docker` argv.
2. **The image is pinned and allowlisted** (R-IMAGE-ALLOWLIST). The image
   (`TaskSpec.image`, else the image the substrate was configured with; there is no
   built-in default, so naming none is refused) must be
   `<repository>@sha256:<digest>` or a bare `sha256:<image id>`. Tags, including
   `name:tag@digest`, are refused. Its digest must be on `catalogue/images.json`
   (see *Image allowlist* below), read at every admission. A missing or malformed
   file refuses every image.
3. **The engine is a release, at least 26.0.2** (above).
4. **The engine's image is the allowlisted one.** `docker image inspect` resolves the
   reference on the engine. For a registry entry, the resolved image's
   `RepoDigests`, which are the manifest digests the engine verified when it pulled
   the image, must include the entry's repository and digest. For a local entry, the
   resolved `Id` must equal the entry's digest. A tag in `RepoTags` never counts.
   Admission never pulls, so an image that is not on the engine is refused.
5. **The image's own config cannot escape the sandbox** (`IMAGE_CONFIG_REFUSED`).
   An image that declares a `VOLUME` is refused, because Docker would mount a writable
   anonymous volume despite `--read-only`. So is an image whose `Env` sets any
   `LD_*` variable (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, ...), because these
   steer the dynamic loader of every process in the sandbox, including the
   supervisor. So is an image carrying a platform-owned label (`fa.sandbox`,
   `fa.task-id`, `fa.sandbox-net`, `fa.gateway`, `fa.gateway.deadline`;
   `PLATFORM_LABELS`), because the container inherits image labels and the
   platform trusts these for inventory, teardown and the demo's stale sweep. Other
   labels, such as the demo's `fa.demo-image`, are fine.

The container is then started from the **resolved image id** with `--pull never`, so
what was checked is what runs, and `build_run_args` accepts nothing but a `sha256:`
image id. Teardown removes the container with `--volumes`.

Every validator on this path (image references, allowlist fields, image ids, engine
versions, env names, gateway names, probe counters) matches the *whole* string with
ASCII character classes. A trailing newline, a CRLF, or non-ASCII digits such as
full-width `２６` never pass.

**Recorded outcome** (`RunResult.outcome`): `completed` (exit 0, within limits) ·
`failed` (non-zero exit, within limits) · `killed:<limit>` with `<limit>` one of
`memory | pids | cpu | probe | time`. `probe` is not a resource: the runner lost sight
of the sandbox's counters for too long (below) and stopped the task rather than let
it run unobserved. When several limits trip, the most specific cause wins
(memory > pids > cpu > probe > time); all of them are listed in `limits_exceeded`.

**Unobserved egress** (`RunResult.egress_observed`, `last_probe_seq`). An empty
`egress_attempts` means "no attempt" only if the substrate's final probe of the
sandbox was complete. When it was missing or incomplete, the outcome record carries
`"egress_not_observed": true` and `"last_probe_seq": <n>`, the supervisor's number
for the last complete probe, up to which the recorded attempts are complete. A run
whose final probe was complete carries neither key. An `error` outcome always carries
both: the run was not observed to its end. When the substrate reports what it
observed until the error (`observed_egress`; `DockerSubstrate` does), the attempts are
recorded, `last_probe_seq` is filled in and any limit already found exceeded is listed
in `limits_exceeded`; otherwise `last_probe_seq` is `null`. The demo's
`GatewayBoundSubstrate` passes `observed_egress` through to the sandbox substrate, so its
`error` outcomes carry the sandbox's observations, and also what the gateway's stop found
(an unexpected socket, a failure to stop).

**Limits** (`Limits`): `cpus` (rate cap: throttles, does not kill) ·
`memory_mb` (swap disabled; breach = OOM kill) · `pids` (whole sandbox, including
the 2-process supervisor) · `timeout_s` (wall clock) · optional `cpu_seconds`
(processor-time budget; breach terminates the task).

**Docker adapter** (`poc/sandbox/docker/`):

- The image cannot replace the supervisor. `--entrypoint /bin/sh` replaces the image's
  ENTRYPOINT (an absolute path, so the image's `PATH` is not used), the supervisor
  script replaces its CMD, and `--no-healthcheck` disables any HEALTHCHECK it
  declares. `--` ends the options before the image id. PID 1 is the supervisor for
  every allowlisted image.
- One `docker run --detach` container per task, named `fa-sbx-<task_id>` and
  labelled `fa.sandbox=1` and `fa.task-id=<task_id>`. The task id is also in the
  environment as `SANDBOX_TASK_ID`, and the hostname is `sbx-<task_id[:12]>`. It is
  deliberately not started with `--rm`: its record must outlive PID 1 so `run` can read
  how the sandbox ended (`State.OOMKilled`). Teardown removes it with
  `docker rm --force --volumes`.
- Isolation is set by the container runtime before any task code runs:
  `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, no bind or
  volume mounts, `--network none` unless a gateway is registered (see *Gateway-only
  egress* below), `--cpus/--memory/--memory-swap/--pids-limit`, and `--ipc private`
  and `--cgroupns private` whatever the daemon's defaults. The writable paths are a
  private tmpfs `/work` (`noexec,nosuid,nodev`, 16 MiB) and the container's own
  `/dev/shm` (tmpfs) and `/dev/mqueue` (its private IPC namespace), so nothing written
  outlives the container: the next task's `/dev/shm` and `/dev/mqueue` are empty
  (tested). `/dev/shm` is sized at half the memory limit (`--shm-size`), so filling it
  alone cannot use up the sandbox's memory and OOM-kill the supervisor; the 16 MiB
  workdir still can when `memory_mb` is small, and that is detected (below).
  *Why `--ipc private`, not `--ipc none`:* `none` would also remove
  `/dev/shm`, which POSIX shared memory and semaphores (Python `multiprocessing`
  among them) need, and it adds no isolation that a fresh, unshared namespace per task
  lacks.
- Two non-root uids. PID 1 is a supervisor shell (`supervisor.sh`) running as uid
  10000. The task is `docker exec`'d as uid 10001, so with no `CAP_KILL` it cannot
  signal or tamper with the supervisor.
- Limit detection reads the kernel's own counters, never anything the task reports.
  Every poll interval the runner sends `SIGUSR1` to the supervisor. The supervisor
  prints the sandbox's cgroup v2 counters (`memory.events`, `pids.events`,
  `cpu.stat`) to the container log, using shell builtins only, so this still works
  when the task has exhausted its pids. Any breach, or the wall clock running out,
  kills the whole container.
- Probes fail closed. A probe is complete only if it carries the cgroup counters the
  breach check reads (`memory.events oom_kill`, `pids.events max`, `cpu.stat
  usage_usec`), the sandbox's task count (`pids.current`) and the IPv4 egress counters. Admission fails, and removes the
  sandbox, unless its baseline probe is complete, so an unreadable cgroup file can
  never read as "within limits". During the run, a probe that is incomplete or does
  not answer within `probe_timeout_s` (5 s) is a missed probe. Three consecutive
  missed probes (`MAX_MISSED_PROBES`) stop the task as `killed:probe`.
- Probe answers must be fresh. The supervisor numbers its probes itself, one per
  `SIGUSR1` it handles, so the answer to the k-th signal carries a number of at least
  k. The runner counts the signals it sends and accepts a probe as the answer only if
  its number is above the count sent *before* this signal. A late answer to an earlier
  signal that timed out is therefore never taken for the current one (nor for the
  final one), and it does not reset the missed-probe count. If signals coalesced and
  the supervisor's numbering fell behind, no answer qualifies: the probes miss and the
  task is stopped as `killed:probe` (fail closed). Every complete probe read, late or
  not, is still folded into the accumulated view, so no kernel counter or neighbour
  entry it carries is lost. Each probe read is incremental: `docker logs --timestamps
  --since <t>`, where `<t>` is the daemon's own timestamp of the previous probe's
  `@@end` line, so the probe cursor never depends on the host clock and the log is
  never rescanned from the start.
- "Observed" stays true after the outcome is recorded. A process the task backgrounded
  can outlive the task command, and the outcome is written before teardown. So when
  the command exits, the final probe must show the sandbox at rest: `pids.current` no
  higher than at the baseline (the supervisor and its deadline sleep). Otherwise the
  runner kills every process of the agent uid (`docker exec --user 10001
  /bin/sh -c 'kill -KILL -1'`, which cannot reach the supervisor's uid) and probes
  again until the sandbox is at rest. If that cannot be shown within
  `probe_timeout_s` -- agent processes survived the kill, or no complete answer came
  -- the outcome is `killed:probe` and marked `egress_not_observed` (tested with a backgrounded egress
  attempt, and with a backgrounded fork bomb at the pids limit). The kill exec and
  every probe signal are themselves bounded by `probe_timeout_s` (a task can stop the
  kill exec's shell, which runs as its uid). On a daemon that answers promptly,
  settling therefore ends within about four times `probe_timeout_s`: the kill exec,
  the settle window, and a last probe begun just before the window closes, whose
  signal and wait for an answer are each bounded by `probe_timeout_s`. The log reads
  and the container-state read inside a probe have their own, longer bounds (30 s and
  120 s), so on a daemon that stops answering settling takes longer, but it still
  ends. The signal count is raised before each signal is sent, so
  a CLI that times out after delivering one can only make later answers miss, never
  let a late answer pass for a fresh one.
- A sandbox that stops by itself is recognised. If the supervisor (PID 1) is
  OOM-killed (for example by the file pages the task wrote to the 16 MiB workdir,
  which no process owns and killing the task does not free), the container stops and
  no probe can answer. After every run the runner reads the engine's
  `State.OOMKilled`; if it is true, the outcome is `killed:memory`. That attribution
  is tested against a fake engine that reports the flag. The real-engine test of a
  supervisor OOM kill runs a workload that can take the supervisor, and asserts what
  holds whichever way it ends: the task is never a plain completion, the outcome is
  `killed:memory` or `killed:probe`, and, whenever the sandbox stopped by itself,
  `egress_observed` is false and its outcome record is marked `egress_not_observed`.
  A companion test stops the sandbox from outside mid-run, so that path runs every
  time. By the code, an engine that does not report the flag gives `killed:probe`
  there only if no probe had read the OOM kill (otherwise `killed:memory`); whether
  that should be attributed to memory is open (AB#57). A sandbox that stops by
  itself without an OOM kill is never a plain completion: it is `killed:probe` (the
  runner lost its view of it), plus `time` if the wall clock had run out by then.
- Window: the probe that detects a breach is taken just before the kill. Egress the
  task attempts between that probe and the kill (one `docker kill` round trip) is not
  observed.
- The task's `docker exec` client runs in its own session. When it exits, or when
  `run` fails, its whole process group is killed, so neither a stray client nor a
  host-side process it left behind holding its output pipes can outlive the run or
  hang it. A pipe still held by a process outside that group is left to its reader
  thread rather than closed under it.
- Readiness fails fast: if the container stops before the supervisor prints
  `@@ready`, admission fails at once instead of waiting out `ready_timeout_s`.
- Teardown is idempotent (a second call finds nothing and returns). A daemon or CLI
  error in one round is retried until `teardown_timeout_s`, with backoff from 0.1 s
  to 1 s between rounds.
- Self-destruct: the supervisor exits `timeout_s + 30s` after admission, even if the
  runner itself dies. The stopped container (no process, its tmpfs gone) and its task
  network are then removed by the next substrate's first admission (`reap_stale`):
  sandbox containers that are not running and stopped more than 300 s ago
  (`REAP_AFTER_S`), and task networks older than that whose sandbox is gone. Ages are
  measured on the engine's clock (`docker info` `SystemTime`), never the host's, and a
  resource must carry both the label and the platform's name for its task
  (`fa-sbx-<task_id>`, `fa-net-<task_id>`). A running sandbox, or anything younger, is
  never touched, so a concurrent runner is not disturbed. A failing reaper never
  blocks an admission. `reap_stale(task_ids=...)` limits a pass to given tasks.
- The image must provide a POSIX `/bin/sh` (with `trap` and `read`) and `sleep`.
  There is no default image: a task, or the substrate's `image=`, must name an
  allowlisted one. The test suites run their tasks in `alpine:3.20` (pinned by index
  digest) against a test-owned allowlist. That image is not a platform workload, so
  it is not on `catalogue/images.json`. The probe needs cgroup v2; the cgroup
  namespace is pinned private (`--cgroupns private`), so the supervisor's
  `/sys/fs/cgroup` is the sandbox's own cgroup. A host where those counters are not
  readable fails admission (above).

**Image allowlist** (R-IMAGE-ALLOWLIST, WI#25; `catalogue/images.json`,
`poc/sandbox/images.py`). This is a protected path, changed only in tracked work and
shared with the ACA adapter (WI#13) and the push flow (WI#27). It is a JSON list of
entries, each exactly `{name, registry, digest, purpose}` with `digest` =
`sha256:<64 hex>`. The file sits at a fixed repo-relative path, like the MCP
catalogue, with no override. There are two kinds of entry:

| Kind | `registry` | `name` | `digest` | A task names it as |
|---|---|---|---|---|
| registry image | the registry host, e.g. `docker.io` | the registry's full path, e.g. `library/alpine` | the manifest or index digest it is pulled by | `<repository>@sha256:<digest>` (any spelling the engine normalises to that registry and path) |
| local build | `local` | the image's repository name (documentation only) | its **image id** (`docker image inspect` `Id`) | the bare `sha256:<id>` |

*Why local builds are named by image id.* The demo's images are built on the
operator's host and no registry has seen them, so they have no manifest digest. The
only identity the engine itself vouches for is the image id. The id is
content-addressed. On the classic image store (this host: overlay2) it is the digest
of the image config, which names every layer by digest. On the containerd image
store it is the digest of the image manifest or index. Either way it covers every
layer. The check compares that id as the engine resolves
it, never a name the caller supplied, so repointing a tag cannot change what is
admitted. The push flow (WI#27, WI#34) replaces local entries with registry digests.

*Why one id per platform (WI#43).* The agent image is built **reproducibly**: the same
build inputs give the same image id on every build for one platform, from any clean
checkout, with or without the build cache, on any engine with the classic image store,
whatever its storage driver or diff mode (below). So `catalogue/images.json` approves the
agent image with one local entry per platform: linux/arm64 for the operator's Docker
Desktop host, linux/amd64 for the `quality` workflow's GitHub runner (ubuntu-24.04). A
local id cannot be one id for both platforms: the layers hold platform binaries (the base
image's and the compiled wheels').
What makes it reproducible (`poc/agent/Dockerfile`, `poc.agent.demo.build_command`):

- **Fixed inputs.** The base image is pinned by index digest, and the builder picks the
  platform's manifest from that index. The wheels are pinned by hash, binary only.
- **One pinned builder writes the layers (WI#43 fix round).** `build_command` runs
  `docker buildx build` on `demo.BUILDER`. That is a buildx `docker-container` builder
  running `demo.BUILDKIT_IMAGE` (`moby/buildkit:v0.27.1`, pinned by index digest). Its
  `docker` exporter writes every layer tarball and the image config itself. The engine only
  loads the result (`docker load`) and keeps the config bytes, so the id is the digest of
  the config BuildKit wrote. The engine's storage driver never produces a layer. Before
  this, the build ran on the engine's built-in builder, which took each layer from the
  storage driver's diff. A *naive-diff* engine wrote the same files as a different tarball,
  and so gave a different id. Such an engine is `vfs`, or overlay2 with
  `Native Overlay Diff: false`, as on a kernel with `CONFIG_OVERLAY_FS_REDIRECT_DIR`. That
  is what failed the first `quality` run on the GitHub runner (Docker 28.0.4, overlay2,
  `Native Overlay Diff: false`).
- **Only that builder (fix round 2, security L1).** `ensure_builder` runs before every
  build. When buildx has no record of the builder, it creates one with `builder_command`,
  which only records it. Then, before the builder starts, it checks buildx's own record of
  it: the instance file under the buildx config directory (`BUILDX_CONFIG`, else `buildx`
  under the docker CLI's config directory). The record must be exactly what
  `builder_command` makes. That is the `docker-container` driver and exactly one node, on
  the endpoint buildx records for the current docker context. `BUILDKIT_IMAGE` is the only
  driver option, so there is no `network=host`. The daemon flags are buildx's default only
  (`demo.BUILDER_FLAGS`), so no other entitlement is allowed. There is no buildkitd config
  file and no platform override. buildx reuses a container with the node's name if one
  exists, so the container is checked after the start as well. It must run the pinned
  image, both by name and by the image id that name resolves to on this engine. It must run
  `buildkitd` with the default flags only, have its state volume as its only mount, and not
  be on the host's network. Anything else stops the build and names the remedy
  (`docker buildx rm` with the `demo.BUILDER` name). The build never falls back to the
  built-in builder. The builder's name carries the digest, so a new pin gets a new builder.
  The image tag covers the pin too, so a new pin rebuilds. buildx records
  `--allow-insecure-entitlement=network.host` as a `docker-container` builder's default
  daemon flag; the builder's instance file shows it for a builder that `builder_command`
  made. A build can use it only by asking with `--allow network.host`, and `build_command`
  never asks. Build steps run in the builder container's own network namespace (BuildKit
  reports its worker network as `host`, meaning the container's). That container is on the
  engine's default bridge.
- **Fixed time.** `build_command` passes `SOURCE_DATE_EPOCH=0` (`demo.SOURCE_DATE_EPOCH`).
  BuildKit sets the image config's `created` and the history timestamps from it. The
  staging stages refuse to build without it.
- **No host state in the layer.** The Dockerfile pins every mtime itself. The exporter's
  `rewrite-timestamp=true` is only a backstop that clamps any later mtime in a layer this
  build writes to `SOURCE_DATE_EPOCH`. With the staging below it changes nothing today: the
  ids are the same without it. Nothing an image adds comes from a context `COPY`, which
  would keep each checkout's file mtimes and stamp the directory it writes into with the
  build time. Nothing comes from a `RUN` in a final stage either: a `RUN` leaves
  directories it only touched in the layer, such as `/etc` (BuildKit's `/etc/hosts` mount
  stub) and `/tmp`. Instead, staging stages
  (`deps`, `agent-files`, `gateway-files`) read the context through a read-only bind mount.
  They assemble under `/out` exactly the files an image adds, with fixed modes (umask
  `0022`, `install -m 0644`), owned by root, and with every mtime set to
  `SOURCE_DATE_EPOCH`. The final stage takes `/out` in one `COPY --from`, which keeps those
  modes and times. The agent image's own layer is therefore the pinned wheels plus the four
  stub files, and nothing else. The checkout's mtimes, file modes (umask) and file order
  never reach it.
- **No bytecode.** pip runs with `--no-compile` and nothing runs `compileall`, because
  `.pyc` files are not reproducible across builds. Both containers have read-only
  rootfs, so Python compiles in memory at every start, which makes each start slower.
  The base image ships no stdlib `.pyc` either.
- **No build metadata.** `--provenance=false --sbom=false`, `BUILDX_GIT_INFO=0`, and
  `BUILDX_GIT_LABELS` removed from the build's environment. Otherwise attestations or
  labels would carry the build time or the checkout's commit.
  There is no `WORKDIR`: BuildKit 0.20 creates a `WORKDIR` directory with the build time,
  and BuildKit 0.27 with `SOURCE_DATE_EPOCH`. Nothing in either image depends on the working
  directory. The sandbox sets its own (`/work`), and the gateway uses absolute paths.

*What the id depends on, so what invalidates an entry.* Anything that changes what lands
in the agent image or in its config:

- a base digest bump;
- `requirements.txt` resolving to different wheels;
- `poc/agent/{__init__,__main__,plan,stub}.py`;
- the Dockerfile's `deps`, `agent-files`, `runtime` or `agent` stages;
- `build_command` (the epoch, the label, the attestation flags, the exporter options);
- a new `demo.BUILDKIT_IMAGE` pin, if that BuildKit writes layers or the config
  differently. The engine's version, storage driver and diff mode do not count: the
  engine's built-in BuildKit is not used.

A change that leaves the image unchanged leaves the id unchanged. Examples are a comment,
the text of a staging `RUN`, or a lock line that resolves to the same wheels: the staging
stages are not in the image's history. The `gateway-files` and `gateway` stages do not
affect the agent image. **Engine requirement:** the classic image store, where `Id` is the
config digest, and the buildx plugin, which makes the builder. The storage driver and its
diff mode do not matter. This was measured with the derivation below on five engines.
One was Docker Desktop 29.2.1 (overlay2, native diff). The other four were Docker 28.0.4
daemons run as Docker-in-Docker: overlay2 with native diff, overlay2 with
`Native Overlay Diff: false`, `vfs`, and rootless overlay2 (`userxattr`). On each engine,
two clean checkouts each gave the same id for each platform. Each build ran on a fresh
builder with no cache, and every engine gave the same pair of ids. The docker CLI 28.0.4
and buildx v0.23.0 that ship in the `docker:28.0.4-dind` image were also run inside the
naive-diff daemon. They gave the same ids as the operator's buildx v0.32.1, and the builder
they made passes `ensure_builder`'s record and container checks.

*The standing builder (fix round 2).* The builder outlives a demo run. Its container
(`buildx_buildkit_` + `demo.BUILDER` + `0`) and its state volume (the same name with
`_state`), which holds the BuildKit cache, stay on the engine. buildx starts the container
privileged, with restart policy `unless-stopped`, so it comes back when the engine
restarts. The demo's stale sweep (`sweep_stale`) leaves the builder alone. It is not a
per-run resource, holds no task state, and the next build reuses it. Removing it on every
run would only mean pulling BuildKit again and building with no cache each time. The
container and volume carry no `fa.*` label. buildx has no option to label them (the
`docker-container` driver takes no labels), so they are known by buildx's fixed names.
Remove them with `docker buildx rm` and the `demo.BUILDER` name.
`derive_agent_image_id` does that itself before each derivation. A new pin leaves the old
pin's builder behind, to be removed the same way. The builder changes where the build gets
its inputs. buildx has the engine pull `BUILDKIT_IMAGE` when it starts the builder. The
base image and the wheels are then fetched by BuildKit inside the builder container,
straight from Docker Hub and PyPI. The engine's registry mirrors and its own proxy setting
do not apply to those fetches. BuildKit's own registry settings would need a buildkitd
config file, which the record check refuses. A host that can reach Docker Hub only through
a mirror cannot build the demo images as they are.

To make the naive-diff daemon, the VM kernel's `/sys/module/overlay/parameters/redirect_dir`
was set to `Y` while that daemon started, and set back to `N` as soon as it answered (18 s
in fix round 2). The daemon's log then says `Not using native diff for overlay2 ... kernel
has CONFIG_OVERLAY_FS_REDIRECT_DIR enabled`. That is the GitHub runner's mode: Docker
28.0.4, overlay2, `Native Overlay Diff: false`. As a positive control, the build from
before the fix round (84f35fb: `docker build` on the engine's built-in builder) was run on
that daemon. It gives `sha256:9ce691b1…` for linux/amd64, exactly the id the runner built,
and `sha256:84fbe24b…` for linux/arm64. On the native-diff Docker 28.0.4 daemon the same
build gives `5e8c…` and `0cfb…`.

BuildKit's own layer differ gives the same ids whichever way it runs. This was measured on
Docker Desktop, from one clean checkout each, in three modes: the overlayfs snapshotter
(with its overlay differ), the same snapshotter with the overlay differ off
(`BUILDKIT_DEBUG_FORCE_OVERLAY_DIFF=false`, so the walking differ), and the native
snapshotter (`--oci-worker-snapshotter=native`).

On the containerd image store, `Id` is a manifest digest, not the config digest. The id is
then not on the file, and admission refuses the task (`IMAGE_NOT_ALLOWLISTED`). It fails
closed, never open. The preflight test's failure message prints the engine's storage
details for that case.

*Re-deriving both entries* (tracked work, on the operator's host, from a clean checkout of
the commit to approve; never from a CI run's output. CI never approves an image it built):

```sh
python -c 'from poc.agent.demo import derive_agent_image_id as d; print(d("linux/arm64"))'
python -c 'from poc.agent.demo import derive_agent_image_id as d; print(d("linux/amd64"))'  # QEMU emulation
```

Run each twice, once from a second fresh checkout. `derive_agent_image_id` removes the
builder (`docker buildx rm` with the `demo.BUILDER` name) and makes a fresh one before it
builds, so no BuildKit state carries over. Run it while no other build uses the builder.
Each run is a `--no-cache` build through `build_command` on that fresh builder. It is
tagged `fa-poc-agent:<build digest>-<platform>`, so it never stands in for the demo's own
tag. Both runs must print the same id. Put each id in its platform's entry,
and its `purpose` records the platform and how the id was derived.
`tests/test_demo.py` then checks three things on every run, CI included. The demo's build
is on the file (the preflight test). A second build with no cache gives the same id. A
one-byte change to a stub file, or a changed `ENV` in the Dockerfile, gives a new id that
admission refuses with `IMAGE_NOT_ALLOWLISTED`, and the denial names the image.

The file lists platform workloads only. Today that is the demo agent image
(`fa-poc-agent`, local, one entry each for linux/arm64 and linux/amd64; see above) and, since
WI#27, the WI#16 egress probe job's image (`mcr.microsoft.com` `azurelinux/base/core`, the
linux/amd64 manifest digest pinned in `infra/modules/probeJob.bicep`), listed because every
container image the deployed tree references must be on the file (see *Push host and image
allowlist* under *Azure runtime*). **Side effect, accepted until WI#35:** an entry is valid for
every role, so listing the probe image also makes a general-purpose OS image with a shell
(`bash`, `timeout`, the package tools) admissible to any sandbox task, not just to the probe job.
Its entry's `purpose` says so. WI#35's role-scoped allowlist must move it to an infra-only role.
Test images live in test-owned allowlists. `tests/test_demo.py` has a preflight test
that fails with an actionable message when the rebuilt agent image's id is not
listed.

**R-IMAGE-ALLOWLIST is partly satisfied.** What is enforced today is sandbox
admission on the Docker substrate. Still open:

- **WI#30:** the gateway image. The demo starts it directly, not through a
  substrate.
- **WI#13:** the ACA substrate.
- **WI#35:** a role-scoped allowlist (sandbox, gateway, infra). Today an entry is valid for
  every role. It must land before the first gateway digest is listed, and it moves the WI#16
  probe image (a general-purpose OS image, today admissible to any sandbox task) to an
  infra-only role.
- **WI#34:** MCR-based Dockerfiles with direct-URL wheel installs, so the push host can build
  the images. WI#27's acceptance scenario 1 (a real build and push) is deferred to WI#34 and
  WI#33 by operator decision 2026-10-21.
- ~~**WI#27:** digests referenced by the deployed infrastructure.~~ Done: the tree
  contract (`tests/test_infra.py::test_req28_deployed_infrastructure_references_only_allowlisted_digests`).

**Gateway-only egress** (R-EGRESS-GATEWAY, WI#8; `poc/sandbox/docker/network.py`):

- `DockerSubstrate(network=...)` accepts only `none` or `gateway`. `host`, `bridge`,
  `container:<id>` and named networks raise `ValueError`. Passing
  `gateway=GatewayRoute(container, port)` selects `gateway`.
- In gateway mode each task gets its own network, `fa-net-<task_id>`: `--internal`,
  IPv6 off, `com.docker.network.bridge.inhibit_ipv4=true` (the host holds no address
  on it). At admission the registered gateway container is attached to it. The
  sandbox gets the gateway pinned in `/etc/hosts` and as
  `SANDBOX_GATEWAY_HOST`/`SANDBOX_GATEWAY_PORT` (no credentials). Admission fails
  closed unless the network uses the `bridge` driver, is internal, has IPv6 off, has
  `com.docker.network.bridge.inhibit_ipv4` set to `true` with no host gateway
  address in its IPAM config, and its members are exactly the sandbox and the
  gateway. It also refuses outright on an engine older than 26.0.2 (see *Minimum
  engine*). Teardown detaches the gateway and removes the network.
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
  between the task's admission and outcome records. Per-address records are capped:
  the first 16 on-network addresses (`MAX_NEIGHBOUR_TARGETS`, in address order) get
  one record each, and any further ones a single aggregate record (target
  `on-network:more`, `count` = how many), so an address scan cannot turn into an
  unbounded run of evidence writes. The subnet's gateway address (the IPAM gateway, or
  the subnet's first host address, where a host bridge address would sit) always gets
  its own record, cap or not.
- Known limits: off-network attempts are counted, but the kernel keeps no address
  for them (target `off-network`). A name lookup is recorded as datagram traffic
  (target `udp`), not by name. Datagrams a task sends to its own loopback are also
  counted. If the runner crashes, the stopped sandbox and the task network stay
  until the next substrate's first admission reaps them (see *Self-destruct*).

**Known limits of admission (WI#25).**

- **Image config.** Admission refuses an image that declares a `VOLUME`, sets an
  `LD_*` variable or carries a platform-owned label. The demo's stale sweep
  additionally never removes a container labelled `fa.sandbox=1`, and reads
  deadline labels as ASCII digits only. Any other `ENV` the image sets still reaches the supervisor and
  the task, so an image goes on the allowlist only after review.
- **Gateway image (WI#30).** The demo's gateway image is not admitted against the
  allowlist: the demo starts it, not a substrate. Neither is the stand-in gateway
  container in `tests/test_egress.py`.
- **ACA (WI#13).** The ACA substrate must enforce the same allowlist.
- **Deployed infrastructure (WI#27).** Pinned by the tree contract. Effect on Docker
  admission: the probe image's entry is a registry entry, so a task may now name
  `mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f6...` on the Docker substrate, if that
  exact digest is already on the engine (admission never pulls). It is a plain Microsoft base
  image with a shell, so it gives a task nothing the agent image (Python and `sh`) does not;
  the sandbox hardening applies to it unchanged. The schema has no field to scope an entry
  to a substrate, and adding one would make today's parser (exact key set) refuse the file,
  so none is added.
- **Local entries.** These are per-host approvals (see *Image allowlist*).

## MCP gateway (`poc/gateway/`)

Implemented for REQ-4 R-MCP-ALLOWLIST (WI#9), using the official `mcp` SDK (2.x).

**Catalogue** (`catalogue/mcp-catalogue.json`, loaded by `poc/gateway/catalogue.py`)
is the allowlist. It has a `catalogue_version`, and each server entry has an `id`,
a `version`, a `launch` entry (`stdio` transport: `python -m <module> <args>`) and its
registered `tools` (name, optional title, description, `input_schema`, optional
`output_schema`). The loader is strict and fails closed: an unknown key, an unsupported
transport, an invalid JSON Schema or a duplicate (entry or JSON key), a `NaN`/`Infinity`
constant or a number that overflows to infinity (`1e400`), an integer outside the signed
64-bit range, nesting deeper than 64 levels, or a qualified tool name over 128 characters
is a `CatalogueError`, and the gateway refuses to serve (exit status 2). Every way the
bytes can fail to parse (too deep for the parser, too many digits, ...) ends as
`CatalogueError`, never as a traceback. A schema (input or output; both follow the same
rules) may only use local references (`$ref`/`$dynamicRef` whose value is a string starting
with `#`), and each must resolve to a schema inside it when the catalogue is loaded: a
dangling reference, a non-string reference or one that lands on a non-schema value fails
the load, not a later call. These checks walk the whole schema, `enum` and `const` values
included, so a property literally named `$ref` is rejected too. Its root `$schema`, if present,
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
(`MCP_POLICY_ERROR`), except a reference to one of jsonschema's bundled
metaschemas, which always resolves offline (nothing is fetched). The load checks
reject both forms of reference anyway. The catalogue bytes alone define the argument
rules. Every decision records the catalogue's sha256 digest, and the gateway can be
pinned to one (`--catalogue-sha256`, below). It registers exactly one server, `demo-echo`
(`poc/gateway/demo_server.py`, mock only), with no `output_schema`.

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
| `MCP_ARGUMENTS_INVALID` | arguments contain `NaN` or `Infinity` anywhere (checked first: jsonschema's numeric bounds let `NaN` through), or violate the registered input schema (the message names the rule and its schema path, never a value or property key the task sent) |
| `MCP_POLICY_ERROR` | the decision itself failed (an unexpected error while checking); the call is denied |

**Evidence.** Every decision is one `tool_call` record written through `EvidenceWriter`:
decision `allow`/`deny`, target `mcp:<requested name>`, a reason code on every denial, and
detail `{server, tool, catalogue_version, catalogue_sha256, server_version?, session, seq}`
(plus `message` on a denial). Every task-chosen string in a record or error message is bounded
(target name 200 characters, server/tool 128, message 300) and unpaired surrogates are
written as `\udXXX` escapes, so a task can neither grow the log without bound nor make a
record unwritable. When the recorded target is not `mcp:` plus the requested name
verbatim (it was cut or escaped), the detail adds `name_altered: true` and `name_sha256`
(SHA-256 of the name's UTF-8 bytes, lone surrogates encoded as-is), so two distinct
names never leave indistinguishable records. The allow
record is written *before* the call is proxied. If it cannot be written, the call is not
made (`-32012`, `MCP_EVIDENCE_UNAVAILABLE`). A denial stands even if its record cannot be
written. Records are numbered so that a lost one is detectable: `session` is a random id
per gateway instance and `seq` counts 1, 2, 3, ... per task, and a record whose write
failed still uses up its number. Reconciliation (`python -m poc.evidence`) requires every
number from 1 to the highest seen, exactly once, per task and session; a hole, a repeat or
a malformed number is an `evidence_gap` finding. A record lost after the session's last
written one leaves no hole to find: the gateway also counts failed writes
(`evidence_write_failures`), logs each at ERROR and prints the total to stderr on shutdown.
Writes run in a worker thread (each one `fsync`s), not on the gateway's event loop. Each
write is shielded from cancellation, so a task that cancels its request or drops its
connection cannot stop a decision it triggered from being recorded. Records are written one
at a time per gateway: number, timestamp and write happen under one lock, so number order,
timestamp order and file order agree (`EvidenceWriter` likewise takes a record's timestamp
under its own lock). Every way a record can fail to encode is an `EvidenceError` raised
before the file is touched. These records sit between the runner's admission and outcome records, and the
chain reconciles.

**Controlled metadata (SAD §7).** `tools/list` is answered from the catalogue alone. The
gateway never sends `tools/list` to a server. It proxies with a bare `tools/call` request,
because `ClientSession.call_tool` would list the server's tools to validate the result.
The SDK's connection handshake (`server/discover` / `initialize`) still runs, but the
server info and instructions it returns are never forwarded to the task. Upstream results
are bounded and checked before any of them goes back. These are **refused** (`-32011`,
`MCP_UPSTREAM_RESULT_REJECTED`; the task gets the error, never a partial or rewritten
success):

- a result that does not parse as a tool result: a content block of a type MCP does not
  define, a malformed body. A spec-shaped `InputRequiredResult` (no `content`) parses as
  itself and is refused below;
- any upstream message (one stdout line) over 1 MiB (`max_result_bytes`). The gateway
  stops reading at the limit, so an upstream cannot make it buffer more (the SDK's own
  stdio reader has no limit; `poc/gateway/upstream.py` is that transport with one);
- a result whose `resultType` is not `complete`, such as `input_required` (named in the
  record only when it is one of the protocol's own result types; any other value is
  described, never quoted);
- a resource-link or embedded-resource block (they carry their own metadata);
- an image or audio block whose mime type is not one of `image/png`, `image/jpeg`,
  `image/gif`, `image/webp`, `audio/wav`, `audio/mpeg`, `audio/ogg`, or whose data is not
  base64;
- structured content that fails the tool's registered `output_schema` (or contains
  `NaN`/`Infinity`, or is missing although an output schema is registered).

Each refusal is recorded as a second `tool_call` record for the call: `deny`,
`MCP_UPSTREAM_RESULT_REJECTED`, detail `stage: result` and the rule that refused it (never
upstream values). Structured content is **validated, or dropped and recorded**: it reaches
the task only once validated against a registered `output_schema`. Without one, as for
`demo-echo`, or on an error result, it is dropped, and the drop is recorded as a second
`tool_call` record for the call: `allow`, detail `stage: result`, `structured_dropped: true`
and why. Of the rest, only content payloads and the error flag
go back: upstream `_meta`, annotations and server instructions are dropped. Upstream failures
and timeouts return `-32011` `MCP_UPSTREAM_ERROR` (an upstream error code is passed on only
if it fits in 32 bits; the upstream's error message never is). They are not recorded as a
second event; the write-ahead allow record is the evidence.

**Upstreams.** Each allowed call starts a fresh stdio server process, which ends with the
call. No session state is shared between calls or tasks. The process gets the SDK's
minimal default environment plus `PYTHONPATH` (and any operator-set `upstream_env`). It
receives no credentials and nothing the task sent other than the tool arguments.

**Transport to the task: MCP streamable HTTP over one TCP port** (`/mcp`):
`python -m poc.gateway --evidence-log LOG --task-id ID [--catalogue-sha256 HEX] [--host H] [--port 8080]`.
With `--catalogue-sha256` the gateway serves the catalogue only if its bytes have exactly that
SHA-256 (64 lowercase hex digits); anything else exits 2 before the bytes are parsed. The demo
runner always passes the digest of `catalogue/mcp-catalogue.json` as committed at `HEAD`
(`git cat-file blob`), so a catalogue edited but not committed is never served. This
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
requests get method-not-found. Info, not fixed: over streamable HTTP the SDK checks any
`Mcp-Param-*` request headers against the tool's input schema before the gateway's handler
runs, and can answer 400 without the call reaching the gateway, so no evidence record is
written. This only matters for a schema that declares `x-mcp-header`; no catalogued schema
does. The upstream transport reuses private helpers of `mcp.client.stdio`, which is why
`mcp` is held below 2.4 and pinned exactly by the lockfile.

Tests are in `tests/test_sandbox.py`, `tests/test_egress.py`, `tests/test_gateway.py`,
`tests/test_demo.py` and `tests/test_infra.py`. Tests marked `docker` need a running daemon, and tests marked
`azure` need an active `az login` session (read-only calls only). Both kinds run by default
and fail rather than skip when what they need is missing. `tests/test_gateway.py` needs no
Docker, but one test binds a local TCP port. Setup: the dependencies are declared in
`pyproject.toml` (`dependencies` plus the `test` group) and pinned, with hashes, in
`requirements-lock.txt`: `python3 -m venv .venv && .venv/bin/pip install --require-hashes
--only-binary=:all: -r requirements-lock.txt`, then `.venv/bin/pytest -q`.

## Agent stub and end-to-end demo (`poc/agent/`, `poc/run-demo.sh`)

Implemented in WI#11. `bash poc/run-demo.sh [--evidence-dir DIR]` runs one agent task through
every path. It then prints the task's evidence chain, the reconciliation result
(`python -m poc.evidence RUNNER_LOG --gateway-log GATEWAY_LOG --expect TASK_ID`) and an
enforcement check. Exit status: 0 if the task completed, its chain reconciles and every path
was enforced; 1 if any of those did not hold; 2 if setup, evidence reading or cleanup failed;
143 if the process received SIGTERM, whatever else happened (see *Interrupted runs*).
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
  `malformed_record` finding in either file, never a crash. A hole in the gateway's record
  numbering (a record whose write failed) is an `evidence_gap` finding. The merge assumes the host clock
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
  `kill(-1, SIGKILL)`, which reaches every process of the caller's uid but PID 1 and the
  caller. It is sent as the gateway's uid and then as the probe uid (below), so a probe left
  running, one whose `docker exec` timed out say, is killed too instead of failing every
  later stop. A probe then lists survivors. It repeats until none is left, so processes
  forked meanwhile die too. If anything is still alive after 10 s, the stop fails. A process
  is alive while any of its threads (`/proc/<pid>/task/*/stat`) is not a zombie, so a zombie
  leader whose other threads still run counts. A thread's state is read after the *last*
  `") "` of its `stat`, so a process cannot pass for a zombie by its name.
- **Probes cannot be steered or silenced.** Contained code can write to the gateway
  container's tmpfs (`HOME=/tmp`), so the host never runs anything there that such files
  could influence:
  - tools and interpreters are named by absolute path on the read-only image (`/bin/sh`,
    `/bin/cat`, `/usr/local/bin/python3`);
  - every Python the host starts is isolated (`-I`: no `PYTHON*` environment, no user site
    directory, so no planted `.pth`/`sitecustomize`/`usercustomize`), and `/app` is put on
    `sys.path` by an explicit bootstrap. This covers the gateway itself, the survivor
    listing and kill, and the agent stub in the sandbox.
  - every probe (the socket tables, the forwarding read-back, the survivor listing, the
    `/tmp` wipe) ends its output with a terminator carrying a per-call nonce. Output that is
    empty, cut short or garbled is a failure, never "nothing found". The kill prints only its
    terminator, and the host does not read it;
  - the read-only probes (the socket tables, the forwarding read-back, the survivor listing)
    run as a uid and gid that no gateway process has (`GATEWAY_PROBE_UID`, 10003, or the
    next one up if the host user's uid or gid is 10003) (WI#31). A process without
    capabilities cannot open another uid's `/proc/<pid>/fd`, signal it or trace it, so a
    gateway process (a compromised upstream, say) can neither write bytes into a probe's
    stdout nor read them out of it. A Docker test runs a gateway-uid process against a
    target run as a probe and, as a control, against the same target run as the gateway's
    uid. The target writes into a pipe of its own uid, so only the uid differs between the
    two: the control must list the target's files, write into its output and signal it, and
    the probe leg must be denied all three. The kill and the emptying of `/tmp` act on the
    gateway's own processes and files, so they run as its uid (the kill also runs as the
    probe uid, above). What survived the kill is read by a probe, never from a kill's own
    output, and `/tmp` is emptied only after that probe has found nothing alive but PID 1;
  - the socket-table probe also puts the nonce in every table's header
    (`@@table <nonce> <table>`), and reads the tables in a fixed order (`ALL_TABLES`)
    (WI#31). In case something does reach its output, every line must be one the script or
    the kernel prints: a header with the nonce, for those tables in that order, each at
    most once, and the first line is one; then that table's column header; then rows of
    that table's shape, with every field typed and in the kernel's order (a tcp or tcp6 row
    may stop before its five-field tail, as TIME_WAIT and SYN_RECV rows do, and an
    sctp/eps row ends in its list of local addresses). A line that
    holds `@@` anywhere else is a forged or glued header. So a header written without the
    nonce fails. So do bytes written just before a real header, which would otherwise glue
    it onto the previous line and parse the next table, a UDP listener say, under the
    previous table's rules, where it is dropped. Bytes glued onto a row or a column header
    fail too. The check fails closed and names the section where it found the line, and at
    stop the task is failed with `GATEWAY_STOP_FAILED`.

    Remaining gaps:
    - The line checks cannot authenticate output that an attacker can write. The nonce is in
      the probe shell's argv, which any process in the container can read from
      `/proc/<pid>/cmdline` while the probe runs. A process that can both read the nonce and
      write to the probe's stdout can add well-formed sections and rows of its own. Writing
      alone is not known to hide a socket: every insertion tried in review either failed the
      check or only added sockets. Hiding one also takes lines out of the stream, which a
      process that can read that stdout can do, and then write well-formed output in their
      place. The separate uid above is what stands in the way, not the check.
    - That separation rests on the uid alone. The probe runs in the gateway container
      (`docker exec`), in its pid namespace. A process that gains the probe's uid, or a
      capability such as `CAP_SYS_PTRACE`, `CAP_KILL` or `CAP_DAC_OVERRIDE` (the container
      drops all of them), is not stopped by it. A probe from a sidecar container with its
      own pid namespace, joined to the gateway's network namespace, would not depend on the
      uid, and is not built.
    - The gateway-uid kill, the `/tmp` wipe, the gateway's own `serve` exec and the
      `kill -TERM` of the gateway run as the gateway's uid, so a gateway process can reach
      their output. None of them decides the socket or survivor check: the kill's output is
      not read, survivors are read by a probe, and the gateway's `listening` line is
      followed by the probe's socket check.
    - PID 1 (`sleep`) also runs as the gateway's uid, and `kill(-1)` never signals it.
      Docker's default seccomp profile allows `ptrace`, and dropping every capability does
      not stop a process from tracing another of its own uid. Only the kernel's Yama
      `ptrace_scope` does (1 or more: a process may trace only its own descendants, or a
      process that asked it to), and the
      demo depends on the host kernel's setting without checking it. Where same-uid tracing
      is allowed (no Yama, or `ptrace_scope` 0), a gateway process can take over PID 1 and
      so survive a stop that reports nothing alive but PID 1. It can also take over the
      gateway-uid kill exec and skip the kill, but every process that leaves alive other than
      PID 1 is in the listing, so that stop fails. Whatever survives keeps running as the
      gateway's uid in the gateway container, with its network namespace, `/dev/shm` and
      `/dev/mqueue`, until the container is removed. It still cannot reach a probe (another
      uid), so it cannot forge a socket table or the survivor listing; it can forge the
      `/tmp` wipe's output. A stop that fails or does not complete retires the container:
      `serve` refuses every later task, so a takeover that makes a stop fail does not carry
      into another task. A takeover of PID 1 that lets the stop pass is not detected, and
      would carry into a later task served by the same container. The demo serves one task
      per container and removes it at the end. A probe that reads `ptrace_scope` and fails
      closed is not built, because the setting has not been checked on the Docker Desktop VM
      and CI runner kernels.
    - The survivor listing runs as another uid, so it sees the gateway's processes only
      because Docker mounts `/proc` without `hidepid`. It fails closed otherwise: it fails
      unless PID 1 is visible to it with the gateway's uid, and on any process it cannot
      read. It skips only a process or thread that is gone.
  - after each task the container's `/tmp` is emptied, and the stop fails unless it is
    empty, so nothing written there during one task is present for the next. The
    container's `/dev/shm` and `/dev/mqueue` are also writable and are *not* emptied:
    what a task's gateway or upstreams wrote there survives into the next task served
    by the same container, until the container is removed. It is inert unless a gateway
    process outlived the stop (the PID 1 gap above): both are
    mounted `noexec`, the host never reads, sources or executes anything from them,
    and every Python the host starts runs isolated (`-I`), so neither path is ever on
    `sys.path`. (The sandbox itself has no such residue: each task gets a fresh
    container with its own IPC namespace.)

  Remaining gap: the catalogued upstream servers are started by the gateway code
  (`poc/gateway`), not by the host, and are not isolated this way. Inside one task, a
  compromised upstream can therefore influence a later upstream launch. That falls under
  the residual risk above: the gateway container is one trust domain.
- **Interrupted runs.** SIGTERM unwinds through the same cleanup as a normal exit: the
  gateway is stopped, the sandbox is torn down, and the container and networks are removed.
  The exit status is 143 (128 + the signal) whenever the signal arrives while the demo
  process runs, and the test suite lands one at each point of the run it can name.
  - *Where it may interrupt.* The first SIGTERM raises only while `run_demo` is doing the
    run itself (images, gateway start, the task). It never raises inside a cleanup: the
    gateway's stop and close, the substrate's teardown (including the cleanup of a failed
    admission) are shielded, and a signal that lands in one inside the run is raised when the
    cleanup is complete. The cleanup of an aborted run, and the gateway's close after a
    completed one, run outside the region: a signal that lands there is only recorded. A
    signal that lands anywhere else is recorded and reported as 143 at the end. Later
    SIGTERMs are only recorded.
  - *What it sweeps.* The sandboxes the run admitted are recorded from the moment their
    admission passes until their teardown has completed. If the signal lands where no
    teardown is guaranteed to run (the instant a teardown is entered), the aborted run
    removes those sandboxes, then the gateway.
  - *What it reports.* A cleanup failure that the signal supersedes is still printed to
    stderr, and so is an error that was being handled where the signal was taken. What the
    gateway's stop found (an unexpected socket, a failure to stop) is still written to the
    evidence chain, also when the signal was taken before the stop began.
  - *The bound.* A second SIGTERM cannot abort a cleanup that is stuck: only SIGKILL can,
    and that leaves what SIGKILL leaves (below). Every Docker call is bounded at 120 s, so
    on a daemon that has stopped answering the whole unwinding takes on the order of 40 minutes
    at worst (the abort path retries a teardown that failed), not forever. An orchestrator
    with a short grace period (30 s) will SIGKILL first.
  - *The edges.* A SIGTERM before the interpreter's first line (start-up, imports) kills the
    process by the signal: nothing exists yet to clean up. A SIGTERM that arrives after the
    last check of the pending signals, in the instants before the process exits, cannot be
    told apart from one sent after it ended; the status is then the work's own.

  This is tested by signalling `poc/run-demo.sh` mid-task and at each landing point.
  SIGKILL cleanup is best effort:
  - the gateway container exits at its deadline and `--rm` removes it;
  - the sandbox's supervisor exits at its deadline; the stopped container and its task
    network are removed by the next run's first admission (`reap_stale`, see
    *Self-destruct* under the sandbox runner);
  - networks are left behind until the next demo run, which first removes stale resources
    by label: gateway containers and home networks past their `fa.gateway.deadline` label,
    and task networks whose sandbox is gone and that are older than 300 s.

  Live resources from a concurrent run are never touched. The sweep also leaves the standing
  BuildKit builder alone (*Image allowlist*, "The standing builder").
- **Images** (`poc/agent/Dockerfile`, targets `agent` and `gateway`). They are built
  reproducibly, through `build_command` only (see *Image allowlist*). Each staging stage
  names its files one by one: the agent image holds `poc/agent/{__init__,__main__,plan,stub}.py`. The
  gateway image holds the catalogue, `poc/gateway` and `poc/evidence`, and nothing from
  `poc/sandbox`: the defaults it shared with the runner live in `poc/evidence/schema.py`.
  The `.dockerignore` allows exactly those files, so stray or untracked
  files cannot enter. The base image is `python:3.12-slim`, pinned by digest. There is no
  `# syntax=` frontend directive. Wheels are installed with `--require-hashes` from
  `poc/agent/requirements.txt`, which pins a sha256 for every Linux x86_64/aarch64 wheel. The
  hashes come from PyPI's metadata when the pins were set (trust on first use). The tag is
  a digest of exactly the build inputs and the BuildKit pin (`demo.BUILDKIT_IMAGE`). The
  first run builds both images, which needs network access. It also creates the standing
  builder that later runs reuse (*Image allowlist*, "The standing builder"). The sandbox
  substrate is given the agent image's **id** (`DemoImages.agent_id`), not its tag, and
  admits it only because that id is a local entry on `catalogue/images.json` (see *Image
  allowlist*). A rebuild that changes the id is refused until tracked work approves it.

`tests/test_demo.py` runs `poc/run-demo.sh` once and asserts every scenario on the merged
evidence and on Docker's own inventory. Where a scenario is about what the task received
(result, denials, failed connection, tool metadata), it also checks the task's output.
Separately, a live gateway container is `docker inspect`ed from the test, and each
fail-closed check (config, forwarding at start and in `serve`, sockets at start, `serve` and
stop, for every socket table) is driven to fail on its own. Known limits: the gateway serves
one task at a time (one port, one process). Images are kept after a demo run, and the test
removes only the images it built.

## Azure runtime (`infra/`)

Authored in WI#12; WI#17 added the private registry, WI#24 split the sandbox jobs into
their own environment, subnet, NSG and registry (option S2 of the WI#19 decision record
below), and WI#16 added the second egress layer: Azure Firewall Basic, a route table per ACA
subnet, the VNet's DNS resolver policy, a VNet flow log, two separate capped workspaces and the
probe job. WI#27 added the push host (a VM in its own subnet, the only machine that can push to
the two registries) and the image-allowlist contract on the deployed tree. This section covers the network, egress, environment and identity half of the ACA
substrate. The sandbox jobs, the gateway app and the ACA adapter are WI#13's.

**Templates.** `infra/main.bicep` is subscription-scoped. It creates the one resource group
and deploys fifteen module deployments (`containerAppsEnv.bicep` twice, `logAnalytics.bicep`
three times): fourteen into that group, and one, the flow log, into the subscription's
`NetworkWatcherRG` (see below):

| Module | Creates |
|---|---|
| `modules/network.bicep` | VNet `vnet-fap-agent-poc` (10.40.0.0/16) with six subnets: `snet-aca-infra` (10.40.0.0/24, delegated to `Microsoft.App/environments`, NSG `nsg-fap-aca-infra`, route table `rt-fap-aca-infra`); `snet-private-endpoints` (10.40.1.0/27, no delegation, private-endpoint network policies `Enabled`, NSG `nsg-fap-private-endpoints`); `snet-aca-sandbox` (10.40.2.0/26, delegated to `Microsoft.App/environments`, NSG `nsg-fap-aca-sandbox`, route table `rt-fap-aca-sandbox`); `AzureFirewallSubnet` (10.40.3.0/26) and `AzureFirewallManagementSubnet` (10.40.3.64/26), with no NSG and no route table (WI#16); `snet-build` (10.40.4.0/28, no delegation, no default outbound access, NSG `nsg-fap-build`, route table `rt-fap-build`; WI#27). The three route tables are declared here |
| `modules/containerAppsEnv.bicep` (gateway) | ACA environment `cae-fap-agent-poc` on `snet-aca-infra`: VNet-injected, `internal: true`, Consumption workload profile, no zone redundancy, mTLS between apps; diagnostic setting to Log Analytics. It will host the gateway app (WI#13); the templates allow at most one app with ingress, and only here |
| `modules/containerAppsEnv.bicep` (sandbox) | ACA environment `cae-fap-sandbox` on `snet-aca-sandbox`, with the same settings and the same diagnostic setting, sending to its own capped workspace `log-fap-sandbox-console` (WI#16). It hosts only the sandbox jobs (WI#13) and, until then, the probe job |
| `modules/gatewayDns.bicep` | Private DNS zone named after the gateway environment's default domain, a wildcard A record (`*`, TTL 3600) to the gateway environment's static IP, and a VNet link (no auto-registration), so sandbox jobs resolve the gateway app's name across environments. Since WI#16 also the DNS resolver policy's gateway entry: domain list `dnsdl-fap-gateway` (the default domain) and rule `allow-gateway` (priority 110) on the existing policy. Deployed after `acr.bicep` (`dependsOn`), whose zone links the same VNet, and after `dnsPolicy.bicep` |
| `modules/acr.bicep` | Two Premium registries, both with public network access disabled, no trusted-service bypass, export policy disabled and admin user disabled. The gateway registry `acrfapagentpoc<uniqueString>`: anonymous pull off, AcrPull for both pull identities, private endpoint `pe-<registry>` on 10.40.1.4 (login server) and 10.40.1.5 (data endpoint) (WI#17). The sandbox registry `acrfapsandbox<uniqueString>`: **anonymous pull on**, no AcrPull assignment, private endpoint on 10.40.1.6 and 10.40.1.7 (WI#24). AcrPush on each registry for `id-fap-push`, and for nothing else (WI#27). Both endpoints (group `registry`) sit in `snet-private-endpoints`, and their DNS zone groups write into the one private DNS zone `privatelink.azurecr.io`, linked to the VNet (no auto-registration). The sandbox endpoint is created after the gateway endpoint and its zone group (`dependsOn`), not in parallel: same subnet, same zone |
| `modules/logAnalytics.bicep` (three times) | Workspaces `log-fap-agent-poc` (the gateway environment's logs) and, since WI#16, `log-fap-sandbox-egress` (the bypass evidence: the firewall log and the DNS policy log) and `log-fap-sandbox-console` (the sandbox environment's console and system logs, which task code controls). Each: PerGB2018, 30-day retention, 1 GB/day cap, local (shared-key) auth disabled, and a log search alert `alert-<workspace>-daily-cap` on the documented daily-cap query (`_LogOperation`, `OverQuota`; every 5 minutes, severity 2, no action group) |
| `modules/firewall.bicep` | Azure Firewall Basic `afw-fap-agent-poc` (WI#16) with policy `afwp-fap-agent-poc` (Basic, threat intelligence in alert mode), three rule collection groups (below; `rcg-build` since WI#27), two Standard public IPs `pip-afw-fap-agent-poc` (data plane, on `AzureFirewallSubnet`) and `pip-afw-fap-agent-poc-mgmt` (management, on `AzureFirewallManagementSubnet`), the only public IPs in the PoC, and a diagnostic setting to `log-fap-sandbox-egress` (resource-specific tables `AZFWApplicationRule`, `AZFWNetworkRule`, `AZFWThreatIntel`) |
| `modules/dnsPolicy.bicep` | DNS resolver policy `dnspol-fap-agent-poc` (WI#16), domain lists `dnsdl-fap-allow` and `dnsdl-fap-block-all`, rules `allow-platform` (100) and `block-all` (65000), the VNet link, and a diagnostic setting to `log-fap-sandbox-egress` (category `DnsResponse` as the resource-specific table `DNSQueryLogs`, `Dedicated`: Microsoft's supported-logs page lists no other table for it; that the setting is accepted is a first-deploy check). Deployed after `acr.bicep` (VNet links) and before both environments |
| `modules/flowLogStorage.bicep` | Storage account `stfapflow<uniqueString>` for the raw flow logs (WI#16): Standard_LRS StorageV2, no shared key, network ACL deny except trusted Azure services, TLS 1.2, HTTPS only, no anonymous blob access, no cross-tenant replication |
| `modules/flowLogs.bicep` | VNet flow log `fl-fap-aca-sandbox` on `snet-aca-sandbox` (WI#16): enabled, JSON format version 2, 30-day retention, no traffic analytics, writing to the storage account above. Deployed into `NetworkWatcherRG` as a child of the existing `NetworkWatcher_swedencentral`, after the DNS policy and firewall modules so it does not race VNet operations. Version 2 is what Microsoft's template reference shows for a VNet target, but no page states the required value (its sample records show `flowLogVersion: 4`, the record schema), so the written records' version is a first-deploy check |
| `modules/probeJob.bicep` | The probe job `job-fap-egress-probe` in `cae-fap-sandbox` (WI#16): the only job definition. See *Probe job and observation plan* below |
| `modules/identities.bicep` | User-assigned identities `id-fap-sandbox-pull`, `id-fap-gateway` and (WI#27) `id-fap-push` |
| `modules/pushHost.bicep` | The push host (WI#27): VM `vm-fap-push` and its one NIC `nic-vm-fap-push` in `snet-build`, no public IP, `id-fap-push` attached and nothing else, first-boot cloud-init from `infra/push-host/cloud-init.yaml` as customData (fix round 1). See *Push host and image allowlist* below |

The region (`swedencentral`), the resource group name (`rg-fap-agent-poc`) and the tags
are set only in `infra/constants.bicep`, and every template imports them from there. So is
`globalLocation` (`global`), the location ARM requires for the private DNS zone and its
VNet link; no other resource may use it. The tags are one fixed set for every resource
(`workItem: WI-12`, the item that created the runtime), not a per-item tag: WI#17, WI#24,
WI#16 and WI#27 resources carry it unchanged, and the git history records which item added what.
`tests/test_infra.py::test_region_is_single_sourced` fails if any other template
hardcodes them or defaults a location. ACA also creates a platform-managed
infrastructure resource group per environment, `rg-fap-agent-poc-aca-infra` and
`rg-fap-agent-poc-aca-sandbox-infra`. Each belongs to its environment and is deleted with it.

**The one resource outside the PoC resource group (WI#16).** A subscription has one Network
Watcher per region, and `NetworkWatcher_swedencentral` already exists in the shared
`NetworkWatcherRG` (read-only `az network watcher list`, 2026-10-15). A flow log is a child of
its Network Watcher, so `flowLogs.bicep` deploys into that group. Its name and the Network
Watcher's come from `constants.bicep` (`networkWatcherResourceGroupName`, `networkWatcherName`).
The tree contract pins the exception exactly: only that module may target `NetworkWatcherRG`,
it declares nothing but the flow log (in the PoC region), and the flow log may not be deployed
anywhere else. The operator needs rights to create a flow log there, and teardown must delete
the flow log explicitly: `az group delete` on the PoC group does not remove it (see
*Deployment*).

**Egress (one NSG per subnet).** Every NSG ends in `DenyAllOutbound` and `DenyAllInbound`
(priority 4096), which override Azure's default `AllowVnetOutBound`, `AllowInternetOutBound`,
`AllowVnetInBound` and `AllowAzureLoadBalancerInBound`. The rules are written against subnet
prefixes or /32s, and no subnet inherits another's allowances. Task code runs in
`snet-aca-sandbox`, so its NSG is the one that bounds what a misbehaving agent can reach:

| Priority | Sandbox outbound rule (`nsg-fap-aca-sandbox`) | Destination | Why |
|---|---|---|---|
| 100 | `AllowSandboxIntraSubnetOutbound` | sandbox subnet, any port | ACA requires intra-subnet traffic |
| 110 | `AllowGatewayOutbound` | the gateway destination, TCP 443 | the gateway path (see *Static IP* below) |
| 150/151 | `AllowSandboxAcrRegistryEndpointOutbound`, `AllowSandboxAcrDataEndpointOutbound` | 10.40.1.6, 10.40.1.7 :443 | anonymous image pulls through the sandbox registry's private endpoint |
| 200 | `AllowSandboxAzureDnsOutbound` | `168.63.129.16:53` | ACA platform: Azure DNS. Documentary only: NSGs do not filter `168.63.129.16` (see below), so this does not confine DNS to port 53 |
| 210/211 | `AllowSandboxPlatformMcr*` | `MicrosoftContainerRegistry`, `AzureFrontDoor.FirstParty` :443 | ACA platform: system images |
| 4096 | `DenyAllOutbound` | `*` | default deny |

The sandbox NSG has **no** `AzureActiveDirectory`, `AzureMonitor`, `Internet` or
`AzureCloud` rule. Sandbox images are pulled anonymously from their own registry, so the
subnet needs no Entra egress for the pull. The two image-tag rules are load-bearing: the NSG
checks the real destination IP before any route hands the flow on, so they are pinned
exactly and never widened to `Internet`. Inbound, the sandbox NSG allows its own subnet
(100), `AzureLoadBalancer` probes (110) and nothing else.

**How WI#16 reconciles the image-tag rules with the firewall.** WI#16 leaves every NSG rule
as WI#24 built it, as the WI#19 record prescribes. With the route tables, the
`MicrosoftContainerRegistry` and `AzureFrontDoor.FirstParty` rules become the first of two
layers rather than an egress path of their own. A flow from the sandbox subnet to an address
in one of those tags passes the NSG, and the route table then hands it to the firewall, which
allows it only if its TLS SNI is one of the four `sandbox-platform` FQDNs; anything else
there is denied and logged (while the evidence workspace is under its cap). A flow to any
other address never reaches the firewall:
`DenyAllOutbound` drops it first. Removing the tag rules would therefore not send those flows
through the firewall; it would drop them, and the platform's own image pulls with them. The
gateway NSG's `AzureActiveDirectory` and `AzureMonitor` rules work the same way: those flows
now meet the `gateway-platform` collection, which allows the five Entra FQDNs and no Azure
Monitor FQDN.

| Priority | Gateway outbound rule (`nsg-fap-aca-infra`) | Destination | Why |
|---|---|---|---|
| 100 | `AllowIntraSubnetOutbound` | gateway subnet, any port | ACA environment-internal traffic |
| 150/151 | `AllowAcrRegistryEndpointOutbound`, `AllowAcrDataEndpointOutbound` | 10.40.1.4, 10.40.1.5 :443 | image pulls through the gateway registry's private endpoint (WI#17) |
| 200 | `AllowAzureDnsOutbound` | `168.63.129.16:53` | ACA platform: Azure DNS (also resolves `privatelink.azurecr.io`). Documentary only, as above |
| 210/211 | `AllowPlatformMcr*` | `MicrosoftContainerRegistry`, `AzureFrontDoor.FirstParty` :443 | ACA platform: system images |
| 220 | `AllowPlatformEntraIdOutbound` | `AzureActiveDirectory` :443 | managed-identity tokens |
| 230 | `AllowPlatformAzureMonitorOutbound` | `AzureMonitor` :443 | `azure-monitor` log destination |
| 4096 | `DenyAllOutbound` | `*` | default deny |

Inbound, the gateway NSG allows its own subnet (100), `AzureLoadBalancer` probes (110) and
`AllowSandboxToGatewayInbound` (140: from `snet-aca-sandbox` to the gateway destination,
TCP 443 only). The intra-subnet outbound rule was renamed from `AllowGatewayPathIntraSubnet`:
the gateway path no longer runs inside this subnet.

The private-endpoint NSG (`nsg-fap-private-endpoints`) is inbound-only:
`AllowAcrRegistryEndpointInbound`/`AllowAcrDataEndpointInbound` (120/121: `snet-aca-infra`
to 10.40.1.4/.5, TCP 443) and
`AllowSandboxAcrRegistryEndpointInbound`/`AllowSandboxAcrDataEndpointInbound` (130/131:
`snet-aca-sandbox` to 10.40.1.6/.7, TCP 443), and since WI#27
`AllowBuild{,Sandbox}Acr{Registry,Data}EndpointInbound` (140-143: `snet-build` to each of the
four addresses, TCP 443), then deny-all in both directions. Each ACA subnet therefore reaches
only its own registry's endpoint, from both sides; the push host reaches both. The 120/121
rules used to sit in the shared NSG; they moved here, where they apply. The private-endpoint
subnet has private-endpoint network policies `Enabled`, so its NSG applies to the endpoints.

The build NSG (`nsg-fap-build`, WI#27) has **no inbound rule** but `DenyAllInbound`: the
operator reaches the push host with `az vm run-command invoke`, which travels through the VM
agent and the host, never an inbound port (no SSH ingress, no Bastion).

| Priority | Build outbound rule (`nsg-fap-build`) | Destination | Why |
|---|---|---|---|
| 150-153 | `AllowBuildAcrRegistryEndpointOutbound`, `AllowBuildAcrDataEndpointOutbound`, `AllowBuildSandboxAcrRegistryEndpointOutbound`, `AllowBuildSandboxAcrDataEndpointOutbound` | 10.40.1.4, .5, .6, .7 :443 | pushes to both registries through their private endpoints |
| 200 | `AllowBuildAzureDnsOutbound` | `168.63.129.16:53` | Azure DNS. Documentary only, as above |
| 300 | `AllowBuildMcrOutbound` | `MicrosoftContainerRegistry` :443 | base images from MCR (the tag the ACA subnets use for it) |
| 301 | `AllowBuildMcrFrontDoorOutbound` | `AzureFrontDoor.FirstParty` :443 | MCR's front end (`mcr.microsoft.com` and `*.data.mcr.microsoft.com` resolved to it, 2026-10-18) |
| 302 | `AllowBuildPackagesOutbound` | `AzureFrontDoor.Frontend` :443 | `packages.microsoft.com` (Azure Linux packages; it resolved to 13.107.246.53 and 13.107.213.53, both in this tag only, 2026-10-18) |
| 303 | `AllowBuildPythonFilesOutbound` | `151.101.0.0/16` :443 | `files.pythonhosted.org` (Fastly; no service tag exists. It resolved to 151.101.{0,64,128,192}.223, and Fastly publishes the range, both 2026-10-18) |
| 4096 | `DenyAllOutbound` | `*` | default deny |

Until fix round 1 the four 300-303 rules were one `Internet` :443 rule (S-M3). The tags were
matched read-only (`az network list-service-tags`, swedencentral, change number 233). These
rules are the NSG half of the build egress only. An NSG cannot name FQDNs, so the FQDN rule is
the firewall's, and the route table (`0.0.0.0/0` to the firewall, BGP propagation off) means no
flow to a public address leaves `snet-build` except through it. The NSG checks the real
destination address before the route hands the flow on. So an allowed SNI sent to an address
outside these ranges (a server the build step's author controls) is dropped here, whatever the
firewall would do with it. The pinned Fastly range is the one PyPI's files resolve to today.
If PyPI moves to another Fastly range, builds fail closed until a reviewed re-pin. `snet-build`
also has no default outbound access (`defaultOutboundAccess: false`, S-L3), so the VM never
gets Azure's implicit public outbound address. Its only way out is the route to the firewall.

**Egress, second layer: routes, firewall and DNS resolver policy (WI#16).** Each ACA subnet
(and, since WI#27, `snet-build`) has its own route table, with gateway (BGP) route propagation off:

| Route table | Route | Prefix | Next hop |
|---|---|---|---|
| `rt-fap-aca-infra` | `default-to-firewall` | `0.0.0.0/0` | `VirtualAppliance` 10.40.3.4 (the firewall) |
| `rt-fap-aca-infra` | `registry-endpoint-direct`, `registry-data-endpoint-direct` | 10.40.1.4/32, 10.40.1.5/32 | `VnetLocal` |
| `rt-fap-aca-sandbox` | `default-to-firewall` | `0.0.0.0/0` | `VirtualAppliance` 10.40.3.4 (the firewall) |
| `rt-fap-aca-sandbox` | `registry-endpoint-direct`, `registry-data-endpoint-direct` | 10.40.1.6/32, 10.40.1.7/32 | `VnetLocal` |
| `rt-fap-build` | `default-to-firewall` | `0.0.0.0/0` | `VirtualAppliance` 10.40.3.4 (the firewall) |
| `rt-fap-build` | `registry-endpoint-direct`, `registry-data-endpoint-direct`, `sandbox-registry-endpoint-direct`, `sandbox-registry-data-endpoint-direct` | 10.40.1.4/32 to 10.40.1.7/32 | `VnetLocal` |

The /32 `VnetLocal` routes keep each subnet's image pulls on its own registry's private
endpoint. With private-endpoint network policies `Enabled`, a route wider than /32 that covers
an endpoint could override the endpoint's /32 system route and hairpin pulls through the
firewall (WI#17), so no route wider than /32 covers an endpoint except the default route,
which the /32s beat. Traffic to the gateway (10.40.0.x) keeps the VNet system route
(10.40.0.0/16 is more specific than 0.0.0.0/0), so it never passes the firewall.

The next hop 10.40.3.4 is main's `firewallPrivateIp`, `cidrHost(firewallSubnetPrefix, 3)`:
the first address Azure hands out in `AzureFirewallSubnet`. It is derived rather than read
from the firewall because the routes cannot depend on the firewall (the ACA subnets would need
the firewall before the firewall's own subnet exists). The firewall module's `privateIp`
output compares the firewall's actual address with it and calls `fail()` on a mismatch, so a
wrong next hop fails the deployment instead of deploying silently; main outputs the actual
address as `firewallPrivateIp`.

Firewall rule collection groups (policy `afwp-fap-agent-poc`; application rules only, no
network rules, no TLS inspection):

| Group (priority) | Collection (priority) | Action | Source | Protocol | Target FQDNs |
|---|---|---|---|---|---|
| `rcg-platform` (200) | `sandbox-platform` (100) | Allow | 10.40.2.0/26 (`snet-aca-sandbox`) | HTTPS 443 | `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.aks.azure.com`, `acs-mirror.azureedge.net` |
| `rcg-platform` (200) | `gateway-platform` (110) | Allow | 10.40.0.0/24 (`snet-aca-infra`) | HTTPS 443 | the four above, plus `login.microsoft.com`, `login.microsoftonline.com`, `*.login.microsoftonline.com`, `*.login.microsoft.com`, `*.identity.azure.net` |
| `rcg-build` (300) | `build-host` (100) | Allow | 10.40.4.0/28 (`snet-build`) | HTTPS 443 | `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.microsoft.com`, `files.pythonhosted.org` (WI#27; `pypi.org` removed in fix round 1) |
| `rcg-deny-all` (65000) | `deny-all` (65000) | Deny | `*` | HTTP 80, HTTPS 443 | `*` |

There is no `sandbox-entra` collection (S2: sandbox jobs have no identity) and no
`gateway-upstreams` collection (see the deviations below). `login.microsoftonline.com` is
written as the host of `environment().authentication.loginEndpoint`, because Bicep's linter
forbids the literal and nothing may silence it; the tree contract resolves that one pinned
expression to the name. The groups are created one at a time: platform, build, deny-all,
then the firewall after all three.

DNS resolver policy `dnspol-fap-agent-poc`, linked to the VNet:

| Priority | Rule | Action | Domain list |
|---|---|---|---|
| 100 | `allow-platform` | Allow | `dnsdl-fap-allow`: `mcr.microsoft.com.`, `packages.aks.azure.com.`, `acs-mirror.azureedge.net.`, `login.microsoftonline.com.`, `login.microsoft.com.`, `identity.azure.net.`, each registry's `<registry>.azurecr.io.` and `<registry>.swedencentral.data.azurecr.io.`, `privatelink.azurecr.io.`, and (WI#27) `packages.microsoft.com.`, `files.pythonhosted.org.` |
| 110 | `allow-gateway` | Allow | `dnsdl-fap-gateway`: the gateway environment's default domain (added by `gatewayDns.bicep` once that environment exists) |
| 65000 | `block-all` | Block | `dnsdl-fap-block-all`: `.` |

`.` is Block from the first deployment and never Alert, and the policy is linked before
either environment is created, so nothing in the VNet ever resolves outside the allowlist.
Every entry is an exact name, or a subtree that only we or Microsoft can create names in (the
parent rule); `privatelink.azurecr.io` is the one stated exception, safe because the
VNet-linked private zone of that name answers for its whole subtree (its link keeps the
default resolution policy, which the what-if contract checks). Not in the list yet, by design:
the exact `hcp` names and CNAME-target names the platform is seen to resolve (see *Probe job
and observation plan*). Microsoft's description of CNAME chasing [S10] ("a rule that applies
to malicious.contoso.com also applies to adatum.com if adatum.com maps to malicious.contoso.com")
leaves open whether a CNAME target matched only by `.` blocks a query for an allowed name;
the first deploy shows it (unverified).

What the second layer closes, and what stays open (updating the WI#24 residual that the MCR
and Front Door ranges and Azure DNS remained open channels from task code):

- **Configured in the templates (unproven until the WI#13 acceptance checks):** a flow to an
  address inside the `MicrosoftContainerRegistry` or `AzureFrontDoor.FirstParty` ranges now
  meets the firewall, which allows it only if its SNI is one of the four platform FQDNs, so
  a service there is no longer reachable under its own name; a flow that presents an allowed
  SNI to some other service in those ranges is the open SNI-mismatch case below. DNS
  recursion to arbitrary zones: configured to be blocked by `.`, unproven until the WI#13
  canary check shows the block happens before recursion. The gateway subnet's tenant-wide
  `AzureActiveDirectory` and `AzureMonitor` reach: narrowed to five Entra FQDNs, and no Azure
  Monitor FQDN.
- **Still open or unverified until the WI#13 acceptance checks:** domain fronting or an SNI
  mismatch under an allowed name (the firewall matches SNI only; Basic does not inspect TLS);
  whether blocking happens before recursion (the canary check); host-local endpoints (IMDS,
  wireserver; see the residuals); and the four content endpoints themselves, an accepted
  residual provided the fronting checks pass.

**Deviations from the WI#19 record and the WI#16 approach.**

- **No `gateway-upstreams` collection.** The record lists it as "empty today". An Azure
  Firewall rule collection with no rules may be rejected at deployment, and an empty Allow
  collection allows nothing, so the effect is the same without the deployment risk. The first
  upstream adds the collection under review (and, per the record, the gateway first moves to
  its own VNet).
- **Two separate capped workspaces, not one.** The record names "a separate capped
  workspace" for these logs. The sandbox environment's console and system logs get their own
  (`log-fap-sandbox-console`), apart from the bypass evidence (`log-fap-sandbox-egress`: the
  firewall and DNS logs), because task code controls its stdout: in one shared workspace, a
  burst of about 1 GB of console output would exhaust the cap and silently blind the evidence
  for the rest of the day. What remains: an attacker can still flood the evidence workspace,
  but only with DNS lookups or flows that reach the firewall, allowed or denied (the firewall's
  application-rule log records Allow matches too, and the DNS policy log may record allowed
  lookups as well), and each of those is itself recorded until the cap trips; console output
  can no longer reach it. A workspace has no fixed cost.
- **No explicit Deny rules for `AzurePlatformIMDS`/`AzurePlatformLKM` in this item.** See the
  residuals: they are a follow-up step of the observation (WI#32), not part of the first
  deploy.
- **The gateway default-domain entry is a separate rule** (`allow-gateway`, priority 110)
  added after the gateway environment exists, because the policy, with `.` Block, must be in
  force before either environment is created.
- **One flow log, on `snet-aca-sandbox` only**, as the approach says. Microsoft lists Azure
  Container Apps as incompatible with VNet flow logs (see the residuals), so no second flow log
  was added for the gateway subnet.

**Static IP (second deployment pass).** The gateway destination is main's
`gatewayDestinationPrefix`: `<gatewayStaticIp>/32` once the `gatewayStaticIp` parameter is
set, otherwise the whole gateway subnet (10.40.0.0/24). The parameter is empty by default,
because the gateway environment's static IP exists only after the first deployment. The
operator reads it from the `containerAppsEnvironmentStaticIp` output and deploys again with
`FAP_POC_GATEWAY_STATIC_IP=<ip> infra/deploy.sh --apply`, and keeps it set on every later run.
The address is checked twice:

- `infra/deploy.sh`, before any deployment call: a strict dotted quad (four octets 0-255, no
  leading zeros), inside the gateway subnet (read from `main.bicep`'s `infraSubnetPrefix`
  default, not repeated in the script). It then decides, read-only and always with
  `--subscription`, whether the gateway environment exists, from structured answers only,
  never from error text: `az group exists` must answer exactly `true` or `false`; if `true`,
  `az resource list --query "length([?name=='cae-fap-agent-poc'])"` must answer exactly `0`
  or `1`; only on `1` does `az resource show ... --query properties.staticIp` read the
  deployed static IP, which must itself be a valid address. Any other answer or a non-zero
  exit stops the script. A mismatch with the deployed static IP stops it, dry run or not.
  With the environment deployed and the variable unset, `--apply` refuses (it would widen
  both rules back to the whole subnet) and a dry run warns, then previews without the
  parameter. With the environment not deployed (no resource group, or no environment in
  it), the variable must be unset (the address cannot be known yet) and the run is a first
  pass.
- `main.bicep`: `gatewayDestinationPrefix` first requires the canonical form (the address
  must equal the network of its own /32, so no leading zeros, CIDR or other spellings), then
  compares the address's network under the gateway subnet's mask with that subnet's network
  (`parseCidr`). Either failure reaches ARM's `fail()` with its own message, so the
  deployment, and even a what-if, fails instead of producing a sandbox allow rule to, for
  example, a public address. Evidence: read-only what-ifs on 2026-10-15 showed 10.40.0.200
  accepted and 203.0.113.10 and 10.40.2.5 rejected with the guard's message (before the
  canonical check was added); `test_gateway_static_ip_guard_evaluates_offline` evaluates the
  current guard offline with `bicep snapshot` (in-subnet, empty, public, sandbox- and
  private-endpoint-subnet addresses, leading zeros, a CIDR); and the `azure`-marked test run
  with `FAP_POC_GATEWAY_STATIC_IP=10.40.0.200` exercises the non-empty branch live.

Until the /32 pass, the tree contract pins that the templates declare at most one container
app with ingress, and only in the gateway environment, so in the templates the interim
prefix reaches only the gateway; apps created outside the templates fall under the Azure
Policy residual. WI#13 gates task dispatch on the /32 pass read back, re-checked at every
dispatch (decision record below). Load-balancer address translation may mean the NSG sees a
node address rather than the static IP (unverified). WI#13's first call through the gateway
settles whether the /32 matches: with only the /32 on 443 allowed, a call that succeeds proves
the gateway NSG's inbound rule matches what it sees after DNAT. The flow log cannot be relied
on for this (it covers only the sandbox subnet, and its coverage of ACA traffic is itself
unverified; see the residuals). If it matches only at the source, the documented fallback
is TCP 443 and 31443 (the port ACA's internal load balancer forwards 443 to, as the NSG may
see it after DNAT) from `snet-aca-sandbox` to `snet-aca-infra` only: never `*` ports and
never the `VirtualNetwork` tag.

There is no `AzureContainerRegistry.<region>` rule and no `Storage.<region>` rule in any
NSG. Either would open every tenant's registries or storage accounts in the region to task
code. Both registries are Premium with public network access disabled and no trusted-service
bypass, so each one's only path is its private endpoint. Each endpoint serves both the login
server and the regional data endpoint (`<registry>.swedencentral.data.azurecr.io`), so image
layers come through it too, not from blob storage behind a public endpoint. The
`privatelink.azurecr.io` zone, linked to the VNet, resolves all four names to the endpoints'
private IPs. Both export policies are disabled, so no export pipeline can copy artifacts out.

Each endpoint has a static IP for each of its two members (`ipConfigurations`: member
`registry` and member `registry_data_swedencentral`). `main.bicep` derives all four from
`privateEndpointSubnetPrefix` in one place. Bicep's `cidrHost(prefix, i)` is 0-based over the
prefix's usable hosts (index 0 is .1), and Azure reserves .0 to .3 of every subnet, so indexes
3 and 4 are 10.40.1.4/.5 (gateway registry) and indexes 5 and 6 are 10.40.1.6/.7 (sandbox
registry). The live what-if resolves the gateway pair to .4/.5 and the sandbox pair to .6/.7.
The same values go to the NSG rules and the endpoints. The 443 rules target exactly these
addresses, not the whole /27, so a private endpoint that someone creates in that subnet
outside the template, to any target in any tenant, is not reachable from task code.

The environments have no public endpoint.
`tests/test_infra.py` pins each NSG's exact rule set, including each rule's priority,
protocol, source and destination ports and prefixes, in both directions, and which NSG each
subnet carries. Adding, removing, widening, narrowing or renaming any rule fails the tests,
and so does a rule declared as a separate child `securityRules` resource. Independently of
the exact rule set, no Allow rule of the sandbox NSG may name `Internet`, `AzureCloud`,
`AzureActiveDirectory`, `AzureMonitor`, `AzureContainerRegistry`, `Storage` (or a regional
form of any of these), `*` or `0.0.0.0/0`.

**No stored credentials.** The templates have no secure parameters, no `list*()` calls,
and no keys or connection strings in any output. The one key-shaped value is the push host's
SSH *public* key (WI#27): a main parameter without a default (`pushHostSshPublicKey`), passed
at deploy time, so no key material is in the repository. The credential contract exempts
exactly that parameter, its pass-through and the VM's one `publicKeys` entry, and the VM's
`disablePasswordAuthentication: true`; anything else key- or password-shaped still fails. The
push host's customData (its cloud-init, fix round 1) is not a credential and must never hold
one: it is readable by anyone who can read the VM model. The contract pins its exact bytes and
scans its decoded text for credential-shaped values. The admin user is off on both registries,
so gateway images are pulled with managed identity and AcrPull, and sandbox images
anonymously (no credential at all). Logs reach the workspace through a
diagnostic setting (destination `azure-monitor`), which avoids the `log-analytics`
destination and its workspace shared key, so the workspace can keep local auth disabled.

**Deployment is operator-executed.** Agents and tests never deploy. Only the operator
runs `infra/deploy.sh`. With no arguments it is a dry run: `bicep build` plus a
subscription-scope `az deployment sub what-if`, which is read-only and creates nothing.
`infra/deploy.sh --apply` runs `az deployment sub create --confirm-with-what-if`, which
asks for an interactive y/N before anything is created. A declined prompt also exits 0, so
the script then reads the deployment record back (`az deployment sub list`, read-only) and
reports "deployed" only for exactly one `Succeeded` record; with no record it says the prompt
was declined and nothing was created. Every call passes `--subscription
development-platfrom-st` (override with `FAP_POC_SUBSCRIPTION`). The script
never runs `az account set`. Since WI#16 the operator also needs rights to create a flow log
under the Network Watcher in `NetworkWatcherRG`. Since WI#27 the script also needs
`FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY` (a one-line OpenSSH `ssh-ed25519` or `ssh-rsa` public key,
checked before any az call and passed as `pushHostSshPublicKey` to what-if and create in the
one `--parameters` list), and it reads the subscription feature
`Microsoft.Compute/EncryptionAtHost` read-only (`az feature show`): `--apply` stops unless it
is exactly `Registered`, a dry run warns (see *Push host and image allowlist*). Once the push
host exists (fix round 1, R9), the script reads its deployed SSH public key read-only (`az
resource list`, then `az resource show`, decided from an exact 0/1 count like the environment
lookup). It compares type and body with `FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY`, ignoring the
comment. Azure does not change a VM's SSH keys in place, so on a mismatch `--apply` stops
before any deployment call and a dry run warns. Neither key is ever printed. Teardown (also deletes the ACA-managed
infrastructure RGs; the flow log lives outside the PoC group, so it is deleted explicitly):

```
az group delete -n rg-fap-agent-poc --subscription development-platfrom-st
az network watcher flow-log delete --location swedencentral --name fl-fap-aca-sandbox \
  --subscription development-platfrom-st
```

**A failed deployment keeps billing.** ARM does not roll back what a failed deployment
created, so a first deploy that fails (for example on a name the DNS allowlist does not
carry yet) can leave Azure Firewall Basic running at about USD 290 a month. After a failed
or aborted `--apply` (including a Ctrl-C or a run without a terminal), or a read-back that
does not show `Succeeded`, `deploy.sh` exits non-zero, says the deployment may have created
resources, and prints both teardown commands. The runbook is: fix the cause and deploy
again the same day, or tear down with the two commands above; do not leave a failed
deployment standing.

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
  top-level keys each resource may carry equal an explicit allowlist. So a third public IP,
  a NAT gateway, a third route table, a peering, a child subnet or route, a fourth NSG, a
  container app, a second job, or a registry token, scope map, cache rule or credential set
  fails, and so do a newer API version, a `condition` that could switch a resource off, and a
  `kind` (except `StorageV2` on the one storage account), `zones` or `identity` key (except
  the push host VM's `identity`, WI#27).
  Both registries use API version 2025-04-01, the first GA version with
  `anonymousPullEnabled`. Verified: Bicep 0.38.5's `RegistryProperties` type for it lists
  exactly the previous 2023-07-01 properties plus `anonymousPullEnabled`; other parts of the
  schema, child types and service-side defaults were not compared;
- every module deployment carries its template inline (no `templateLink`, and since AB#36 no
  `parametersLink`, either key in any case), evaluates its
  expressions in its own (inner) scope, and deploys in `Incremental` mode, so nothing is
  deployed that the tree check did not see;
- NSG rules exist only inline in the four NSGs, each pinned exactly (above). The values the
  rule expressions depend on are pinned too: the subnet prefixes, which are main's
  `infraSubnetPrefix`, `privateEndpointSubnetPrefix`, `sandboxSubnetPrefix` and (WI#27)
  `buildSubnetPrefix` parameters with their pinned defaults; the four endpoint IPs, which are main's variables pinned to
  `cidrHost` of the private-endpoint prefix, host indexes 3 to 6; and the gateway
  destination, main's one derivation from `gatewayStaticIp` (a /32 of it, else the gateway
  subnet), all passed unchanged to the network module. The VNet has exactly six subnets,
  `snet-aca-infra`, `snet-private-endpoints`, `snet-aca-sandbox`, `AzureFirewallSubnet`,
  `AzureFirewallManagementSubnet`, `snet-build` (names resolved from what `main.bicep` passes,
  order pinned), all but the firewall's each bound to its own NSG. `snet-build` carries exactly
  its prefix, its NSG, its route table and `defaultOutboundAccess: false` (no delegation). The two ACA subnets' properties are
  pinned, so each carries exactly its own route table, neither can attach a NAT gateway by
  id, and both stay delegated to `Microsoft.App/environments`. The firewall subnets carry
  exactly their prefix: no NSG, no route table. The private-endpoint subnet is pinned to
  exactly its prefix, its NSG and private-endpoint network policies `Enabled`, with no
  delegation. The VNet's address space and keys are pinned, so it cannot set custom DNS
  servers;
- every role assignment is AcrPull, scoped to the gateway registry (never the sandbox
  registry), for exactly the two pull identities, or (WI#27) AcrPush, one on each registry,
  for exactly `id-fap-push`. The identity lookups are pinned to the PoC resource group, so
  they cannot resolve a same-named identity in another group;
- the push host (WI#27): one VM and its one NIC, alone in their module, exactly the pinned
  properties (no public IP, key-only login from main's default-less parameter, Trusted
  Launch, encryption at host, the OS image pinned by version, and since fix round 1 the
  first-boot cloud-init as customData, its exact bytes pinned by sha256 and its load-bearing
  lines checked first), the NIC wired to `snet-build` by name, created after the firewall,
  DNS policy and identities modules and (fix round 1) the flow log; and every container image
  reference in the tree a registry@sha256 digest on `catalogue/images.json`. In ACA resources,
  since fix round 3, an allowlist by construction replaces the round-1/2 scan: ASCII keys
  (since AB#36, identifiers), unique after case-folding and never an expression; every ARM expression at a pinned
  (type, path), followed fail-closed; every `image` value a listed literal digest; and, kept
  from rounds 1 and 2, every image-shaped literal an image reference whatever its key (see
  *Push host and image allowlist*);
- exactly two environments, `cae-fap-agent-poc` and `cae-fap-sandbox`, each with exactly the
  expected properties: internal, injected into its pinned subnet, mTLS between apps on, no
  zone redundancy, the Consumption workload profile only, app logs sent with the
  `azure-monitor` destination (no workspace shared key), and its own platform resource
  group (`rg-fap-agent-poc-aca-infra`, `rg-fap-agent-poc-aca-sandbox-infra`). Each subnet
  must be wired from the network module's output for the subnet of that name
  (`snet-aca-infra`, `snet-aca-sandbox`), selected by name rather than by position, not
  from a literal id, another output or another subnet;
- at most one container app with ingress, in the gateway environment, and none in any
  other environment (today there is none; WI#13 adds the gateway);
- the gateway environment's private DNS: exactly one zone besides `privatelink.azurecr.io`,
  named from the gateway environment module's default-domain output (not the sandbox
  environment's), holding exactly one wildcard A record (TTL 3600) to the gateway
  environment's static-IP output and one VNet link to the PoC VNet without
  auto-registration. Its module declares nothing else;
- exactly four diagnostic settings, each on its pinned resource and sending to its pinned
  workspace only: the gateway environment to `log-fap-agent-poc`, the sandbox environment to
  `log-fap-sandbox-console`, the firewall and the DNS policy to `log-fap-sandbox-egress` (WI#16).
  The environments send exactly `ContainerAppConsoleLogs` and `ContainerAppSystemLogs`, the
  firewall exactly `AZFWApplicationRule`, `AZFWNetworkRule` and `AZFWThreatIntel`, the DNS
  policy exactly `DnsResponse`, the last two as resource-specific (`Dedicated`) tables, all
  enabled, and no storage
  account, event hub, partner or other sink;
- exactly two registries, told apart by the `acr.bicep` parameter that names them (the
  gateway registry's `name`, the sandbox registry's `sandboxName`, each with its pinned
  name from main). Both are Premium and have exactly these properties: admin user off,
  `publicNetworkAccess` `Disabled`, `networkRuleBypassOptions` `None`,
  `dataEndpointEnabled` false, zone redundancy `Disabled` and exactly the policy
  `exportPolicy` `disabled`. `anonymousPullEnabled` is explicitly `false` on the gateway
  registry and `true` on the sandbox registry. Anything else fails, for example a network
  rule set or another policy;
- the registries' private link: exactly one private endpoint per registry, declared with
  the registries, whose one connection targets exactly that registry with group `registry`
  (no manual connection). Both subnets are wired from the network module's output for
  `snet-private-endpoints`, selected by name. Each endpoint's `ipConfigurations` are exactly
  its two members (`registry`, `registry_data_<location>`) on main's two endpoint IPs for
  that registry, passed unchanged (the same values the NSG rules use). Exactly one
  `privatelink.azurecr.io` zone, with one VNet link to exactly the PoC VNet (wired from the
  network module's VNet id output) and auto-registration off. Each endpoint's DNS zone
  group writes into exactly that zone. The sandbox endpoint `dependsOn` the gateway endpoint
  and its zone group, and the gateway DNS module `dependsOn` the registries' module;
- exactly the three workspaces, each with local (shared-key) auth off, the `PerGB2018` SKU, a
  retention of at least 30 days, and no other property, so `publicNetworkAccessForIngestion`/
  `Query` stay unset; each module declares the workspace and its cap alert only, and the
  alert's properties are pinned exactly (enabled, scoped to its own workspace, the documented
  query);
- the route tables (WI#16): exactly `rt-fap-aca-infra` and `rt-fap-aca-sandbox`, declared with
  the VNet, BGP route propagation off, and exactly their three routes each (the default route
  to main's `firewallPrivateIp`, `cidrHost(firewallSubnetPrefix, 3)`, passed unchanged, and
  the /32 `VnetLocal` routes to that subnet's own registry endpoint IPs);
- the firewall (WI#16): one Basic firewall, declared in one module with its policy, two rule
  collection groups, two public IPs and its diagnostic setting, and nothing else. The public
  IPs are the only ones in the tree and each is attached to the firewall, the data plane on
  `AzureFirewallSubnet` and management on `AzureFirewallManagementSubnet` (wired by name).
  The policy is exactly Basic with threat intelligence in alert mode. The rules are resolved
  (variables, `format`, `concat`, and the one pinned `environment()` expression for the Entra
  login host) and compared with the pinned table exactly; ahead of that, no Allow rule may
  target `*` or a wildcard over a zone others can create names in. Only application rules in
  filter collections; the deny-all group after the platform group and the firewall after
  both; and the module's `privateIp` output is the pinned `fail()` guard;
- the DNS resolver policy (WI#16): one policy, declared in one module with its lists, two
  rules, its VNet link and diagnostic setting, plus the gateway module's list and rule on the
  existing reference to it (wired from the policy module's name output). Ahead of the exact
  rule set: every rule enabled, none Alert, and `.` Block at the lowest priority. Ahead of the
  exact allowlist: the parent rule (no entry is a zone others can create names in, or a parent
  of one, except `privatelink.azurecr.io`). The registry names in the allowlist are the ones
  main passes to the registries' module. One VNet link, to the PoC VNet, created after the
  rules; the module after the registries' module; both environments after the DNS policy
  module and the firewall module;
- the flow log (WI#16): one flow log, the only resource of its module, a child of the
  existing `NetworkWatcher_<region>`, on `snet-aca-sandbox` (wired by name), writing to the
  one storage account (wired from its module's output), with exactly the pinned properties
  (enabled, JSON v2, 30-day retention, no traffic analytics), and created after the DNS
  policy and firewall modules. The storage account's kind, SKU and properties are pinned
  exactly;
- the probe job (WI#16): exactly one job definition, alone in its module, in the sandbox
  environment (wired from that module's id output), no identity, its image pinned by digest
  to exactly `PROBE_IMAGE`, exactly the pinned properties, and created after the gateway DNS
  module;
- the only identities are the three user-assigned managed identities, declared in one
  module that declares nothing else (no federated credential); no resource carries an
  `identity` block except the push host VM (exactly `id-fap-push`), and no ACA resource
  references a user-assigned identity;
- no `list*()` call, secure parameter or output, or credential-named output anywhere in
  the tree. No key anywhere in it is credential-shaped (it must not contain `key`,
  `secret`, `password`, `token`, `credential`, `certificate`, `connectionString`, `sas`,
  `customerId`, `instrumentation` and so on), and no value is. The exceptions are the
  flow-log storage account's `allowSharedKeyAccess` when it is exactly `false` (shared-key
  access off), and (WI#27) the push host's SSH public-key parameter, its pass-through, the
  VM's one pinned `publicKeys` entry and `disablePasswordAuthentication` when exactly `true`;
  set to anything else, they are flagged. Credential-shaped values
  are connection strings (`InstrumentationKey=`, `AccountKey=`, `SharedAccessKey`,
  `SharedAccessSignature=`, `AccessKey=`, `Password=`, `Pwd=`, `client_secret=`), SAS
  tokens and Functions keys in URLs (`?sig=`/`&sig=`, `?code=`/`&code=`), PEM blocks,
  bearer tokens and JWTs. No key or value in today's tree matches. Main's output names
  are pinned exactly, so a new output (a new disclosure surface) fails;
- the one resource group, every module deployed into it, no deeper nesting, and every
  resource with a location in the PoC region, taken from `constants.bicep`. Two exceptions,
  each pinned exactly: private DNS zones and their VNet links must be `global`
  (`globalLocation` from `constants.bicep`; any other resource with `global` fails, and so
  does a DNS zone placed in a region), and the flow-log module, the only one that may (and
  must) target `NetworkWatcherRG`, declares nothing but the flow log.

Four source checks read the Bicep sources that `main.bicep` reaches through `module` and
`import`, wherever they live (a module outside `infra/` included), plus every `.bicep`
file in `infra/`:

- no `#disable-next-line` or `#disable-diagnostics` directive, and no `bicepconfig.json`
  in any directory Bicep searches for one, so no warning can be silenced;
- the region guard: placement literals appear only in `constants.bicep`;
- the stored-credentials scan: no `list*()` call, secure parameter or credential-shaped
  property in the source (the exceptions are the exact texts `allowSharedKeyAccess: false`
  and, WI#27, `disablePasswordAuthentication: true`);
- the image-literal scan (WI#27 fix round 1): every `image:` literal (or the literal of the
  same-file variable it names), every literal naming an `@sha256:` digest and every literal
  that starts with a registry-shaped reference is an allowlisted registry digest. It also
  covers Bicep files that `main.bicep` does not deploy, so a tag cannot wait in an unreferenced
  module.

`test_tree_contract_rejects_mutation` proves each of these checks bites: it compiles
mutated scratch copies of `infra/` and expects the intended check to fail with the
intended message. Examples are a child Internet-egress rule, an Owner assignment in
another module, a third AcrPull identity, a public IP, mTLS off, or an extra storage sink
on the diagnostic setting. Every mutation must still compile, with exactly the warnings
recorded for it, so the check (not Bicep) is what rejects it. Decoy cases copy a module,
weaken the copy and point `main.bicep` at it. The original module file is left unchanged,
so a check that read it on its own would still pass. Decoys cover:

- the registries: on the gateway registry, admin user on, SKU changed, `publicNetworkAccess`
  `Enabled`, trusted-service bypass `AzureServices`, export policy `enabled`, a network rule
  set, dedicated data endpoints, anonymous pull on, identity lookup in another resource
  group, the registry or its private endpoint moved to `global`; on the sandbox registry,
  admin user on, `publicNetworkAccess` `Enabled`, trusted-service bypass `AzureServices`,
  export policy `enabled`. Non-decoy edits add a scope map, or a token with a push scope
  map, to the sandbox registry, and scope AcrPull to the sandbox registry;
- the private link: the endpoint pointed at another registry, another group id, a manual
  connection, its `ipConfigurations` removed, a third IP configuration, a changed member
  name, the DNS zone renamed, placed in a region, or with auto-registration on, and
  the zone group pointed at another zone; the sandbox endpoint pointed at the gateway
  registry, or its zone group at another zone;
- the workspace: local auth on, SKU changed, short retention, public query access,
  another region, a `listKeys()` output, a connection-string value;
- the environments: zone-redundant, a dedicated workload profile, the `log-analytics`
  destination, a custom domain, a `customerId` or `daprAIInstrumentationKey` property, a
  system-assigned identity, a newer API version, the diagnostic setting behind
  `if (false)`; and, with only the sandbox environment's module repointed, external, mTLS
  off or console logs off. The environment module is deployed twice, so a decoy names the
  module it repoints (by default every reference to the module file);
- ingress: a second app with ingress in the gateway environment, an app with ingress in the
  sandbox environment;
- the gateway DNS: auto-registration on, a second record, a literal record IP, a record
  that is not the wildcard;
- a federated credential on an identity;
- the network: the `AzureContainerRegistry.SwedenCentral` rule re-added, a
  `Storage.SwedenCentral` rule added, a 443 rule widened to any port, the whole VNet or
  back to the whole private-endpoint subnet, a rule to an extra endpoint IP, the inbound
  443 rule opened to any source, a sixth subnet, the private-endpoint
  subnet's network policies `Disabled` or its NSG detached; on the sandbox NSG, an
  `Internet`, `AzureCloud.SwedenCentral`, `AzureActiveDirectory` or `AzureMonitor` rule, a
  rule to the gateway registry's endpoint, the gateway rule widened to the VNet or to any
  port, DNS on any port; the gateway NSG reaching the sandbox registry's endpoint or
  accepting the whole VNet on 443; an outbound Allow on the private-endpoint NSG; the
  private-endpoint or gateway NSG on the sandbox subnet, the private-endpoint NSG on the
  gateway subnet; the sandbox subnet not delegated; the sandbox endpoint created in parallel
  with the gateway endpoint (its `dependsOn` removed).

WI#16 adds cases for each new check:

- the firewall: a wildcard over a customer-nameable zone (`*.azurefd.net`), an extra
  application rule, the gateway rule's source switched to the sandbox subnet (sandbox Entra
  egress), the deny-all group removed or switched to Allow, a network rule, the Standard tier,
  threat intelligence off, the management IP configuration on a foreign public IP (one of the
  two left unattached), a public IP elsewhere (a third one in the network module), the
  private-IP guard removed, the firewall on the sandbox subnet, a literal next hop passed to
  it;
- the routes and subnets: a registry-endpoint route removed, a route widened over the
  registry endpoints (the private-endpoint subnet to the firewall), the default route removed
  or sent to `Internet`, route propagation on, the next hop derived from another host index or
  passed as a literal, the sandbox route table detached or swapped for the gateway's, an NSG
  on `AzureFirewallSubnet`, a route table on `AzureFirewallManagementSubnet`, a changed
  firewall subnet default;
- the DNS policy: unlinked, linked to a foreign VNet, `.` set to Alert or Allow, the block
  rule disabled, a parent entry (`azurecr.io.`), a wildcard entry, an extra name, the link
  created before the rules, the gateway rule set to Alert, the gateway entry a literal name,
  a literal registry name, the module in parallel with the registries' module, an environment
  created before the DNS policy or the firewall;
- the flow log and storage: on the gateway subnet, a literal storage id, disabled, traffic
  analytics on, short retention, the storage ACL set to Allow, TLS 1.0, shared-key access on
  (both the compiled and the source credential checks), the flow log in the PoC group, another
  module in `NetworkWatcherRG`;
- the probe job: an identity, a tag instead of a digest, another digest, a registry
  credential, a second job, the job in the gateway environment, the job created before the
  gateway DNS module;
- the workspaces and diagnostics: a cap alert disabled or scoped to another workspace, the
  sandbox environment's logs sent back to the evidence workspace or to the gateway workspace,
  the firewall's logs sent to the gateway workspace, the firewall or DNS log in the shared
  `AzureDiagnostics` table, the DNS log category off; the flow log created before the DNS
  policy or the firewall.

Wiring cases change `main.bicep`: a foreign subnet id literal, a second subnet output wired
instead, the environment on the private-endpoint subnet, the private endpoint in the ACA
subnet or a foreign subnet, the DNS zone linked to a foreign VNet or to the NSG id output,
an endpoint IP derived from the ACA prefix (outside the private-endpoint subnet), a literal
endpoint IP passed to the registry module, a shared platform resource group, a subnet prefix
that is not main's parameter, a changed prefix default (the three original subnets and the
firewall subnet), a module in another resource group. WI#24 adds: each environment on the other's subnet, the sandbox
environment sharing the gateway's platform resource group, the gateway destination widened
to a /24 of the static IP, ignoring the static IP, the subnet guard removed or checked
against the VNet range instead of the gateway subnet, or a literal passed to the network
module, the gateway DNS module deployed in parallel with the registries' module, the sandbox
endpoint IP equal to the gateway's, and the gateway DNS zone or record wired from the
sandbox environment, the record from the environment id, or the zone linked to a foreign
VNet. Edits of the scratch `infra/` that are not decoys remove the private endpoint (with
its zone group) or the DNS zone's VNet link, swap the two subnets' order or their names, or
swap the endpoint's two IPs. Source cases cover a `#disable-next-line` directive, a
`bicepconfig.json` that silences a warning, and modules placed outside `infra/`. Bicep only
ever emits an inline template, inner scope and `Incremental` mode for a local module, so
`templateLink`, `parametersLink`, outer scope and `Complete` mode are synthetic edits of the
compiled tree.
The coverage test derives from these tables that every check has a case, and that only the
inline-deployment check rests on synthetic edits alone.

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
--confirm-with-what-if` for the same deployment, then the read-only `deployment sub list`
read-back of that deployment's state in the same subscription (WI#16): `Succeeded` prints
"deployed", no record (a declined prompt) says nothing was created, and a failed create, any
other state, two records or a failed read-back exit 1 and print both teardown commands, the
flow log's included. The stub also answers the read-only gateway-environment lookup
(`group exists`, `resource list`, `resource show`), and those are
the only `group`/`resource` calls allowed, always with `--subscription`. Without
`FAP_POC_GATEWAY_STATIC_IP`, with no resource group or with the group but no environment, the
run is a first pass with no parameters; with a matching value, both calls get the same
`--parameters gatewayStaticIp=<ip>`. Stopped before any deployment call: a
`ParentResourceNotFound` error, errors that merely mention a not-found token, a `group
exists` answer other than exactly `true`/`false`, a count other than exactly `0`/`1` (`2`,
`[]`, empty, `01`), and a deployed environment reporting an empty or `None` static IP.
Refused before any `az` call: a CIDR, an octet of 999 or 256, leading zeros, three octets,
trailing whitespace, a public address, a sandbox-subnet or private-endpoint-subnet address.
Refused before any deployment call: a value that differs from the deployed static IP, a
value set while the environment does not exist, `--apply` with the environment deployed and
the variable unset (a dry run then warns), and a failed lookup. `--help` shows the
variable. The script's output must carry the
stub's canned answers, so a stub that silently stops answering fails the test. No real
`az` is involved.

The what-if contract is accepted both before the first deploy (every change is `Create`) and
on an already-deployed resource group (`NoChange`/`Modify`, plus `Ignore` for resources that
are not in the template). Every change must fall inside `rg-fap-agent-poc`. A `Delete` change
fails, and so does a created or managed resource type outside the allowlist. An
`Unsupported` change fails with one exception. Before the first deploy, what-if cannot name
the gateway DNS zone, its record or its link, because their names come from the gateway
environment's default domain, which does not exist yet. The live what-if reports exactly
those three as `Unsupported` (reason `aka.ms/WhatIfUnidentifiableResource`; the resource id
is the unevaluated `[resourceId('<subscription>', 'rg-fap-agent-poc', '<type>',
reference(...cae-fap-agent-poc...).defaultDomain, ...)]`). That answer is accepted only when
all three appear, each matches that reason and that module path, its id's first three
arguments are this subscription, this resource group and exactly the named resource's type,
its name comes from the gateway environment's default domain (not the sandbox one), a
payload type (when present) is that resource's type, and the gateway environment itself is
`Create`. Negative cases cover an id in another resource group, an id of another type, a
payload of another type, an id named from the sandbox environment, a reason from another
module, and an `Unsupported` entry once the environment exists. On a deployed resource group
they must resolve, and the zone name and record IP are compared with the gateway
environment's read-back `defaultDomain` and `staticIp` (the record must also lie inside the
gateway subnet). Until the first deploy the tree contract is the only check on that module.
With the second pass, the contract takes the static IP and requires both gateway rules on
its /32 (inside the gateway subnet) and, once deployed, the record on that address. The
`azure`-marked test passes `FAP_POC_GATEWAY_STATIC_IP` through when it is set. The NSG
contract, the diagnostic setting, the AcrPull assignments (on the gateway registry), both
environments (internal, mTLS, zone redundancy, workload profile, logs destination, each
one's subnet equal to the VNet's subnet of its pinned name, its platform resource group),
both registries' SKU name and admin user, each workspace's SKU name, and the absence of
`identity` blocks are re-checked against the resolved values. So are the subnets
(selected by name, since a read-back need not keep the declared order; their prefixes, each
NSG-bound subnet's own NSG, the ACA subnets' delegation and route table, the firewall subnets
carrying nothing else, the private-endpoint subnet's network policies),
each NSG's rule set, the endpoint IPs (the pinned 10.40.1.4 to 10.40.1.7, inside the
private-endpoint prefix, and the NSG rules' destinations), each registry's public network
access, trusted-service bypass, export policy, anonymous pull and every other pinned
property, and the private link (one endpoint per registry with its one connection to exactly
that registry with group `registry`, in the private-endpoint subnet, with exactly its two
members on its IPs; the `privatelink.azurecr.io` zone linked to the PoC VNet without
auto-registration; each zone group writing into that zone). Only private DNS zones and their
links may be `global`. Negative cases cover each of these, including a re-added
`AzureContainerRegistry` or added `Storage` rule, every sandbox-NSG and sandbox-registry
case above, and the `Unsupported` exception used outside its exact shape. SKUs are compared
by name only, because a deployed read-back carries extra fields such as `lastSkuUpdate`. The
live what-if payload does not include the workspace's `features`, so it cannot show
`disableLocalAuth`. The what-if check tests that setting only when the payload includes it.
Until then the tree check is the only evidence for it, and live evidence comes after
deployment (WI#16/WI#17). These positive and negative cases run without a login against a
synthetic what-if payload. The `azure`-marked test applies the same contract to the live
read-only subscription what-if.

WI#16 widens the what-if contract. The one change allowed outside `rg-fap-agent-poc` is the
flow log (`NetworkWatcherRG/.../NetworkWatcher_swedencentral/flowLogs/fl-fap-aca-sandbox`),
and `Ignore` entries may sit in `NetworkWatcherRG` (the live what-if lists the group and both
of its Network Watchers as `Ignore`); any other change there fails. The resolved checks mirror
the tree checks: six subnets (the firewall's bare, the ACA subnets and `snet-build` bound to
their route tables); the routes with their resolved values, and no route wider than /32 covering a
registry endpoint except the default route; the firewall's SKU, policy and subnets, exactly
two public IPs, both attached to it, the rules exactly and, once read back, its private IP
equal to 10.40.3.4; the DNS rules, `.` Block, the allowlist (with the registries' real names)
under the parent rule, the gateway entry (before the first deploy what-if's unevaluated
reference to the gateway environment's default domain, afterwards that domain) and the link
to the PoC VNet; the `privatelink.azurecr.io` link and, once deployed, the gateway DNS zone's
link without internet fallback (and the gateway environment reporting its default domain); the flow log
and the storage account's pins; the probe job's environment, image and trigger, and no
secrets, registries or volumes; the three workspaces and their cap alerts; each diagnostic
setting's workspace, categories and destination type. Negative cases cover each, in both
states. Evidence: the live read-only what-ifs on 2026-10-16 (the first WI#16 run, and again in
its review fix round) succeed, with every PoC resource
`Create`, the three gateway DNS resources as the expected `Unsupported` entries, the flow
log `Create` in `NetworkWatcherRG`, and that group and its two Network Watchers `Ignore`. The
`azure`-marked test accepts it, with and without `FAP_POC_GATEWAY_STATIC_IP=10.40.0.200`.

WI#27 adds to the what-if contract: the push host (its NIC in `snet-build` with no public IP,
the pinned size, image version, security profile and key-only login, exactly `id-fap-push`
attached; what-if masks the SSH key's path and data), `snet-build` undelegated and bound to its
NSG and route table, the AcrPull/AcrPush split by principal (AcrPush for the push identity
only, on exactly the two registries), and every `image` field and `@sha256:` reference in the
resolved payloads checked against `catalogue/images.json`. Fix round 1 adds: `snet-build`'s
`defaultOutboundAccess` exactly `false`, the push host's customData present (what-if masks it
as `*******`; a payload that shows it must carry the pinned bytes), and the image-shaped scan
of ACA payloads under any key. Fix round 2 makes that scan match hosts case-insensitively and
reject an expression-valued key in the payloads too. The azure-marked test passes the
placeholder key `PLACEHOLDER_SSH_PUBLIC_KEY` (an all-zero Ed25519 key: no private key exists
for it). Evidence: the live read-only what-ifs on 2026-10-17 succeed with and without
`FAP_POC_GATEWAY_STATIC_IP=10.40.0.200`: every PoC resource `Create` (now including the VM, the
NIC, `id-fap-push`, its two AcrPush assignments, `nsg-fap-build`, `rt-fap-build` and `rcg-build`),
the same three expected `Unsupported` gateway DNS entries, and the same `Ignore` entries.
Fix round 1 re-ran both on 2026-10-18 with the same result, and so did fix round 2 (the
`deploy.sh` dry run with a throwaway public key: 56 to create, 3 unsupported, 3 to ignore). In
the payload, `snet-build` shows `defaultOutboundAccess: false` and the VM's customData is
masked.

The already-deployed state is **simulated**: nothing has been deployed, so the live
what-if only ever returns the first-deploy answer, and the deployed variant is derived
from it (relabelled changes, resolved principal ids, read-back defaults). It stays
simulated until an operator runs a real what-if after `deploy.sh --apply`.

**Residual risks and requirements for WI#13.**

- **Gateway-only egress on ACA: built in the templates (WI#16), not yet shown on a
  deployment.** The NSGs alone did not give it: `MicrosoftContainerRegistry`,
  `AzureFrontDoor.FirstParty` and Azure DNS stayed reachable from task code. WI#16 adds the
  second layer (the routes, the firewall and the DNS resolver policy above), configured to
  close services reached by their own name inside those ranges and DNS recursion to arbitrary
  zones; both are unproven until the WI#13 acceptance checks (the fronting and canary checks).
  What stays open or unverified: domain fronting and SNI tricks under an allowed name, whether
  DNS blocking happens before recursion, the host-local endpoints, the four content endpoints
  (accepted, provided the fronting checks pass), and the evidence path below. The templates
  alone prove none of it. Bypass attempts that reach the firewall are designed to be recorded
  in its deny log, and DNS lookups outside the allowlist in the DNS Block log, while the
  evidence workspace is under its cap; that is unshown until the first deploy.
- **Bypass classes that leave no record today** (open): attempts the NSG drops, if the flow
  log does not record ACA traffic (below); host-local traffic to IMDS and the wireserver,
  which no NSG rule here governs and no log here sees; intra-subnet sandbox-to-sandbox
  traffic, which the NSG allows and nothing routes through the firewall; and anything after
  the evidence workspace's daily cap trips, until the next day.
- **VNet flow logs may not record ACA traffic** (open; first-deploy acceptance check).
  Microsoft's VNet flow log overview (retrieved 2026-10-15) lists Azure Container Apps among
  the "incompatible services" that do not support VNet flow logs. The flow log is deployed
  as the record and the story ask, but attempts the NSG drops never reach the firewall, so if
  the flow log does not record them, an NSG-dropped bypass attempt leaves no record at all.
  The first deploy must show whether `stfapflow<suffix>` receives flow records for
  `snet-aca-sandbox` (for example a probe execution's image pull). If it does not, the WI#19
  record's rule applies: an evidence check that fails blocks WI#13's task dispatch until there
  is a design change or an explicit operator acceptance. Options to put to the operator then:
  accept that NSG drops leave no record; or let the sandbox NSG pass all outbound 443 (and
  other ports) to the route table so that every attempt reaches, and is logged by, the
  firewall while the evidence workspace is under its cap (this removes the NSG's
  load-bearing tag check and needs its own review and tree contract change). Enabling the
  flow log could also fail at deployment; it is independent of
  the environments and the probe job, so a failure there does not block them.
- **Flow-log storage: what the templates pin and what they cannot.** Pinned (tree contract
  and what-if): Standard_LRS StorageV2 in the PoC region, `allowSharedKeyAccess: false`
  (Network Watcher falls back from a key to a token, per its FAQ; that the fallback works with
  shared key disabled is a first-deploy check), OAuth by default, a network ACL with
  `defaultAction: Deny`, the `AzureServices` bypass and no IP or VNet rule, TLS 1.2, HTTPS
  only, no anonymous blob access, no cross-tenant replication, copies only within the tenant,
  no SFTP or local users. Justified rather than pinned to the stricter value:
  `publicNetworkAccess` is `Enabled`, because the trusted-service exception is the access
  path Network Watcher documents for a storage account behind a firewall, and `Disabled`
  would also shut that out (unverified that flow logs would survive it). Not pinned at all:
  the blob container and lifecycle rule that Network Watcher creates in the account for the
  flow log and its retention, and encryption (Microsoft-managed keys, the platform default).
- **The first deploy may fail on names the allowlist does not carry yet.** `.` is Block before
  either environment exists, so if environment provisioning (or the firewall's own lookups,
  which the VNet policy may govern, unverified) needs a name outside the allowlist, such as an
  `*.hcp.swedencentral.azmk8s.io` API server name or a CNAME target, the deployment fails or
  the environment comes up degraded. That is the chosen trade-off (Block-first, never Alert):
  read the Block entries in `DNSQueryLogs`, review each name individually against the parent
  rule, add the exact names by a reviewed change (template and `EXPECTED_DNS_ALLOWLIST`
  together), and deploy again. A name in a never-allowed class is an operator decision.
- **Anonymous pull through a private endpoint is unverified** (WI#19 S2). The docs do not
  say how anonymous pull behaves through a private endpoint with public access disabled.
  WI#13's first deploy must show a real anonymous pull of a sandbox image through the
  sandbox endpoint, and a refused pull of the gateway image from the sandbox subnet. If it
  does not work, fall back to S1 with the operator's explicit acceptance of the Entra
  residual; never enable public network access.
- **Task code can pull every image in the sandbox registry.** Anonymous pull is
  registry-wide. Only images every task may read go there, referenced by digest, never
  gateway or MCP-server images. The registry has no tokens or scope maps (pinned): a token
  with push rights would let one task poison the images later tasks run.
- **ACR data path: closed in the templates; unproven until WI#13 deploys.** The Basic registry served image layers from blob
  storage, which the `AzureContainerRegistry` tag most likely did not cover, so pulls would
  have failed, and a `Storage.SwedenCentral` rule would have opened every storage account in
  the region to task code. The registry is now Premium with a private endpoint, public
  network access disabled and no trusted-service bypass. The `AzureContainerRegistry.SwedenCentral`
  rule is gone (it also allowed a push to an attacker's registry), and pulls, layers
  included, go to the private endpoint's two IPs on 443 only. Nothing has been deployed,
  so a real pull through the endpoint is still to be shown (WI#13).
- **WI#13 first-deploy acceptance items for the registries.**
  - Confirm all four A records in the `privatelink.azurecr.io` zone: each registry's login
    server and data endpoint (`<registry>.swedencentral.data`), on 10.40.1.4/.5 (gateway
    registry) and 10.40.1.6/.7 (sandbox registry). Confirm that both endpoints accepted the
    two `memberName` values (`registry`, `registry_data_swedencentral`); what-if does not
    validate them.
  - Confirm the gateway DNS zone's name equals the gateway environment's `defaultDomain`
    and its wildcard record its `staticIp`, and run the static-IP second pass.
  - (WI#13 first call) Whether the gateway NSG's /32-on-443 inbound rule matches what it sees
    after the internal load balancer's DNAT (a node address and/or port 31443): a call that
    succeeds with only the /32 allowed settles it. A flow log cannot be relied on here (it is
    on the sandbox subnet only, and ACA coverage is unverified). If the /32 on 443 does not
    match, use the documented fallback (TCP 443 and 31443, `snet-aca-sandbox` to
    `snet-aca-infra` only), never `*` ports or `VirtualNetwork`.
  - (WI#16 first deploy) Read back the firewall's private IP (`firewallPrivateIp` output; the
    deployment fails if it is not 10.40.3.4) and the effective firewall rule set, including
    whether any built-in infrastructure allowance survives the deny-all group.
  - (WI#16 first deploy) Confirm the DNS policy's diagnostic setting accepted
    `logAnalyticsDestinationType: Dedicated` and `DNSQueryLogs` receives entries; confirm the
    flow log's records (if any) carry the expected `flowLogVersion` for format version 2; and
    confirm the flow log writes with shared-key access disabled.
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
  - WI#13 must not run ACA jobs before both WI#16 and WI#17 have landed. The one exception,
    the probe job, was accepted by the operator on 2026-10-10 and is built by WI#16.
- **Registry cost and deployment.** Premium costs about USD 50 a month per registry (Basic
  was about USD 5), plus about USD 7 a month for each private endpoint and its traffic,
  and under USD 1 per private DNS zone. WI#24 adds about USD 57 a month for the sandbox
  registry and its endpoint, plus the second environment's internal load balancer.
  Nothing is deployed by these changes. Deployment stays operator-gated
  (`infra/deploy.sh --apply`).
- **Getting images into the registry.** With public network access disabled and no
  trusted-service bypass, nothing outside the VNet can push: not the operator's machine,
  not `az acr build` on shared ACR Tasks agents, not `az acr import`. The push path chosen
  (operator decision 2026-10-10, built in WI#27) is a build VM in its own subnet: see *Push
  host and image allowlist*. The rules below are pinned by the tree contract. Turning public access back on, even with an IP allowlist,
  fails the tree contract, so it would be a deliberate, reviewed change. Microsoft
  Defender image scanning, which relies on the trusted-service bypass, cannot reach the
  registry either. Rules for that push path:
  - no pull-through cache (`cacheRules`, `credentialSets`): it would make the registry
    fetch arbitrary upstream content on demand;
  - never AcrPush (or any write role) on `id-fap-gateway`, `id-fap-sandbox-pull` or any
    identity attachable in the ACA environment. The AcrPull-for-exactly-two-identities pin
    stays; a push identity is a separate, reviewed pin;
  - the build agent, jump host or ACR Tasks agent pool gets its own subnet and its own NSG,
    never an ACA subnet, the private-endpoint subnet or any existing NSG, whose rules are
    written per prefix. The push host pushes to both registries;
  - no runtime `az acr update` toggles of public network access or the trusted-service
    bypass, not even temporarily for a push.
- **Out-of-template registry changes are not controlled (open; not addressed by WI#16).** The
  templates pin what they deploy, not what someone creates beside it at runtime: Premium
  child resources (geo-replications, tokens and scope maps, export pipelines, cache rules,
  connected registries, agent pools), runtime toggles of registry properties, extra role
  assignments, and private endpoints created outside the template. The 443 rules target
  only the endpoint's two IPs, so an extra private endpoint in the private-endpoint subnet
  is unreachable from task code, but nothing stops it from being created. Only Azure Policy
  (deny/audit on the resource group) controls these at runtime.
- The sandbox subnet's intra-subnet rule covers other sandbox replicas and the sandbox
  environment's platform components. Sandbox jobs must not listen on any port. The templates
  allow at most one app with ingress, in the gateway environment (pinned; apps created
  outside the templates fall under the Azure Policy residual). WI#13, which adds the
  gateway, tightens the pin to exactly one.
- `id-fap-sandbox-pull` holds AcrPull on the whole gateway registry. Since WI#24 the sandbox
  subnet cannot reach that registry's endpoint at all; under S2 WI#13 removes the identity
  and its AcrPull (sandbox jobs carry no identity). If WI#13 falls back to S1, the following
  holds: task code can reach the gateway registry's login server. A token for that identity
  would let task code pull every image in the registry. WI#13 must attach it to sandbox jobs
  for image pull only (ACA `identitySettings` lifecycle `None`), so task code never gets a
  token for it, and must pin that lifecycle with a test.
- Showing NSG-level egress denial (the ACA acceptance criterion) needs VNet flow logs. WI#16
  provisions one on `snet-aca-sandbox`; whether it records ACA traffic is the open question
  above.
- **Host-local endpoints: no explicit Deny for `AzurePlatformIMDS`/`AzurePlatformLKM` yet**
  (open; WI#32, `DEFERRED: WI#32` in `network.bicep`). The WI#19 record has WI#16's probe plan test explicit Deny rules for
  those tags on the sandbox NSG. They are not part of this item's first deploy: an NSG applies
  to the subnet's node NICs, which host the platform's own components as well as task
  containers (the record's finding), so a Deny on IMDS may break node-level platform functions
  (unverified), and adding it to a first deploy that already blocks DNS by default would
  confound the diagnosis of any failure. The test is a separate, reviewed change after the
  baseline observation: add Deny rules for `AzurePlatformIMDS` and `AzurePlatformLKM` (never
  `AzurePlatformDNS`) to `nsg-fap-aca-sandbox` with their tree-contract update, run probe
  executions, and confirm the environment stays healthy. Even after WI#32, the wireserver
  (`168.63.129.16` on 80 and 32526) stays reachable and unlogged: NSGs never filter its ports,
  and the `AzurePlatformDNS` tag that would cover the address must stay allowed. Key
  Management (KMS, TCP 1688, the `AzurePlatformLKM` destination) is expected to be denied
  today, unproven until the first deploy: Microsoft's NSG overview (*Azure platform
  considerations*, retrieved 2026-10-17) states that the platform's KMS rule "is disabled"
  for deployments using a 0.0.0.0/0 default route, which `rt-fap-aca-sandbox` sets; with it
  disabled, no NSG rule allows 1688, and were a flow to pass, the route table sends it to the
  firewall, which has no rule for it. Whether that holds on ACA-managed node NICs is what the
  first deploy must show. WI#13's host-local acceptance check (an IMDS token request and a
  wireserver GET must fail) stands either way; the wireserver half is expected to fail it
  and needs a recorded operator decision.
- **Firewall Basic cost.** About USD 290 a month plus data processed, from deployment until
  teardown, on top of the registries. The two public IPs, the DNS resolver policy, the
  three workspaces' cap alert rules, the flow log, its storage and the two new workspaces'
  ingestion add smaller amounts, not quantified here. Deployment stays operator-gated
  (`infra/deploy.sh --apply`).
- **The second pass is a standing operator obligation.** Every deployment after it must pass
  `FAP_POC_GATEWAY_STATIC_IP`, or the sandbox-to-gateway rules widen back to the gateway
  subnet (a what-if then shows `Modify` on both NSGs).
- **Pins that WI#13 must update in the same PR** (the tree contract fails otherwise, and
  it must be updated deliberately rather than loosened). WI#17 updated its own pins: the
  registry SKU and exact property set (`EXPECTED_REGISTRY_SKU`,
  `EXPECTED_REGISTRY_PROPERTIES`, here and in the what-if), the new private-link check, the
  resource-type, count and apiVersion allowlists, the two subnets by name and in order
  (`EXPECTED_SUBNET_NAMES`, also in the what-if), the NSG rule set, the type-scoped `global`
  exception in `_check_placement` (`GLOBAL_LOCATION_TYPES`) and `EXPECTED_MAIN_PARAMS`
  (`privateEndpointSubnetPrefix`). WI#17 left main's outputs unchanged; WI#24 added outputs
  (below). WI#24 updated its pins:
  the inventory, apiVersion (registries to 2025-04-01) and NSG rule sets
  (`EXPECTED_NSG_RULES`, per NSG), three subnets, two environments (`ENVIRONMENTS`), two
  registries (`REGISTRIES`), four endpoint IPs, the gateway destination, the gateway DNS
  check, the ingress pin, `EXPECTED_MAIN_PARAMS` (`sandboxSubnetPrefix`, `gatewayStaticIp`)
  and `EXPECTED_MAIN_OUTPUTS` (sandbox environment, subnet, NSG and registry ids and names,
  and the private-endpoint NSG id).
  - WI#16 updated its pins: the inventory, apiVersions and `TYPE_RESOURCE_KEYS` (`kind` on the
    storage account only), five subnets, `EXPECTED_MAIN_PARAMS` (the two firewall prefixes),
    `EXPECTED_MAIN_OUTPUTS` (`egressLogAnalyticsWorkspaceId`, `firewallPrivateIp`,
    `probeJobName`), three workspaces, four diagnostic settings, the placement exception, the
    credential exception for `allowSharedKeyAccess: false`, and the new route, firewall, DNS,
    flow-log and probe-job checks. Four deliberate widenings, each pinned exactly: the
    placement exception (only the flow-log module may target `NetworkWatcherRG`, and it
    declares only the flow log), the credential-scan exception (only a storage account's
    `allowSharedKeyAccess` set exactly to `false`, in the compiled tree and as that exact
    source text), the what-if exception (`Ignore` entries inside `NetworkWatcherRG`, and the
    flow log as the one change outside the PoC group), and the resource-key exception
    (`TYPE_RESOURCE_KEYS` allows a top-level `kind` on `Microsoft.Storage/storageAccounts`
    only, and the storage pins hold it to `StorageV2` on exactly one account). Besides these,
    no WI#12, WI#17 or WI#24 pin was loosened; the gateway DNS module's type list grew by the
    gateway DNS entry, and the workspace pins now cover three workspaces.
  - WI#13 (job definitions): `_check_probe_job` allows exactly one job, the probe. WI#13's task
    jobs change that pin deliberately (and decide whether the probe job stays), and every name
    the observation adds to the DNS allowlist or firewall rules changes
    `EXPECTED_DNS_ALLOWLIST` or `EXPECTED_FIREWALL_RULES` with it.
  - WI#13 (gateway app and sandbox jobs): `_check_identities` forbids an `identity` block on
    every resource except the push host VM (WI#27: exactly `id-fap-push`), and forbids any
    inline reference to a user-assigned identity in a `Microsoft.App/*` resource, that is, in
    the resource's own compiled JSON. It does not follow expressions: today an identity reached
    through a parameter, variable or module output is kept out only because the image check's
    expression-path allowlist pins no identity path (AB#36, R-LOW-4). WI#13 must re-derive
    that claim for every expression path it pins. Replace the ACA part
    with the precise rule: `UserAssigned` only, the gateway app with
    exactly `id-fap-gateway`, the sandbox jobs with exactly `id-fap-sandbox-pull` (image
    pull only, `identitySettings` lifecycle `None`), and never `SystemAssigned`. The
    credential check has no exception for ACA's `passwordSecretRef`: it names a registry
    password, and this registry has none (admin user off). WI#13 pulls with the managed
    identity and must not add one. `RESOURCE_KEYS` forbids a top-level `identity` key on
    every resource type except the one `TYPE_RESOURCE_KEYS` exception (WI#27:
    `Microsoft.Compute/virtualMachines`), so WI#13 adds `Microsoft.App/containerApps` and
    `Microsoft.App/jobs` there with the identity rule. Every expression WI#13's app and jobs
    carry (the environment id, the registry identity's resource id, image references, ...)
    must also be added on purpose to the image check's pinned expression-path allowlist
    (`ACA_EXPRESSION_ALLOWLIST`, WI#27 fix round 3, see *Push host and image allowlist*);
    until then the tree contract fails them. `CREDENTIAL_KEY` also matches
    `secrets`, `secretRef` and `keyVaultUrl`, so ACA secrets of any kind (including Key
    Vault references) fail until a deliberate, reviewed exception is added. The
    resource-type, apiVersion and environment property allowlists, `EXPECTED_MAIN_PARAMS`
    and `EXPECTED_MAIN_OUTPUTS` also need the new app and job types. The gateway app must
    land in `cae-fap-agent-poc` (the ingress pin allows at most one there) and the jobs in
    `cae-fap-sandbox`; under S2, `id-fap-sandbox-pull`, its AcrPull and the
    "two identities" pin go away.
- Each workspace's 1 GB daily ingestion cap (cost) means logs above the cap are dropped
  for the rest of the day. That is a pre-existing design choice, not pinned as a security
  property here.
- **Sandbox console logs have their own capped workspace** (WI#16). The sandbox environment's
  logs go to `log-fap-sandbox-console`; the firewall and DNS logs to `log-fap-sandbox-egress`;
  every workspace carries a daily-cap alert. Stdout can now exhaust only its own workspace.
  An attacker can still exhaust the evidence workspace, with DNS lookups or flows that reach
  the firewall, allowed or denied, each recorded until the cap trips; after that the DNS and
  firewall tables are blind for the rest of the day. The cap alert fires in Azure Monitor's
  alert list but has no action group
  (no receiver is configured, to keep addresses out of the repo), so nobody is notified unless
  someone looks or the operator attaches one outside the templates. Raw flow logs in storage
  are not capped, but whether they record ACA traffic at all is open (above). WI#13: the
  evidence sink (bypass and audit records) must not depend on any of these workspaces.
- **Open, owner WI#13 (recorded on WI#13 and WI#33): refuse dispatch while the evidence cap
  is tripped.** WI#13's dispatcher must refuse to dispatch task jobs while the
  `alert-log-fap-sandbox-egress-daily-cap` alert is firing (a read of the alert's state),
  since the bypass evidence is blind then.
- **Open, tracked on WI#33: an uncapped second sink for the firewall and DNS logs.** A
  second diagnostic destination, the flow-log storage account or one like it, would keep the
  evidence after the cap trips. Verify first that diagnostic settings can write
  to a storage account with `allowSharedKeyAccess: false`; the tree contract then widens the
  diagnostic-setting sink pin deliberately.

### Push host and image allowlist (WI#27)

Both registries have public network access disabled and no trusted-service bypass (WI#17,
WI#24), so nothing outside the VNet can push to them. WI#27 adds the one machine that can: a
small VM in its own subnet, with the only push-capable identity in the tree (operator
decision 2026-10-10). It also closes the deployed-infrastructure part of R-IMAGE-ALLOWLIST
(#28): every container image the Bicep tree references must be a digest on
`catalogue/images.json`. Nothing is pushed or deployed by this item.

**Acceptance scenarios.** Scenarios 2 and 3 (the push path is private and push-capable for the
push identity alone; the deployed tree references only allowlisted digests) are delivered, as
templates and the tree contract. **Scenario 1 (a real build and push; both registries hold the
digest) is DEFERRED by operator decision 2026-10-21** to WI#34 (digest-pinned MCR Dockerfile
bases and direct-URL wheel installs) and WI#33 (the first deploy). It cannot run before them:
`poc/agent/Dockerfile` pulls its base image from Docker Hub, and its Python installs resolve
through the package index; the push host can reach neither (see *Before the first push* below),
and nothing is deployed yet. No image has been built or pushed.

**Control mapping.**

| Control (#28 / story #27) | Realisation | Evidence |
|---|---|---|
| The deployed infrastructure references only allowlisted digests | Outside `Microsoft.App/*` resources, `_check_image_allowlist` checks every value under an `image` key (since AB#36 it must be a string: an object or a list holding a tag, a number or a null fails closed, where the check used to read only the strings inside it, or nothing) and every `@sha256:` string, resolved through the template's variables and the literals its deployment passes. **In every resource whose type case-folds to `microsoft.app/`, since fix round 3 an allowlist by construction** (operator decision 2026-10-21, after the round-1/2 scan, which chased expressions function by function, was bypassed three rounds running): (1) every key in the whole compiled resource is ASCII, is not an expression, is an identifier (`[A-Za-z_][A-Za-z0-9_]*`, since AB#36, S-LOW-1: `image ` with a trailing space or `image` followed by a NUL is ASCII but not `image` to the check), and no object holds two keys equal after case-folding (ARM matches property names case-insensitively, so `InitContainers`, `ımage` with a dotless i, or `image` beside `IMAGE` can no longer hide from a key lookup); (2) every ARM expression sits at a path pinned in `ACA_EXPRESSION_ALLOWLIST`, keyed by the case-folded type and the case-folded JSON path with array items wildcarded, and anything else fails with its path. The list is exactly what the tree uses today, eleven paths: `name`, `location` and `tags` on both types; the environment's `properties.vnetConfiguration.infrastructureSubnetId` and `properties.infrastructureResourceGroup`; the job's `properties.environmentId`, `properties.template.containers[*].image` and `…containers[*].resources.cpu`. None of them is, or lies above, `properties`, `template`, a container list or a container, so none of those can be an expression (fix round 1's literal-JSON rule, now a pin on the list, `ACA_LITERAL_POSITIONS`). They are leaves of the resource's structure but not all scalars (corrected in AB#36, R-LOW-3): `tags` resolves to an object, the tags map, which is followed and held to rules 1, 4 and 5 like any followed value; (3) an allowlisted expression may call only `parameters()`, `variables()` and `json()` of a number (a user-defined `__bicep.*` function is not one of them), names each variable and parameter literally (a `$fxv#` file variable or a computed name fails closed), and is followed: a variable into the template (evaluated by `_arm_eval`), a parameter into what the deployment passes (a literal, or an expression `_arm_eval` resolves in the passing template). A module output is accepted only where the allowlist entry names a resource type, and only if the output's declared value is one `resourceId()` call of exactly that type (the environment id, the subnet id): a resource id string, which can carry no container. Anything else fails closed; a followed value may hold no expression of its own; (4) every value under a key that case-folds to `image` resolves to a literal `<registry>/<path>@sha256:<digest>` on the file, whatever its shape (`alpine:3` fails like a tag); (5) kept from rounds 1 and 2, every image-shaped literal under any key, hosts matched case-insensitively. Each reference is matched against a registry entry on `catalogue/images.json` with the runtime's own parser and matcher (`poc/sandbox/images.py`). **Kept out by the resource inventory and by a reviewed-type allowlist:** other image-bearing types (`Microsoft.App/sessionPools` `customContainerTemplate`, Container Instances, `Microsoft.Resources/deploymentScripts` `azCliVersion`, `Microsoft.Web/sites` `linuxFxVersion`) are not on the type allowlist; adding one needs an image-path rule in this check first. Since AB#36 (S-LOW-5; an allowlist since fix round 2, S3, because no list of known image-bearing types is complete) the image check does not rest on the inventory pin for this: `_check_image_allowlist` fails on any resource whose case-folded type is not on `IMAGE_REVIEWED_TYPES`, exactly the 31 types today's tree declares, each reviewed as carrying no container image outside what the check reads (the two `Microsoft.App/*` types under rules 1-5; the push host VM through its whole property set, pinned exactly by `_check_push_host`: the cloud-init customData byte for byte, and no `userData`, `applicationProfile` or other property beyond the pinned ones. Since AB#36 fix round 3 (S11) the image check runs `_check_push_host` itself, so the `@verifies REQ-28` test holds the VM to that pin). Widening the inventory alone therefore admits no new type, child types of listed types included; what the guarantee does not cover is an image hidden in a listed type in a field this review missed | `test_req28_deployed_infrastructure_references_only_allowlisted_digests` (`@verifies REQ-28`); `test_aca_expression_allowlist_is_exactly_what_the_tree_uses` (every pinned path used, every expression pinned, no pinned path at or above a literal-JSON position). Mutations `wi27-image-*`: a tag, an unlisted digest, a listed digest under another registry, a registry-less name, a second container by tag, an image inside a `json()`/`union()`/`concat()` expression at each of the three levels, and a tag under `imageName`. Fix round 2: an image under an expression-valued key (`any()`), and, each under a non-image key, an upper-case host, a host split by `concat()` or by interpolation (`format()`), a tag in a variable, and a tag passed by main. Fix round 3 (`wi27-r3-*`). Ten passed both `image_allowlist` and `source_images` before this round (shown against the round-2 checks): `InitContainers` from `loadJsonContent()` (M1), from a module output (M2) and from a user-defined `variables()` (M5); a dotless-i `ımage` key (M8); `InitContainers` from a variable whose image main passes as `alpine:3` (reviewer F1); a `$fxv#` file variable under `env[*].value`, and one at the image path holding the listed digest (it fails closed anyway; it also passed the probe-job pin); a second `command` spelled `Command`; a plain `variables()` at `containers[*].args`; and a module output of another resource type at `environmentId`. Two more were already caught and pin rules 3 and 4 at the image path: `alpine:3` passed to the container's own image, and a user-defined function there returning the listed digest. **The matcher is load-bearing:** the mutation test runs `wi27-r3-expression-at-a-non-allowlisted-path` with a deliberately wrong prefix matcher (`_aca_expression_path_prefix_match`, admitting any path whose containing object holds a pinned path) and requires it to pass, then requires the exact matcher to fail it. Since AB#36 (S-LOW-2, R-LOW-1) two more wrong matchers each have their slip: one that ignores the resource type (`ab36-expression-at-a-path-of-the-other-aca-type`, an expression at the environment's `properties.infrastructureResourceGroup` on the job) and one that drops array items from paths (`ab36-expression-in-a-list-at-an-allowlisted-path`, `cpu` as a one-item list). AB#36 mutations, each failing on its intended rule: `ab36-image-under-a-key-with-a-trailing-space` and `ab36-image-under-a-key-with-a-nul` (an `alpine:3` no other rule reads, under a non-identifier key), `ab36-image-bearing-type-without-an-image-path-rule` (a `Microsoft.Web/sites` with a tag in `linuxFxVersion`); synthetic edits of the compiled tree hold rule 1 and the no-expression rule on a followed value (`followed-value-with-keys-equal-after-case-folding`, `followed-value-with-a-non-identifier-key`, `expression-inside-a-followed-value`); and `test_req28_enforcement_does_not_depend_on_the_shape_of_an_image_value` puts an object, a list, a number and a null under `image` on a VM and on a VNet, and requires the non-string rule's own message. AB#36 fix round 2: `test_types_not_reviewed_for_images_are_refused_whatever_their_case` (26 types, among them Spring apps, VM run commands and extensions, ACR build tasks, OpenShift, Service Fabric, Flux, `Microsoft.App/containerApps` and `builders`, and a child type of a listed type), `test_image_reviewed_types_are_exactly_what_the_tree_declares`; the image check runs `case_folded_names` itself (synthetic `image-check-runs-the-case-fold-check`), and a passed parameter spelled otherwise than its declaration fails closed rather than fall through to the default (synthetic `image-parameter-passed-spelled-otherwise`: `img` defaults to the listed digest while main passes `IMG: alpine:3`, which ARM binds to `img`). The live what-if payloads get rules 1, 4 and 5 and admit no expression at all in a `Microsoft.App/*` payload, so an unresolved `reference()` fails (what-if negatives `image-uppercase-host-in-a-job`, `expression-valued-key-in-a-job`; fix round 3: `init-containers-unresolved-reference`, `duplicate-case-key` and `dotless-i-image-key`, which passed the round-2 loop, and `init-containers-cased-with-a-tag` and `registry-less-init-image`, which it already caught; the live what-if, read-only, passed under this rule on 2026-10-21) |
| No image literal waits in an undeployed Bicep file (fix round 1, R4) | `_check_source_images`, a source check over main's closure and every `.bicep` under `infra/`. Every `image:` literal (or the same-file variable it names), every `@sha256:` literal and every registry-shaped literal is an allowlisted registry digest. Since fix round 2 it is case-insensitive like the tree scan (hosts, `image:`, `@sha256:`); only an ARM resource type name as ARM writes it (`Microsoft.App/jobs@2024-03-01`), of a provider namespace the tree pins, is not registry-shaped. **It is authoring discipline, not the control:** it reads quoted literals, so a reference assembled by interpolation (`'${host}/repo:tag'`, as in M2), loaded from a file (`loadJsonContent()`, `loadTextContent()`, as in M1) or returned by a user-defined function never shows up as one literal. Round 2's statement that the lint sees what the tree check does not follow (module outputs) was wrong for those; the compiled-tree check above is the control | `test_no_unlisted_image_literal_in_any_bicep_source` sits beside the REQ-28 test, not inside it: REQ-28 is about what is deployed, and this lint covers files that are not. Mutations `wi27-orphan-module-with-a-tag`, `wi27-orphan-module-with-a-tag-in-a-variable`, `wi27-orphan-module-with-an-uppercase-host` |
| Only the push host can push, through the private endpoints | `nsg-fap-build` and the private-endpoint NSG admit `snet-build` to the four endpoint IPs on 443; `rt-fap-build` keeps all four `/32`s `VnetLocal`; public network access stays `Disabled`, bypass `None` | `_check_network`, `_check_routes`, `_check_registry`; the existing `decoy-acr-*public-network-access*` and `*-trusted-service-bypass` mutations |
| AcrPush is held by the push identity alone, on the two registries alone | `acr.bicep`: one AcrPush assignment per registry for `id-fap-push`; AcrPull stays a copy loop over exactly the two pull identities on the gateway registry | `_check_role_assignments`; mutations `wi27-acrpush-on-gateway-identity`, `wi27-acrpush-not-scoped-to-sandbox-registry`, `wi27-acrpush-for-the-pull-identities` |
| The push identity is attached to nothing in either ACA environment | only the push host VM may carry an `identity` block, and it must be exactly `id-fap-push`; no `Microsoft.App/*` resource may reference a user-assigned identity inline, in its own compiled JSON (AB#36, R-LOW-4: the check scans that text; an identity reached through an expression is kept out by the image check's expression-path allowlist, which pins no identity path, and WI#13 must re-derive this claim when it replaces the ACA rule) | `_check_identities`; mutations `wi27-push-identity-on-the-probe-job`, `wi27-push-identity-as-a-job-registry-identity`, and (fix round 3, R-F5) `wi27-push-identity-on-an-aca-app` (a container app in the sandbox environment carrying `id-fap-push`) |
| No public IP, no SSH ingress, no password | the NIC's one IP configuration has no public IP; `nsg-fap-build` has no inbound rule but `DenyAllInbound`; `disablePasswordAuthentication: true` | `_check_push_host`; mutations `wi27-push-host-public-ip`, `wi27-build-nsg-ssh-inbound`, `wi27-push-host-password-login` |
| No build step reaches the push identity's token or the host agent (fix round 1, S-M1; fix round 2) | cloud-init customData from `infra/push-host/cloud-init.yaml` sets up three things. A `docker.service` drop-in whose `ExecStartPost` inserts `DOCKER-USER` drops for 169.254.169.254 and for 168.63.129.16 on TCP 80 and 32526, after every daemon start; since fix round 2 it fails if dockerd's chain is missing rather than create one. BuildKit's `network-host` and `security-insecure` entitlements off, with the buildx plugin installed (fix round 2) so `docker build` uses BuildKit, which enforces them; the legacy builder would ignore them. `daemon.json` is written after the packages are installed (fix round 2), so no package file replaces it. Docker managing iptables. The tree contract pins the file's exact bytes (sha256) and its runcmd order. The runbook's gate fails closed before any build: since fix round 2 it also shows a host-network build refused, `FORWARD` jumping to `DOCKER-USER`, the negative probe beside a positive control, and that no earlier gate passed on the disk | `_check_push_host`. Mutations `wi27-cloud-init-*`: the metadata-service drop, the wireserver drops on TCP 80 (fix round 3, R-F2) and 32526, the drop-in (rules not reapplied on restart), the `network-host` and (fix round 3) `security-insecure` entitlements switched on, the header, any other byte; fix round 2: buildx, the chain, daemon.json's place, the update's place, fail-fast and `wi27-push-host-without-cloud-init`, `wi27-push-host-cloud-init-from-another-file`. Runbook step 2 |
| Build egress only to MCR, the Azure Linux repository and the Python file host | `rcg-build`/`build-host`, from `snet-build` only, by SNI. Since fix round 1 the NSG admits HTTPS only to those hosts' ranges: MCR's two tags, `AzureFrontDoor.Frontend`, and Fastly's 151.101.0.0/16. `snet-build` has no default outbound access | `_check_firewall`, `_check_network`. Mutations `wi27-firewall-build-*`, `wi27-build-nsg-back-to-internet`, `wi27-build-subnet-default-outbound-access` |
| No pull-through cache, no tokens or scope maps | not in the resource-type allowlist | `_check_resource_inventory`; mutations `wi27-acr-cache-rule`, `acr-sandbox-scope-map`, `acr-sandbox-token` |
| A pushed digest runs only after a tracked change lists it | `catalogue/images.json` is a protected path; admission reads it at every task (#25 Docker, #13 ACA) | `tests/test_sandbox.py` (`@verifies REQ-28`, Docker); ACA is WI#13's |

**As built.**

| Item | Value |
|---|---|
| Subnet | `snet-build` 10.40.4.0/28 (main's `buildSubnetPrefix`): the first free block after 10.40.3.0/24 (10.40.0.0/24 gateway, 10.40.1.0/27 private endpoints, 10.40.2.0/26 sandbox, 10.40.3.0/26 and 10.40.3.64/26 firewall). A /28 leaves 11 usable addresses for one NIC. No delegation. `defaultOutboundAccess: false` (fix round 1) |
| NSG | `nsg-fap-build`: see *Egress* above. Inbound: `DenyAllInbound` only (stricter than "nothing beyond AzureLoadBalancer": the VM is no load-balancer backend). Outbound HTTPS only to `MicrosoftContainerRegistry`, `AzureFrontDoor.FirstParty`, `AzureFrontDoor.Frontend` and 151.101.0.0/16 (fix round 1; it was `Internet`) |
| Route table | `rt-fap-build`: `0.0.0.0/0` to the firewall (10.40.3.4), the four registry endpoint `/32`s `VnetLocal`, BGP propagation off |
| Firewall | `rcg-build` (300) / `build-host` (100), source 10.40.4.0/28, HTTPS 443: `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.microsoft.com`, `files.pythonhosted.org` (`pypi.org` removed in fix round 1) |
| DNS allowlist | adds `packages.microsoft.com.`, `files.pythonhosted.org.` (`mcr.microsoft.com.` was already there; `pypi.org.` removed in fix round 1) |
| Identity | `id-fap-push` (user-assigned), AcrPush on both registries, attached to `vm-fap-push` only |
| VM | `vm-fap-push`, `Standard_D2als_v6` (2 vCPU, 4 GiB, x64, NVMe disk controller), OS image `MicrosoftCBLMariner:azure-linux-3:azure-linux-3-gen2:3.20260923.01` (pinned version; Gen2, `TrustedLaunchSupported`, read with `az vm image show` 2026-10-17), Trusted Launch with Secure Boot and vTPM on, encryption at host on, OS disk `StandardSSD_LRS` deleted with the VM, VM agent on, extension operations on (run-command needs them), admin user `fappush` with SSH key login only, customData `loadFileAsBase64('../push-host/cloud-init.yaml')` (fix round 1) |
| Cloud-init | `infra/push-host/cloud-init.yaml`, readable and checked in, pinned by sha256 in `tests/test_infra.py` (`PUSH_HOST_CLOUD_INIT_SHA256`). It stages `daemon.json` under `/usr/local/share/fap-push/` (`iptables: true`, builder entitlements `network-host` and `security-insecure` false), writes `/usr/local/sbin/fap-docker-user-rules` (fails if dockerd's `DOCKER-USER` chain is missing; idempotent `iptables -C \|\| iptables -I` for the three drops) and the `docker.service` drop-in that runs that script as `ExecStartPost`. Its runcmd stops at the first failure (`set -eu`) and runs in a pinned order (fix round 2): `tdnf -y update`; install `moby-engine`, `moby-cli`, `moby-buildx` and `jq`; copy `daemon.json` into `/etc/docker/` (after the packages, so none of them replaces it); enable and restart Docker. The package names are unverified until the first boot; a missing one fails cloud-init, and so the gate. It holds no secret: customData is readable by anyone who can read the VM model. It runs on the first boot of each OS disk, with the customData recorded when the VM was created: a reimage reruns that recorded copy, and Azure does not change customData on an existing VM. **To change cloud-init, delete the VM (`az vm delete`; its OS disk and NIC are deleted with it), then deploy** (fix round 2, reviewer N2). Deploying an edited file over an existing VM is expected to fail at the VM (customData cannot change; not tried), and `deploy.sh` cannot warn beforehand: Azure does not return customData, so there is nothing to compare |
| NIC | `nic-vm-fap-push`: one dynamic private IP in `snet-build`, no public IP, no NIC-level NSG (the subnet's applies) |
| Order | after the firewall and DNS policy modules (both egress layers in force before the VM boots), the identities module and (fix round 1, R10) the flow log module, so the NIC's join to `snet-build` does not race the other VNet operations |
| Output | `pushHostName` (the run-command target) |

Why each build name is safe to admit from `snet-build`:

- `mcr.microsoft.com` and `*.data.mcr.microsoft.com`: Microsoft publishes everything there;
  the data subtree is MCR's own (the platform collections carry the same reviewed wildcard),
  and its layer hosts are regional, so an exact name would break on redirection.
- `packages.microsoft.com`: Azure Linux 3's package repository (the container engine and
  `jq`), Microsoft-published only.
- `files.pythonhosted.org`: the Python package index's file host. The image builds install
  wheels by direct URL with a pinned sha256 (`pip install --no-index --require-hashes
  --only-binary=:all:`), so a file that does not match its hash is refused and no source build
  runs. Anyone can publish there, which is why the hashes matter. The index API (`pypi.org`)
  is not admitted since fix round 1 (S-M3): with direct URLs it is not needed, and that is one
  less host serving content anyone can publish. Upload (`upload.pypi.org`) was never admitted.
- In DNS, a policy entry only lets a name resolve; the DNS policy covers the whole VNet, so
  sandbox task code can also resolve these names (and their subtrees), but the firewall admits
  connections to them from `snet-build` alone. Queries under them reach Microsoft's and the
  PSF's nameservers, which no task can read.

**Push runbook (operator; nothing here has run yet).** One-time prerequisites. Register the
subscription feature `Microsoft.Compute/EncryptionAtHost` (`az feature register --namespace
Microsoft.Compute --name EncryptionAtHost`, then `az provider register -n Microsoft.Compute`
once it reports `Registered`); `deploy.sh --apply` refuses until then. Make an SSH public key
for `FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY` whose private half nobody keeps:

```
d="$(mktemp -d)" && ssh-keygen -q -t ed25519 -N '' -C fap-push-placeholder -f "$d/k" \
  && cat "$d/k.pub" && rm -rf "$d"
```

Keep that public key for every later run: Azure does not change a VM's SSH keys in place, and
`deploy.sh` refuses `--apply` with a different one (fix round 1). With no inbound rule the key
is unusable anyway; it exists because Azure requires a credential on a Linux VM.

First deploy only (fix round 1, S-M3): show that an allowed SNI sent to an address outside
the build ranges cannot leave `snet-build`. From the push host (run-command), with an IPv4
address the operator owns and listens on (outside all four NSG destinations):
`curl -sS -m 10 --connect-to files.pythonhosted.org:443:<operator-ip>:443
https://files.pythonhosted.org/`. It must fail, and the operator's server must log no
connection. Then two fronting probes (fix round 2, security N5), each against an endpoint the
operator owns and logs, each expected to be refused (an error status, never the operator's
content, and no request in the operator's log):

- SNI `files.pythonhosted.org`, Host an operator-owned Fastly service:
  `curl -sS -m 10 -H 'Host: <operator-service>.global.ssl.fastly.net' https://files.pythonhosted.org/`.
- SNI `packages.microsoft.com`, Host an operator-owned Azure Front Door endpoint:
  `curl -sS -m 10 -H 'Host: <operator-endpoint>.azurefd.net' https://packages.microsoft.com/`.

Record all three results. A success of any of them is a blocker for the first push until the
design changes or the operator explicitly accepts it.

Every build session, as operator-gated ARM calls (`--subscription development-platfrom-st -g
rg-fap-agent-poc -n vm-fap-push` omitted for brevity):

1. **Fresh OS disk** (fix round 1, S-M2): `az vm reimage`, then `az vm start`. Never pass
   `--custom-data`: it would replace the pinned cloud-init. The OS disk is replaced by a new
   one from the pinned image version (its `deleteOption` is `Delete`, so the old disk goes),
   and cloud-init runs again on first boot. Nothing a previous session's build steps left
   behind survives. Whether reimage wants the VM running or deallocated is unverified until
   the first run; either order ends with a fresh disk, booted once. A skipped reimage stops the
   session: the gate refuses a disk it has already passed on (fix round 2, security N7). The
   reimage reruns the cloud-init recorded when the VM was created, never an edited file (see
   *Cloud-init* above).
2. **Gate, fail closed** (fix round 1, S-M1, R3; fix round 2). Run one script with `az vm
   run-command invoke --command-id RunShellScript`, and go on only if its output ends with
   `GATE-OK`:

   ```
   set -eu
   marker=/var/lib/fap-push/gate-passed
   [ ! -e "$marker" ] || { echo "gate already passed on this OS disk: reimage first"; exit 1; }
   cloud-init status --wait >/dev/null || exit 1
   systemctl is-active --quiet docker || exit 1
   jq -e '.iptables == true and .builder.Entitlements["network-host"] == false
     and .builder.Entitlements["security-insecure"] == false' /etc/docker/daemon.json >/dev/null || exit 1
   iptables -S FORWARD | grep -qx -- '-A FORWARD -j DOCKER-USER' || exit 1
   iptables -C DOCKER-USER -d 169.254.169.254 -j DROP || exit 1
   iptables -C DOCKER-USER -d 168.63.129.16 -p tcp --dport 80 -j DROP || exit 1
   iptables -C DOCKER-USER -d 168.63.129.16 -p tcp --dport 32526 -j DROP || exit 1
   iptables -S DOCKER-USER
   docker buildx version || exit 1
   if build="$(printf 'FROM scratch\nLABEL fap.gate=entitlement\n' | docker build --network host - 2>&1)"; then
     echo "a host-network build was accepted"; exit 1
   fi
   printf '%s\n' "$build" | grep -q 'network.host' || { printf '%s\n' "$build" | tail -n 5; exit 1; }
   probe=mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31
   out="$(docker run --rm "$probe" bash -c 'for t in 169.254.169.254:80 168.63.129.16:80 168.63.129.16:32526 168.63.129.16:53; do
     if timeout 5 bash -c "exec 3<>/dev/tcp/${t%:*}/${t#*:}"; then echo "REACHABLE $t"; else echo "blocked $t"; fi
   done')" || exit 1
   echo "$out"
   want="$(printf '%s\n' 'blocked 169.254.169.254:80' 'blocked 168.63.129.16:80' \
     'blocked 168.63.129.16:32526' 'REACHABLE 168.63.129.16:53')"
   [ "$out" = "$want" ] || exit 1
   mkdir -p /var/lib/fap-push && date -u +%Y-%m-%dT%H:%M:%SZ >"$marker"
   echo GATE-OK
   ```

   The gate checks, in order:
   - **No earlier gate on this disk** (fix round 2, security N7). The gate writes a marker
     file after everything else passed; a disk fresh from the image has none, so a marker
     means the reimage was skipped. Chosen over comparing the OS disk's `timeCreated` with the
     session start: the marker is read in the same script, on the disk itself, with no extra
     ARM read and no clock comparison. Build containers get no bind mount, so they cannot write
     it; a step that escaped to the host could delete it, but such a step already holds the
     host. A gate that failed writes no marker, so it can be rerun on the same disk.
   - Cloud-init finished (its runcmd stops at the first failure) and Docker runs.
   - **`daemon.json` survived the package install** (fix round 2, reviewer N3): `jq` reads
     the three settings back from `/etc/docker/daemon.json`.
   - **`FORWARD` jumps to `DOCKER-USER`** (fix round 2, reviewer N1), so the drops are on the
     path container traffic takes; each drop is in place, and `iptables -S DOCKER-USER` prints
     the chain for the record.
   - **A host-network build is refused** (fix round 2, security N2): buildx is present, and a
     one-line build asking for `--network host` must fail with an error naming the
     `network.host` entitlement; a failure for any other reason fails the gate too. The file
     carries a `LABEL` so that a builder ignoring the entitlement (the legacy one) visibly
     accepts the build instead of failing on an image with nothing in it. The error's wording
     is unverified until the first run; if BuildKit words it differently, the gate fails closed
     and the expected text is a reviewed change.
   - **A negative probe with a positive control** (fix round 2, security N3, reviewer N1): a
     container (the allowlisted MCR base image, by digest) must fail to open TCP to the
     metadata service and the wireserver's ports 80 and 32526, and must open TCP to the
     wireserver's DNS port 53, which no drop covers. The control shows the probe can reach the
     very address it reports blocked, so "blocked" is the drops, not a broken probe. The output
     must be exactly those four lines. That a probe failure means "blocked" rests on the image
     having `bash` and `timeout`, unverified until the first run; a probe that cannot run at
     all fails the gate (`|| exit 1`).

   Build nothing without `GATE-OK`. **Change no package after the gate** (fix round 2,
   security N4): cloud-init has already run `tdnf -y update` before Docker started. A package
   change after the gate (a Docker or iptables update can restart services and drop rules)
   means starting over: reimage, then the gate.
3. Ship the build context: a tarball of exactly the files `poc/agent/Dockerfile.dockerignore`
   admits, base64-embedded in the run-command script, unpacked on the VM, with its sha256
   compared against the operator's local value before anything is built. The VM has no Git
   egress, by design. Python dependencies are **installed by direct URL and hash**, not shipped
   in the context: each requirement line is `name @ https://files.pythonhosted.org/...whl
   --hash=sha256:...`, installed with `pip install --no-index --require-hashes
   --only-binary=:all:`, so the build never asks `pypi.org` (not reachable) for anything. WI#34
   converts the lock files and Dockerfile to that form.
4. Build with plain `docker build` on the engine's built-in builder: `docker build -f
   poc/agent/Dockerfile --target gateway -t
   <gateway-acr>.azurecr.io/fa-poc-gateway:<git-sha> .` or `--target agent -t
   <sandbox-acr>.azurecr.io/fa-poc-agent:<git-sha>`, adding
   `--build-arg SOURCE_DATE_EPOCH=0 --provenance=false --sbom=false` (since WI#43 the
   Dockerfile refuses to build without the epoch). **Never run `build_command`,
   `ensure_builder` or any `docker buildx create` on this VM** (WI#43 fix round 2, security
   L2). Since the WI#43 fix round, `build_command` builds on a `docker-container` builder,
   and the gate does not cover one. buildx gives that builder the `network.host`
   entitlement by default. Its BuildKit runs in its own container, where `daemon.json`'s
   entitlement settings do not apply. Starting it pulls `moby/buildkit` from Docker Hub,
   which `build-host` does not admit. The gate's refused host-network build proves the
   refusal for the built-in builder only. So the pushed image is built by the engine's
   built-in BuildKit, and its digest is the registry's, not a local id from the WI#43
   derivation. Building it the way the demo does is future work under WI#34. It needs the
   gate extended to the `docker-container` builder: no `network.host` entitlement (explicit
   `--buildkitd-flags` without it), no `network=host` driver option, and the BuildKit image
   mirrored into the private registry. **Never `--network host`**, for
   `docker build` or `docker run`, on this VM: the daemon refuses host networking for build
   steps (entitlement off, enforced by BuildKit, which buildx makes the builder; the gate shows
   the refusal), and the runbook never asks for it elsewhere; the gate's own refused build is
   the one exception. **The gateway image is
   built in its own session** (fix round 1, S-M2): reimage, gate, build the gateway image, push
   it, deallocate. Sandbox images are built in a different session, never alongside it. The
   sandbox registry is anonymous-pull, so only sandbox images go there, never gateway or
   MCP-server images.
5. Log in with the push identity, on the host (the metadata service is blocked for
   containers, not for the host), without the az CLI and without Entra egress. Get a token
   from the instance metadata service
   (`curl -s -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'`),
   exchange it at `https://<registry>.azurecr.io/oauth2/exchange`
   (`grant_type=access_token&service=<registry>.azurecr.io&access_token=<token>`) for an ACR
   refresh token, and pipe that to `docker login <registry>.azurecr.io -u
   00000000-0000-0000-0000-000000000000 --password-stdin`. Every call goes to the host's
   metadata endpoint or the registry's private endpoint.
6. `docker push`, then read the digest back: `docker inspect --format '{{index .RepoDigests
   0}}'` gives `<registry>.azurecr.io/<repo>@sha256:<digest>` (run-command returns only the
   last 4 KB of output, so print just these lines). Then `docker logout` for each registry.
7. `az vm deallocate` (compute stops billing; the disk does not).
8. A tracked change adds each digest to `catalogue/images.json` as a registry entry
   (`{"name": "<repo>", "registry": "<registry>.azurecr.io", "digest": "sha256:...",
   "purpose": ...}`; protected path, security-reviewer). Until it lands, the digest is inert:
   admission refuses it on every substrate, whoever asks. A local entry it replaces is
   removed in the same change. **WI#35 (a role-scoped allowlist: sandbox, gateway, infra)
   must land before the first gateway digest is listed.** Today an entry is valid for every
   role, so a listed gateway image would also be admissible as a sandbox image.

**Before the first push: the Dockerfile (WI#34).** `poc/agent/Dockerfile` is pinned by
digest but pulls `python:3.12-slim` from Docker Hub, which `build-host` does not admit. Its
`pip install -r` also resolves through `pypi.org`, which fix round 1 removed. So the push host
cannot build it as it stands. WI#34 moves the bases to digest-pinned MCR images and the
installs to direct URLs with hashes. That is a `poc/**` change outside this item, and
acceptance scenario 1 is deferred to it and to WI#33's first deploy (above).

**Residual risks (WI#27).**

- **The Azure RBAC rights that amount to push rights** (fix round 1, S-L4; fix round 3, R-F7).
  Each of these lets its holder run code next to the push identity, carry that identity
  somewhere else, or push without it. Whoever holds any of them can push, whatever the templates
  say. The list is the known set, not a proof of completeness: any right that changes the
  registries or their role assignments outside the templates belongs here too (see
  *Out-of-template registry changes are not controlled* in the residuals above):
  - `Microsoft.Compute/virtualMachines/runCommand/action` on `vm-fap-push`: code runs as root
    on the push host.
  - `Microsoft.Compute/virtualMachines/runCommands/write`: managed run commands, the same.
  - `Microsoft.Compute/virtualMachines/extensions/write`: a Custom Script or other extension,
    the same.
  - `Microsoft.Compute/virtualMachines/write`: changes the VM model, for example to attach
    another user-assigned identity.
  - `Microsoft.Compute/virtualMachines/reimage/action`: `az vm reimage --custom-data`
    replaces the cloud-init, which runs as root on the next first boot (the gate in step 2
    checks outcomes and may then fail, but the code has already run).
  - `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` on `id-fap-push`:
    attaches the identity to a resource outside the templates. One example is an ACA job in
    the sandbox environment, whose NSG already admits the sandbox registry's endpoint. That
    job could then push to the anonymous-pull sandbox registry.
  - `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write` on
    `id-fap-push` (fix round 2, security N6): adds a federated credential, so a workload from
    any OIDC issuer the writer names (a CI pipeline, a cluster elsewhere) gets the push
    identity's tokens directly, from anywhere, without touching the VM. The registries' public
    network access stays disabled, so a push still needs a path into the VNet, but the token
    no longer stays on the push host.
  - `Microsoft.Authorization/roleAssignments/write` on either registry or any scope above it
    (fix round 3, R-F7): grants AcrPush (or Owner) to any other principal, which then pushes
    with its own token.
  - `Microsoft.ContainerRegistry/registries/write` (fix round 3, R-F7): changes the registry
    itself, for example public network access back to `Enabled`, the trusted-service bypass,
    network rules or the admin user, so a push no longer needs the private path or the push
    identity. The Premium child resources listed in the out-of-template residual (tokens and
    scope maps, connected registries, ...) have `.../write` rights of their own, to the same
    effect.

  Contributor on the resource group includes all of these except
  `Microsoft.Authorization/roleAssignments/write` (Contributor's `NotActions` exclude
  `Microsoft.Authorization/*/Write`; Owner, User Access Administrator and Role Based Access
  Control Administrator hold it). Push rights are therefore as wide as those RBAC rights. For
  the PoC the control is who holds Contributor and the role-assignment roles (the operator
  alone).
  **Recommended past the PoC:** an Azure Policy deny on `assign/action` for `id-fap-push`
  except to `vm-fap-push`, on any federated identity credential under `id-fap-push`, on VM
  extensions other than run-command, and on registry property changes away from the pinned
  values (public network access, bypass, admin user). Add a custom operator role instead of
  Contributor, and just-in-time elevation (PIM) for run-command on the push host.
- **The allowlist fixes which bytes run, not how they were built** (fix round 1, S-M2).
  A digest goes on `catalogue/images.json` because the push host reported it. The push host
  is therefore trusted for provenance. A build step that compromised the builder, or a holder
  of one of the rights above, could push bytes other than the reviewed Dockerfile's and
  report their digest. Several things narrow this. Every session starts from a reimaged disk.
  The gateway image is built in its own session. Only reviewed Dockerfiles with digest-pinned
  bases and hash-pinned wheels are built, and the operator reads the digest back from the
  registry. There is no reproducible-build comparison or signed build attestation in the PoC.
- **Build steps share the VM with the push identity.** Since fix round 1 the metadata and
  wireserver drops are pinned in the template (cloud-init) and gated before every build. They
  filter container traffic only. A build step that escapes its container to the host reaches
  the metadata service like the push step does. Docker's user-namespace remapping
  (`userns-remap`) would make container root unprivileged on the host. It is not enabled: it
  changes storage paths and ownership in ways not verified on Azure Linux 3. Only reviewed
  Dockerfiles run.
- **Accepted residual: SNI vs destination inside the allowed ranges (`snet-build`).** The
  firewall admits a build flow by its TLS SNI. Whether Azure Firewall Basic also checks that
  the destination belongs to that name is WI#16's open "SNI vs destination IP" question
  (*Decision record*, acceptance checks "SNI and fronting"). Since fix round 1 the NSG confines
  `snet-build`'s HTTPS to MCR's two tags, `AzureFrontDoor.Frontend` and Fastly's
  151.101.0.0/16. So a mismatched SNI reaches only an address in those shared front ends; the
  first-deploy check above tests that. It does not follow that every reachable server is one of
  the four named services (fix round 2, security N5). Anyone can rent an endpoint inside those
  ranges, a Fastly service or an Azure Front Door endpoint, and a build step could reach it
  with an admitted SNI and its own Host header, if the front end tolerates fronting (an SNI
  that differs from the Host). Azure Front Door blocks SNI/Host mismatches on customer
  resources [S11]; Microsoft's first-party front ends and Fastly were not checked. The two
  first-deploy fronting probes test both CDNs. And `files.pythonhosted.org` itself is a slow
  exfiltration channel: which files a build downloads shows up in PyPI's public download
  statistics. A build step can also fetch any file anyone has published there. So this
  residual does not rest on the network. It rests on two things: only reviewed Dockerfiles
  run, and the push host holds nothing worth stealing except the push identity's token, which
  the metadata drops keep from containers. WI#34 has a stronger option: build with `docker
  build --network=none` and ship the hash-pinned wheels in the build context, so no build step
  has a network at all (base images are pulled by the daemon, not by a build step).
- **The image check fails closed on uniqueString registry names** (fix round 1, R6). The tree
  check resolves an image reference only through literals: template variables, and literals
  main passes. A reference built from main's `uniqueString` registry name (for example
  `acrfapsandbox${suffix}.azurecr.io/fa-poc-agent@sha256:...`) does not resolve, so it fails as
  "not a resolvable literal". It is never waved through. WI#13 (ACA jobs pulling from the
  sandbox registry) and WI#30 (the gateway image) must extend the check, by resolving the
  registry name or passing a literal, before they can reference a private-registry image.
- **customData is readable.** Anyone who can read the VM model (Reader on the VM) can read
  the cloud-init. It holds no secret, and the contract scans it for credential-shaped values.
- **The VM agent depends on host-local endpoints.** run-command and extension status use the
  wireserver and the host agent plugin (168.63.129.16), which no NSG or route governs (see the
  WI#16 residuals). Extension packages are fetched from Azure Storage first. Since fix round 1
  the NSG drops that before the firewall would; before, the firewall denied it. The agent is
  expected to fall back to the host plugin. Unverified until the first deploy.
- **CNAME targets.** The build names may resolve through CNAMEs that only `.` matches (for
  example `files.pythonhosted.org` to `dualstack.python.map.fastly.net`); the same open
  question as WI#16's platform names. The first push shows it, and the fix is a reviewed
  exact Allow entry.
- **Patching.** The image version is pinned at creation and every reimage returns to it.
  Since fix round 2 cloud-init runs `tdnf -y update` on each first boot, before it installs
  the engine and before Docker starts, so every session is patched to the repository's current
  packages before the gate, and nothing changes packages after it (runbook step 2). The
  installed versions therefore differ between sessions. Moving the image version is a
  reviewed re-pin.
- **OS disk export.** The implicitly created OS disk keeps Azure's default disk export policy;
  exporting it is an RBAC-gated operation (same control as above).
- **Quota.** What-if's preflight accepted `Standard_D2als_v6` on 2026-10-17 (and again on
  2026-10-18); a deployment-time quota change would show at `--apply`.
- **Tags are mutable, digests are not.** The registry keeps tags for the operator's
  convenience; admission and the tree accept digests only.

**Cost.** Deallocated outside builds, the push host bills its Standard SSD OS disk only (a few
USD a month). `Standard_D2als_v6` running costs roughly USD 0.08-0.10 an hour in the region
(estimate; check the pricing calculator). So a few build hours a month stay within the
story's USD 8-15 a month. **There is no auto-shutdown.** A VM forgotten in the running state
costs about USD 60-70 a month. An auto-shutdown schedule (`Microsoft.DevTestLab/schedules`)
was considered and not added (fix round 1, R8). That resource provider is not registered on
the subscription (read-only `az provider show`, 2026-10-18), registering it is an operator
decision, and the schedule would widen the resource inventory. Every runbook session ends
with `az vm deallocate`. The NIC, the subnet, the route table and the identity are free; the
firewall collection adds nothing to the firewall's fixed cost.

**Deviations from the story's approach.**

- **Size.** `Standard_D2als_v6`, not B1s/B2s. B1s and B2s are restricted for this
  subscription in swedencentral (`az vm list-skus`: `NotAvailableForSubscription`, read
  2026-10-18; the region itself lists them). The newer B-series families (Basv2, Bsv2) are
  not restricted but have a zero core quota on the subscription (what-if preflight
  `QuotaExceeded`, 2026-10-17). A B-series size after a quota grant is a one-line re-pin.
- **Build egress names.** "MCR plus the package index" is four names since fix round 1: MCR's
  two (its data subtree is the one wildcard, Microsoft-only), the OS package repository the VM
  needs for its container engine, and PyPI's file host, which the image builds install from by
  direct URL. No Docker Hub, no `pypi.org`.
- **`deploy.sh`.** It requires `FAP_POC_PUSH_HOST_SSH_PUBLIC_KEY` and checks the EncryptionAtHost
  feature before `--apply`. Since fix round 1 it also refuses `--apply` when the key differs
  from the deployed VM's. All three checks are covered by the stub-based tests.
- **WI#24 pin changed on purpose.** The sandbox registry now carries a role assignment
  (AcrPush for `id-fap-push`); it still has no AcrPull assignment and stays anonymous-pull.
- **Fix round 1 pin changes, each deliberate and named.** The build NSG's `Internet` :443 rule
  was replaced by four narrower rules (S-M3). `pypi.org` left `BUILD_FQDNS` and the DNS
  allowlist (S-M3). `snet-build` gained `defaultOutboundAccess: false` (S-L3). The push host VM
  gained customData, pinned by hash (S-M1). Its ordering gained the flow log (R10). The image
  check gained the ACA literal-template rule and the image-shaped scan (S-L1, R5). A new source
  check scans image literals (R4). The credential contract needed no exception for customData:
  its key is not credential-shaped and its base64 value matches no credential pattern. The
  decoded text is scanned on its own.
- **Fix round 2 pin changes, each deliberate and named.** The cloud-init is re-pinned (sha256
  `0488…` to `ed9e…`): `moby-buildx` added (N2), `daemon.json` staged and copied into place
  after the packages (N3), `tdnf -y update` first (N4), runcmd fail-fast, and the rules script
  no longer creates `DOCKER-USER` (N4). `PUSH_HOST_CLOUD_INIT_REQUIRED` gained two lines
  (`moby-buildx`, the chain check), `PUSH_HOST_CLOUD_INIT_FORBIDDEN` two (creating the chain,
  writing `/etc/docker/daemon.json` directly), and a runcmd order pin is new. The image check's
  any-key scan in ACA resources gained four rules (no expression-valued key, case-insensitive
  hosts, fail-closed on string-building expressions, `variables()` and passed parameters
  followed: N1, N6), and the source lint became case-insensitive (N6). The one exemption both
  gained, an ARM resource type name, is case-sensitive on `Microsoft.`, which the round-1
  lower-case pattern could never match, so it excuses nothing round 1 flagged. No pin was
  weakened. The runbook gate gained the marker, the `daemon.json` read-back, the `FORWARD`
  jump, the refused host-network build and the positive control.
- **Fix round 3 pin changes, each deliberate and named.** The `Microsoft.App/*` part of the image
  check is redesigned as an allowlist by construction (operator decision 2026-10-21; see the
  control mapping above). New pins: `ACA_EXPRESSION_ALLOWLIST` (eleven paths, exactly the tree's;
  WI#13 and any new ACA resource add theirs on purpose) and `ACA_LITERAL_POSITIONS`.
  `ACA_EXPRESSION_FUNCTIONS` narrows from five functions to three (`resourceId()` and
  `reference()` leave: no ACA resource in the tree calls either), and `_ARM_FUNCTION_CALL` reads
  dotted names, so `__bicep.variables()` is not `variables()`. Round 1's literal-JSON rule for
  `properties`, `template`, `containers` and `initContainers` is no longer a separate assertion:
  each of those positions is outside the allowlist, so an expression there fails the path rule,
  and `ACA_LITERAL_POSITIONS` pins that no allowlisted path may be one of them or lie above one.
  Seven existing mutations still fail `image_allowlist`, now on the path rule, so their expected
  messages changed: `wi27-image-hidden-in-expression`, `wi27-image-hidden-in-containers-expression`,
  `wi27-image-hidden-in-template-expression`, `wi27-image-split-by-concat-under-another-key`,
  `wi27-image-split-by-interpolation-under-another-key`, `wi27-image-in-a-variable-under-another-key`
  and `wi27-image-passed-by-main-under-another-key`. The SSH key's credential-scan exemption
  (`SSH_KEY_PARAMS`) holds in its own two templates only, main's `pushHostSshPublicKey` and the push
  host module's `sshPublicKey` with its deployment parameter (R-F6; mutation
  `wi27-ssh-key-param-outside-the-push-host-module`, which passed before). The probe image's
  `catalogue/images.json` entry gains the every-role note in its `purpose` (R-F4). No hash pin
  changed (the cloud-init is untouched) and no pin was weakened.
- **AB#36 hardening (WI#27 round-4 review findings), each a tightening with its own mutation.**
  Outside `Microsoft.App/*`, a value under an `image` key must be a string (the spec-pass test
  `test_req28_enforcement_does_not_depend_on_the_shape_of_an_image_value`). Rule 1 requires
  identifier keys, `ACA_KEY` (S-LOW-1). `MATCHER_SLIPS` gains a type-blind and an item-blind
  wrong matcher with one slip each (S-LOW-2, R-LOW-1). A new tree check, `case_folded_names`,
  requires that in every template the parameter, variable, output and resource symbol names,
  the (type, name) of each declared resource and the parameter names each module deployment
  passes are unique after case-folding. ARM matches all of them case-insensitively and the
  contract looks them up exactly, so for duplicates within one map the check no longer relies
  on compiler diagnostics (R-LOW-2), and for module names written as literals not on which of
  two modules ARM keeps (S-LOW-4: mutations
  `ab36-module-symbols-equal-after-case-folding`, `gatewayDns` renamed `DNSPOLICY` beside
  `dnsPolicy`, and `ab36-module-names-equal-after-case-folding`, both of which passed every
  tree check before; synthetic edits cover the maps the compiler refuses to emit twice). The
  SSH key's credential-scan exemption allows a description and nothing else in that
  parameter's metadata (S-LOW-3, `ab36-ssh-key-parameter-metadata-beyond-a-description`).
  `_check_image_allowlist` refuses types outside a reviewed list (S-LOW-5; see fix round 2
  below). `_build` parses the compiled JSON refusing a duplicate key or a NaN/Infinity
  constant; `poc/sandbox/images.py` refuses duplicate keys the same way, but not the
  constants. `_arm_eval` fails closed with an AssertionError on any `format()` it cannot
  evaluate exactly (an index past the arguments, which raised an IndexError before, a format
  item, a brace escape, an index in non-ASCII digits, an argument that is neither a string
  nor an integer). New negative
  tests: the `ACA_LITERAL_POSITIONS` loop, rule 1 and the no-expression rule on a followed value,
  and the `"iptables": true` cloud-init line (`ab36-cloud-init-docker-iptables-off`) (R-LOW-5).
  The wording fixes are R-LOW-3 (`tags` is not a scalar leaf) and R-LOW-4 (`_check_identities`
  sees inline references only). No pin was loosened.
- **AB#36 fix round 2 (review of round 1), each with its own mutation or test.** Not every
  change was a tightening: the name comparison of S2 below, which replaced round 1's, passed one
  compiled-only shape round 1 had failed (S10, restored in fix round 3).
  - `_build` itself is shown to parse strictly: `test_build_parses_the_compiled_json_strictly`
    stubs the compile to print a duplicate-keyed (or NaN-holding) subscription template, and
    `_build` must refuse it; with `_build` reverted to plain `json.loads` the test fails (R1).
    Round 2 planted a stub CLI first on PATH and made the test a template-access scope; since
    fix round 3 (S12) it replaces `subprocess.run` instead and needs no exemption.
  - Module parameters: `case_folded_names` also requires every parameter name a module is
    passed to be declared in its template with exactly that spelling, and the image check's
    parameter lookup fails closed on a passed name equal to the one it wants after case-folding
    but spelled otherwise, instead of reading the declared default (S1; synthetics
    `passed-parameter-spelled-otherwise` and `image-parameter-passed-spelled-otherwise`).
    Bicep refuses that shape (BCP089), so this no longer rests on the compiler either.
  - Names as ARM evaluates them (S2): a deployment (module) name must be a literal
    (`ab36r2-module-name-through-toupper`, `name: toUpper('fap-poc-dns-policy')` beside the
    real `fap-poc-dns-policy`); any other resource name may not call `toUpper()` or
    `toLower()` (`ab36r2-resource-name-through-tolower`); and resource names are compared
    after `_arm_eval` resolves them through variables and the literals the module is passed
    (`ab36r2-resource-names-equal-after-evaluation`, main passing the sandbox NSG the name of
    `nsg-fap-aca-infra` in capitals). Each passed round 1's `case_folded_names`. Round 2
    compared the evaluated names only; fix round 3 compares them both as written and as
    evaluated (S10, below).
  - Residual, deferred to AB#66 (S9, R7): a name `_arm_eval` cannot resolve is compared only as
    written, so a case clash its value would show is not seen. That covers a name built through
    a user-defined function (`__bicep.*`), `trim()` or any other function outside `_arm_eval`'s
    set (a `toUpper()` or `toLower()` one variable or one passed expression away included), a
    `reference()` output, `guid()` or `copyIndex()`, and a parameter whose passed value is not
    a literal (a `[variables(...)]` or `[parameters(...)]` in the passing template). In today's
    tree that leaves 17 of the 73 declared resource names compared as written only: the three
    identities, both registries, their private endpoints and zone groups, the storage account,
    the gateway DNS zone, record and link, the gateway DNS rule, and the three role
    assignments. Names are compared within one template at a time: two templates deploying one
    (type, name) into the same resource group are not compared at all. Each case-clash probe of
    these shapes in the round-2 reviews was caught only by another check (`network`,
    `dns_policy`, or `workspace` with `diagnostics`), not by this one.
  - The image check's type rule is an allowlist, `IMAGE_REVIEWED_TYPES`, exactly the types
    the tree declares (S3; see the REQ-28 row). It replaces round 1's `IMAGE_BEARING_TYPES`,
    which named ten known image-bearing prefixes and let every other type through.
  - `format()` indexes are ASCII digits only (S4). The image check ends by running
    `case_folded_names`, so the `@verifies REQ-28` test runs it too (S6). The spec-pass test
    requires the non-string rule's own message (S8).
  - Deferred to AB#66: a module parameter named `image` is refused with a misleading message,
    and a hyphenated tag key fails rule 1's identifier pattern (round-1 findings R2, CR1, R6).
- **AB#36 fix round 3 (review of round 2), each with its own synthetic mutation.**
  - `case_folded_names` requires the (type, name) pairs of each template's resources to be
    unique after case-folding both as written and as evaluated (S10). Synthetic
    `resource-names-equal-as-written-but-not-as-evaluated` (the sandbox NSG named
    `[parameters('NSGNAME')]` beside `[parameters('nsgName')]`, one parameter to ARM; Bicep
    refuses the source, BCP057) failed round 1's check, passed round 2's and fails again.
  - The image check runs `_check_push_host` after `case_folded_names`, so the `@verifies
    REQ-28` test holds the one VM to its exact property set (S11). Synthetics
    `push-host-user-data-runs-a-container`, `push-host-gallery-application` and
    `push-host-cloud-init-runs-a-container` (a `docker run alpine:3` through `userData`, a
    gallery application, and a runcmd line added to the pinned cloud-init) each passed round
    2's image check.
  - The strict-parse test stubs `subprocess.run` rather than planting a stub CLI file, so the
    tree-only guard's exemptions are back to what they were before AB#36 (S12).
  - A module deployment may not use `parametersLink`, and neither link key is admitted in
    another case (S13; synthetics `parametersLink` and `parametersLink-other-case`). Before,
    only a `KeyError` in `case_folded_names` stopped it.
  - Deferred to AB#66: name evaluation that fails closed (S9, R7, above) and a module passed no
    parameters, on which `case_folded_names` raises a `KeyError` (R8).


### Probe job and observation plan (WI#16)

The probe job exists so that the platform's real needs show up in the logs while `.` is
already Block (operator exception of 2026-10-10 to "no ACA jobs before WI#16 and WI#17").

**The job.** `job-fap-egress-probe` in `cae-fap-sandbox`, the only job definition in the
templates. Image `mcr.microsoft.com/azurelinux/base/core@sha256:d739e9f630a2e7d5ec02f88b8c5e567b8f44282a98dcb28072be33d859dbaa31`:
the linux/amd64 manifest of the `3.0` tag (index digest
`sha256:7292f2bcf52c3916758f1a45aba6e4dcb93f466027d7786900ea96c2d23c48e2`). Verified read-only
on 2026-10-15 in two ways: `docker buildx imagetools inspect mcr.microsoft.com/azurelinux/base/core:3.0`
lists it as the linux/amd64 manifest, and the MCR registry API returns it as the
`Docker-Content-Digest` of that manifest, which is also the sha256 of the manifest body. The
digest is pinned in `probeJob.bicep`, in the tree contract (`PROBE_IMAGE`) and, since WI#27,
on `catalogue/images.json`. The container
runs `sleep 120` and exits 0: no agent code, no lookups of its own. 0.25 vCPU and 0.5 GiB,
manual trigger, one replica, a 600-second timeout and no retries. No identity block, no
secrets, no registry credentials (MCR is anonymous and already reachable through both
layers; the private registries take pushes only from the push host, WI#27). It runs as
the image's default user (root): ACA jobs have no run-as setting, and the image runs nothing
but `sleep`.

**Schedule (at least 24 hours).** The operator starts executions with `az containerapp job
start -n job-fap-egress-probe -g rg-fap-agent-poc --subscription development-platfrom-st`:

1. right after the deployment (the first scale from zero, including the image pull through
   the firewall);
2. after at least one hour with no execution (a scale from zero after idle);
3. every few hours across the rest of the window, so periodic platform activity is covered;
4. a last execution at least 24 hours after the first.

The gateway app's start and a revision, private-registry pulls and Entra flows can only be
observed at WI#13's first deploy, so the logs get a second review then.

**Sources.** In `log-fap-sandbox-egress`: `DNSQueryLogs` (the Block entries) and the
firewall's `AZFWApplicationRule` and `AZFWNetworkRule` denies. In `log-fap-sandbox-console`:
the sandbox environment's `ContainerAppSystemLogs`. In `stfapflow<suffix>`: the flow log's blobs, if ACA traffic is
recorded at all (see the residuals). The first deploy's own failures, if any, belong to the
observation as well.

**Review.** Every new name is reviewed individually, whichever subnet asked for it, against
the parent rule and the endpoint classes of the WI#19 record. A name in a never-allowed class
(a wildcard or parent over a zone others can create names in, an external upstream on the
shared policy) is a new operator decision, not a quiet widening. Each accepted name is a
reviewed change to the template and the tree contract together (`EXPECTED_DNS_ALLOWLIST`,
`EXPECTED_FIREWALL_RULES`). The break-glass path is a targeted, reviewed Allow, never `.`
set back to Alert. If the observation shows the platform does not use
`packages.aks.azure.com`, it is dropped from both layers.

**Exit criterion: `acs-mirror.azureedge.net`.** It sits on an edge class customers can create
names in, so it is removed from both layers (the DNS allowlist and both firewall
collections, with the tree contract) unless `DNSQueryLogs` or `AZFWApplicationRule` show the
platform using it during the observation. The observation does not end with it still allowed
by default.

**Who may start executions.** `az containerapp job start` can override the image, command and
environment variables of a single execution, so a start right is a right to run arbitrary
code in the sandbox environment. Until WI#13 defines the dispatcher identity, no one but the
operator gets a job-start right (no role assignment in the templates grants one). Before
probe evidence is trusted, WI#13 verifies each execution's template by reading it back
(`az containerapp job execution show`): the pinned image digest, `sleep 120`, no environment
variables.

**After the observation.** The explicit-Deny test for `AzurePlatformIMDS`/`AzurePlatformLKM`
(see the residuals) uses the same probe executions. WI#13 then gates task dispatch on a
read-back of `.` as Block, the static-IP /32 pass, and the record's acceptance checks (or the
operator's recorded acceptance of those that did not pass).

### Decision record: platform egress vs task-code egress (WI#19)

Spike, 2026-10-10. This is desk research only. No Azure resources were created, and
nothing here has been observed on a deployment. The spike asks whether the firewall in
WI#16 can avoid allowing tenant-wide endpoints (Entra ID, registries, Azure Monitor) that
task code could also reach.

Sources are listed at the end of this section, all retrieved 2026-10-10. Each claim is
marked in one of three ways:
- **[S*n*]**: the cited source states it;
- **(inference)**: it is reasoning from those sources;
- **(unverified)**: no fetched source settles it, and a named acceptance check must.

WI#24 built this record's topology half (environments, subnets, NSGs, gateway DNS, sandbox
registry), and WI#16 built the firewall, routes, DNS policy, flow log and probe job. The
as-built tables are in *Azure runtime* above, which also lists where WI#16 departs from this
record (no empty `gateway-upstreams` collection, two separate capped workspaces, one for the
sandbox logs and one for the egress evidence, the IMDS/LKM Deny test staged as WI#32, the
gateway entry as its own rule), and two facts found while building it: Microsoft lists Azure
Container Apps as incompatible with VNet flow logs, and the subscription's Network Watcher
lives in `NetworkWatcherRG`.

**Finding: inside one environment, the subnet is the only documented boundary.**
- A workload profiles environment's subnet "hosts infrastructure components and user app
  containers" [S5].
- On the Consumption profile one subnet IP is shared by up to about ten replicas; on a
  Dedicated profile each node has one IP [S5].
- The platform dependencies that ACA lists for a firewall are required from that subnet
  [S1][S3].
- Azure Firewall matches on source address and, for application rules, on SNI [S7].
- The docs give no stable way to tell platform flows from app flows inside one subnet.
  So a firewall rule cannot reliably let the platform reach an endpoint while denying task
  code in the same environment (inference).

Separation has to come from topology (different subnets) or from removing the platform's
need for the endpoint.

**Answers to the spike's questions.**

- **(a) Which platform flows leave from the customer subnet.**
  - **Always** (with a UDR to a firewall, ACA requires them in all scenarios [S1]):
    - `mcr.microsoft.com` and `*.data.mcr.microsoft.com` (system images);
    - `packages.aks.azure.com` and `acs-mirror.azureedge.net` (Kubernetes and CNI binaries).

    "No MCR at runtime" is therefore not available.
  - **Only with the matching feature:**
    - managed identity: Entra ID (`login.microsoftonline.com`, `*.login.microsoftonline.com`,
      `*.login.microsoft.com`) and `*.identity.azure.net` [S1];
    - a public ACR: the registry, `*.blob.core.windows.net` and `login.microsoft.com` [S1];
    - Azure Monitor, "only when you're using Azure Monitor" [S3].
  - **Azure DNS** (`168.63.129.16`) is used as well. NSGs do not filter it unless a rule
    targets the `AzurePlatformDNS` tag, and the Consumption profile must be allowed to
    reach it [S3][S4].
  - **AKS-only names.** The underlying AKS list adds `*.hcp.<location>.azmk8s.io` and
    `management.azure.com` [S6]. ACA's own firewall list includes neither, but ACA requires
    that `*.hcp.<location>.azmk8s.io` stays resolvable [S4].
  - **Dapr and KEDA.** This PoC uses neither: jobs are started manually and have no scale
    rules. The fetched sources list no firewall requirement for either.
  - **Not settled by the docs (unverified):**
    - whether the `azure-monitor` log destination (our diagnostic setting) ships logs from
      the subnet or from the platform side;
    - whether the platform needs any AKS-only name through the firewall.

    The rollout below settles both.
- **(b) A separate environment for the sandbox jobs.** Yes.
  - Each environment needs its own dedicated, delegated subnet, minimum /27 [S5]. So
    sandbox jobs in their own environment have their own source range, and their firewall
    rule collection can differ from the gateway's.
  - The jobs reach the internal gateway app at the gateway environment's static IP.
  - That traffic stays in the VNet: the system route for the VNet range is more specific
    than `0.0.0.0/0` (inference). It never passes the firewall.
  - Names resolve through a private zone named after the gateway environment's default
    domain [S4].
  - The residual that the intra-subnet rule reaches the gateway app's replicas goes away.
    The sandbox-to-sandbox half of that residual stays (see the residuals below).
- **(c) Entra egress for a job without a managed identity.**
  - Not for the identity itself: the app identity endpoint (`IDENTITY_ENDPOINT`) is
    defined for apps that have a managed identity [S8].
  - **Image pull is the catch.** Pulling from our private registry with
    `id-fap-sandbox-pull` keeps the token away from task code, because its lifecycle is
    `None` [S8]. But the pull still needs Entra from the subnet: ACA lists
    `login.microsoft.com` for the registry scenario [S1].
  - The sandbox subnet only becomes Entra-free if its images are pulled without
    authentication. ACR supports that with anonymous pull (Standard and Premium,
    registry-wide, covering every repository) [S9]. See the operator question below.
- **(d) What the DNS allowlist must contain.** See the DNS resolver policy below. Its
  shape comes from four properties of Azure DNS resolver policy, formerly "DNS security
  policy" [S10]:
  - A rule covers the whole subtree: "if contoso.com is allowed … sub.contoso.com is
    allowed".
  - CNAME chains are chased.
  - One VNet can link only one policy, and that policy applies to every resource in the
    VNet.
  - `Block` and `Alert` both log; `Alert` also permits the query.

**Endpoint classes, and why tenant-wide ones matter.**

- **Microsoft-operated content endpoints:** `mcr.microsoft.com`, `*.data.mcr.microsoft.com`,
  `packages.aks.azure.com` and `acs-mirror.azureedge.net`.
  - They serve read-only Microsoft content (inference).
  - Two things remain open (unverified):
    - **Domain fronting.** Front Door has blocked SNI/Host mismatches (HTTP 421) on
      customer resources since November 2022, with enforcement rolling out from
      22 January 2024 [S11]. Whether the first-party front ends that serve MCR, and the
      edge behind `acs-mirror.azureedge.net` (a namespace customers can create names in),
      enforce the same thing is not documented. Nothing fetched covers
      `packages.aks.azure.com` either.
    - **Whether those two binary hosts sit inside the NSG tags.**
  - Treatment: both subnets allow them, as an accepted residual, provided WI#13's
    fronting tests pass. If the observation phase shows the platform does not use
    `packages.aks.azure.com` or `acs-mirror.azureedge.net`, they are dropped.
- **Entra ID:** `login.microsoftonline.com`, `login.microsoft.com`, their `*.` forms, and
  `*.identity.azure.net`.
  - It serves every tenant (inference). So task code can authenticate against an attacker's
    tenant and leak data through what that tenant records.
  - No SKU in the feature table offers tenant-restriction header injection [S7]. Path
    restriction to our tenant would need Premium URL filtering; URL filtering and TLS
    inspection are both Premium-only [S7], and filtering an HTTPS path presumably needs
    the TLS session opened (inference). Platform components would then have to trust the firewall's CA
    (inference).
  - Treatment: gateway subnet only. The sandbox subnet gets it only under option S1.
- **Wildcards over names customers can create:** `*.blob.core.windows.net`, `*.azurecr.io`,
  `*.in.applicationinsights.azure.com`, `*.ods.opinsights.azure.com`,
  `*.ingest.monitor.azure.com`, `*.hcp.<location>.azmk8s.io`, `*.servicebus.windows.net`.
  - An attacker creates a resource that matches the wildcard.
  - Treatment: never allowed through the firewall, from either subnet.
    `*.blob.core.windows.net` is not needed, because image layers come through the
    registry's private endpoint (data endpoint, WI#17).
  - If Azure Monitor turns out to need subnet egress, use an Azure Monitor Private Link
    Scope, with ingestion and query access modes both `PrivateOnly` and its endpoint IPs
    pinned in the NSG. Never use these wildcards. (The scope and its access modes are not
    in the fetched sources; check them when they are needed.)

**Recommended topology (changes WI#16's scope).**

- **Two internal workload profiles environments in the one VNet.**
  - The existing `cae-fap-agent-poc` on `snet-aca-infra` becomes the gateway's environment.
  - A new `cae-fap-sandbox` runs only the sandbox jobs. It uses the Consumption profile, is
    internal, has mTLS on and gets the same diagnostic setting.
  - It sits on a new delegated subnet `snet-aca-sandbox`, proposed as 10.40.2.0/26: 50
    IPs, about 250 Consumption replicas per the source's table [S5].
- **Azure Firewall Basic**, if the WI#13 fronting tests pass.
  - It has SNI-based application FQDN rules. It has no DNS proxy and no network-level FQDN
    rules, and its threat intelligence only alerts [S7].
  - `AzureFirewallSubnet` and `AzureFirewallManagementSubnet` (both /26) are proposed as
    10.40.3.0/26 and 10.40.3.64/26.
  - The VNet's DNS policy also governs the firewall's own lookups (inference). The
    observation phase must cover what the firewall itself resolves.
- **Route tables.** Both ACA subnets send `0.0.0.0/0` to the firewall's private IP, with
  gateway route propagation off [S2]. The WI#17 rule still holds: no route wider than /32 may
  cover the registry endpoints.
- **One NSG per subnet.** The current NSG's rules are written per prefix, and the new
  subnets must not inherit each other's allowances.
  - **Sandbox NSG, outbound:**
    - its own subnet, any port (ACA requires it [S3]);
    - the gateway environment's static IP as a /32 on TCP 443;
    - the sandbox registry endpoint's two IPs on 443;
    - `MicrosoftContainerRegistry` and `AzureFrontDoor.FirstParty` on 443;
    - `168.63.129.16` on 53, as a documentary rule only. Azure NSGs do not filter
      `168.63.129.16` or `169.254.169.254` unless a rule names the `AzurePlatformDNS`,
      `AzurePlatformIMDS` or `AzurePlatformLKM` service tag, and the wireserver ports are
      never filtered. So no NSG rule here limits DNS to port 53 or blocks IMDS; the
      host-local check below and WI#16's explicit-Deny probe settle what an ACA container
      can actually reach;
    - `DenyAllOutbound`.

    It has **no** `AzureActiveDirectory`, `AzureMonitor`, `Internet` or `AzureCloud` rule.
    Under S1, `AzureActiveDirectory` comes back.

    The two tag rules are **load-bearing**: the NSG checks the real destination IP before
    the UDR hands the flow to the firewall (inference: NSG rules apply before the next
    hop). That limits SNI tricks to those ranges. The
    rules are pinned exactly. If a platform host turns out to be outside both tags, the
    narrowest specific tag is added under review, never `Internet`.
  - **Sandbox NSG, inbound:** its own subnet, `AzureLoadBalancer` probes, `DenyAllInbound`.
  - **Gateway NSG:** today's rules, plus inbound from `snet-aca-sandbox` to the gateway
    environment's static IP /32 on TCP 443. Load-balancer address translation may mean the
    NSG sees a node address rather than the static IP (unverified). The first deploy's flow
    logs show which destination each NSG actually sees, and the /32 is pinned where it
    matches. If it matches only at the source, this rule becomes `snet-aca-sandbox` to
    `snet-aca-infra` on TCP 443 and 31443 (the internal load balancer's post-DNAT port)
    only: never `*` ports, never the `VirtualNetwork` tag.
  - **Private-endpoint subnet NSG (its own):** inbound from `snet-aca-infra` to .4/.5 on
    443, and from `snet-aca-sandbox` to the sandbox registry's .6/.7 on 443. Nothing else.
  - **Pinning the static IP.** `main.bicep` already outputs
    `containerAppsEnvironmentStaticIp`, so a second deployment pass can pin it. Until that
    pass runs, two things hold: the tree contract pins that the templates declare at most
    one app with ingress, in the gateway environment (WI#24 as built; WI#13 tightens it to
    exactly one, the gateway), and the sandbox rule may target the gateway prefix. That pin
    sees templates only; apps created outside them fall under the existing Azure Policy
    residual. Task dispatch is gated on the /32 pass (see the rollout).
- **Firewall rule collections.** Application rules only, HTTPS 443, one set per source
  subnet. Each gateway collection takes the source `snet-aca-infra`.

  | Collection | Source | Allowed FQDNs |
  |---|---|---|
  | `sandbox-platform` | `snet-aca-sandbox` | `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.aks.azure.com`, `acs-mirror.azureedge.net` |
  | `sandbox-entra` (option S1 only) | `snet-aca-sandbox` | `login.microsoft.com`, `login.microsoftonline.com`, `*.login.microsoftonline.com`, `*.login.microsoft.com`, `*.identity.azure.net` |
  | `gateway-platform` | `snet-aca-infra` | the four `sandbox-platform` FQDNs plus the five Entra FQDNs |
  | `gateway-upstreams` | `snet-aca-infra` | empty today |

  - The gateway needs the Entra FQDNs for its managed identity: its own image pull and its
    upstream credentials.
  - `gateway-upstreams` is empty because the catalogued MCP servers run inside the gateway
    container over stdio.
  - A final **deny-all** application rule collection at the lowest priority overrides any
    built-in default allowances; the effective rule set is read back after deployment.
    (Such built-in infrastructure allowances are not in the fetched sources; the explicit
    deny is cheap insurance.)
  - No network rules.
  - No subnet needs `management.azure.com`, because WI#13's adapter (`az containerapp
    job start/show`) is planned to run on the operator's machine, outside the VNet, and
    to call ARM from there. If the adapter moves into the gateway, `gateway-platform`
    gains `management.azure.com`, under review.
- **DNS resolver policy linked to the VNet.** A VNet takes only one policy, so both
  environments share it.
  - Priority 100, **Allow**: exact names, plus subtrees that we or Microsoft control and
    that no customer can create names in:
    - `mcr.microsoft.com`, `packages.aks.azure.com`, `acs-mirror.azureedge.net`;
    - `login.microsoftonline.com`, `login.microsoft.com`, `identity.azure.net`;
    - each registry's login and data names (`<registry>.azurecr.io`,
      `<registry>.swedencentral.data.azurecr.io`), and `privatelink.azurecr.io`;
    - the gateway environment's default domain;
    - the exact `hcp` names the platform is seen to resolve. Never the
      `hcp.swedencentral.azmk8s.io` parent: attackers can create AKS clusters under it,
      so whether names there exist, and what they resolve to, is a channel *into* the
      sandbox;
    - the exact CNAME-target names seen for the entries above. Never their parents. Each
      target's zone is reviewed: a target inside a customer-nameable zone
      (`trafficmanager.net`, `azurefd.net`) could be taken over if Microsoft retires the
      name.
  - **Stated exception: `privatelink.azurecr.io`.** Every registry has a public name under
    it, so it breaks the parent rule below. It is safe only because the private zone
    linked to the VNet answers for the whole subtree. The VNet link's resolution policy is
    pinned to the default (no fallback to internet resolution).
  - Priority 65000, **Block**: `.` (everything else).
  - **Parent rule.** Subtree matching makes every entry a whole subtree, so no entry may be
    a name, or a parent of names, that others can register or point. That rules out
    `azurecr.io`, `azureedge.net`, `azurefd.net`, `trafficmanager.net`,
    `cloudapp.azure.com`, `azurewebsites.net`, `core.windows.net`, `azmk8s.io`, and
    third-party CDN zones (`edgekey.net`, `akamaiedge.net`, `cloudfront.net`, `fastly.net`).
    A Traffic Manager or CDN name can be CNAMEd to an attacker's zone.
  - **No external upstream on the shared policy.** Any non-Microsoft zone's authoritative
    servers would receive the sandbox's queries for that subtree (inference). Before the
    first `gateway-upstreams` entry, the gateway moves to its own VNet (peered) with its
    own policy. This is decided before that upstream's catalogue PR.
  - The policy's logs go to the workspace through a diagnostic setting.
- **Rollout: Block from the first deployment, and never Alert while jobs can run.**
  - `.` is set to **Block** from the first deployment. `Alert` permits queries [S10], so an
    Alert window would leave DNS open to every image that runs during it.
  - The platform's real needs come from the Block log (`Block` logs the action [S10]) and
    from the firewall deny log. They are gathered with a dedicated **probe job**: a minimal
    image pinned by digest, with no agent code and no lookups of its own. WI#16 deploys it
    as the one named exception to "WI#13 must not run ACA jobs before WI#16 and WI#17
    have landed".
  - Observe for at least 24 hours. Include the gateway app's start and a revision, a
    scale-up from zero after idle, and whatever periodic platform activity occurs.
  - Observation sources: the DNS Block log, the firewall deny log and the
    `snet-aca-sandbox` flow logs. The flow logs would show flows the NSG drops, for example
    Entra or Azure Monitor if the platform needs them, which neither of the other logs
    sees, but only if VNet flow logs record ACA traffic, which Microsoft lists as
    unsupported (as built, WI#16: an open first-deploy check).
  - The probe image is a digest-pinned MCR image (on `catalogue/images.json` since WI#27).
    The platform can already pull it; the private registries hold nothing until the operator
    pushes from the push host (WI#27). Private-registry
    pulls, the gateway app's start and revision, and the Entra flows can only be observed
    at WI#13's first deploy, so the logs get a second review then.
  - The probe job has no identity block. It is the only job definition WI#16 deploys, and
    its image digest is pinned in the tree contract.
  - Review every name added to the VNet-wide policy individually, whichever subnet asked
    for it. A name in one of the never-allowed classes is a new operator decision, not a
    quiet widening.
  - WI#13 gates task (non-probe) job dispatch on three things:
    - a read-back showing `.` is `Block`;
    - a read-back showing the static-IP /32 pass has run;
    - the acceptance checks below having passed, or a recorded operator acceptance of the
      ones that did not.
  - The break-glass path is a targeted, reviewed Allow, never `.` set back to Alert.

**Operator question: how sandbox jobs pull their image.** This decides whether the Entra
residual can be removed from the sandbox subnet.

| Option | Sandbox subnet needs Entra? | Cost | Trade-off |
|---|---|---|---|
| **S2 (recommended):** a second Premium registry for sandbox images only, anonymous pull on it alone; jobs have **no identity block at all** | **No** | about USD 57/month (Premium plus endpoint) | Task code can pull every image in it. Only images every task may read go there, never gateway or MCP-server images. |
| S1: keep the one registry with managed identity pull (`id-fap-sandbox-pull`, lifecycle `None`) | **Yes** (`sandbox-entra` and `AzureActiveDirectory` stay) | none | Task code can authenticate to any tenant: the residual this spike was opened for. |
| S3: anonymous pull on the existing registry | No | none | Anonymous pull is registry-wide [S9], so task code also reads the gateway image and anything pushed later. |

The S2 registry details:
- **Settings.** It carries WI#17's pins and push-path rules: public network access
  disabled, trusted-service bypass `None`, export policy disabled, admin user off, no cache
  rules or credential sets, **no tokens or scope maps**. ACR tokens authenticate by
  password without Entra, and its endpoint is reachable from task code, so a token with
  push rights would let one task poison the images later tasks run.
- **Images.** Sandbox images are referenced by digest.
- **Endpoint.** Its private endpoint uses static IPs, for example 10.40.1.6/.7
  (`cidrHost` indexes 5 and 6 of the private-endpoint prefix).
- **Feasibility is unverified.** The docs do not say how anonymous pull behaves through a
  private endpoint with public access disabled [S9]. WI#13's first deploy must show a real
  anonymous pull through the endpoint, and a refused pull of the gateway image from the
  sandbox subnet.
- **Fallback.** If anonymous pull does not work, fall back to S1 with the operator's
  explicit acceptance of the Entra residual. Never enable public network access.

**Acceptance checks this record adds** (WI#16 deploys the probe job; WI#13 runs the checks
from inside a running sandbox job):

- **DNS: does blocking happen before recursion?** Use an operator-owned canary zone whose
  authoritative server logs queries. A check passes only with positive proof that the
  control saw the probe; without that it is inconclusive, never a pass:
  - `<nonce1>.canary.example` over UDP and over TCP 53, and `<nonce2>.c.canary.example`
    (the zone has `*.c CNAME mcr.microsoft.com`). Each must get no answer, must appear in
    the policy's Block log, and must leave no entry in the canary server's log.
  - A TLS ClientHello with SNI `<nonce3>.canary.example`, sent on TCP 443 to an address
    inside `MicrosoftContainerRegistry` or `AzureFrontDoor.FirstParty`. Only those
    addresses get past the NSG to the firewall. The firewall log must name `<nonce3>`, and
    the canary log must have no entry; this tests whether the firewall looks up names it
    is handed.
  - No Host-header probe: there is no HTTP rule, Basic does not terminate TLS, and the NSG
    drops port 80.
- **SNI and fronting:**
  - SNI `mcr.microsoft.com` sent to an address inside `AzureFrontDoor.FirstParty` that is
    not MCR. The NSG lets this reach the firewall. It must not reach the non-MCR service:
    either the firewall denies and logs it, or genuine MCR answers it (checked by
    certificate and content).
  - An allowed SNI with the Host header of an operator-owned Front Door endpoint, sent to a
    real MCR edge address. It must be refused (421 or failure). Repeat for
    `packages.aks.azure.com`. For `acs-mirror.azureedge.net`, use an operator-owned
    endpoint on the same `azureedge.net` edge class; if none can be made, the host stays
    unverified and is dropped unless the observation shows the platform needs it.
- **Host-local endpoints:** an IMDS token request (`169.254.169.254`) and a wireserver GET
  (`168.63.129.16` on 80 and 32526) must both fail. Default NSG rules cannot make them fail
  (see the sandbox NSG above), so WI#16's probe plan first tests explicit Deny rules for the
  `AzurePlatformIMDS` and `AzurePlatformLKM` tags on the sandbox NSG (not `AzurePlatformDNS`,
  which the platform needs), and whether ACA honours them.
- **Evidence:** VNet flow logs on `snet-aca-sandbox` show NSG-dropped attempts, for
  example a raw connection to an arbitrary internet IP, if they record ACA traffic at all
  (Microsoft lists ACA as unsupported; a WI#16 first-deploy check). The firewall log shows
  the attempts that reach the firewall, while its workspace is under its cap.

**If a check fails:**
- **DNS checks leak.** Either the operator explicitly accepts DNS tunnelling, or the design
  changes. One candidate is a DNS Private Resolver forwarding ruleset that sends `.` to a
  sinkhole, which acts before recursion by construction; its fit with the Consumption
  profile's need for Azure DNS has to be checked.
- **Host-local or evidence checks fail** (IMDS or wireserver answers; NSG drops are not
  visible in the flow logs). This is a blocker for WI#13's task dispatch until there is a
  design change or an explicit operator acceptance.
- **SNI or fronting checks succeed.** Either the operator explicitly accepts the risk, or
  the design changes. TLS inspection is not a drop-in fix: the sandbox collection's traffic
  is the platform's own pulls (inference).

**Evidence and attribution.**
- Attempts the NSG drops never reach the firewall (inference: NSG rules apply before the
  UDR next hop). They are visible only in VNet flow logs,
  which WI#16 therefore adds for `snet-aca-sandbox`.
- A source IP is shared by up to about ten replicas [S5], and presumably with platform
  components too (inference, per the finding above). So a deny
  record maps to a candidate set of tasks (source IP plus time window), not to one task id.
  WI#13's acceptance runs one job at a time, so the mapping is unambiguous between tasks.
  Platform-caused denies are separated using the probe job's baseline.
- Task code can generate DNS, firewall and flow log entries at will. They go to a workspace
  with a 1 GB/day cap, so one task could exhaust the cap and blind every log for the rest
  of the day. WI#16 sends these logs to a separate, capped workspace with an alert on the
  cap; an uncapped one would let task code drive unbounded ingestion cost. That keeps these
  logs from consuming the main workspace's cap, but it does not by itself protect the main
  workspace's app logs: the sandbox environment's console logs go there too (see the
  console-log residual under *Azure runtime*), so WI#16 also moves those to a separate
  capped workspace. One task can still exhaust a separate cap and blind the DNS and firewall
  tables for the rest of the day (as built, WI#16: the flow log writes to storage, not to a
  workspace, and the sandbox console logs have a third workspace). The alert detects
  this; it does not prevent it, so the residual stands either way. Raw VNet flow logs in
  their storage account are not subject to the Log Analytics cap, so they remain as
  evidence when it trips.
- VNet flow logs need Network Watcher and a storage account. By default Network Watcher
  lives in `NetworkWatcherRG`, outside the one-resource-group pin, and the tree contract
  forbids storage accounts today. The credential and public-access pins would apply to
  that storage account. (General Azure knowledge, not in the fetched sources; to check in
  WI#16.) Checked in WI#16: `NetworkWatcher_swedencentral` exists in `NetworkWatcherRG`, so
  the flow log goes there as the one pinned exception, and its storage account sits in the PoC
  group with the pins listed under *Azure runtime*. Microsoft's flow-log overview also lists
  Azure Container Apps as unsupported, which makes the evidence check below a first-deploy
  question.

**Residuals after the recommended topology.**

- **Content endpoints.** Task code can reach the four Microsoft-operated content endpoints.
  This is accepted, provided the fronting checks pass.
- **Blocking before recursion is unverified** until the DNS checks pass. Until then,
  assume DNS tunnelling (the channel the WI#12 residual names) is still possible.
- **Sandbox-to-sandbox reachability.** Concurrent sandbox jobs and the sandbox
  environment's platform components can still reach each other on any port: ACA requires
  intra-subnet traffic [S3]. "Sandbox jobs must not listen on any port" carries into WI#13,
  with a start-up check. One environment per trust domain would remove this, and is not
  proposed for the PoC.
- **The gateway's Entra egress.** The gateway subnet keeps tenant-wide Entra egress. Any
  code in the gateway container, including catalogued upstream servers (which have no
  process isolation from the gateway, see *MCP gateway*), can use it.
- **The cross-environment hop.** It loses ACA's environment-scoped mTLS, and the gateway
  serves plain HTTP today. WI#13 must put the gateway behind ingress on 443 with TLS that
  the sandbox trusts. The per-task binding must not rely on source IP, which up to about
  ten replicas share.
- **The DNS policy is VNet-wide.** A name allowed for the gateway also resolves from the
  sandbox subnet. This is harmless while the firewall blocks the connection and the zone is
  Microsoft-operated; the external-upstream rule above covers the rest.
- **Under S1,** the Entra residual stays on the sandbox subnet, and the operator would
  accept it explicitly.

**Effect on other items.**
- **WI#16** must be re-refined from this record before it is drained (done 2026-10-10; built,
  see *Azure runtime*). WI#24 has since
  built the second environment, its subnet and private DNS zone, the per-subnet NSGs, the
  static-IP second pass and the S2 sandbox registry (see *Azure runtime* above). The
  original list was:
  - the second environment, its subnet and its private DNS zone (the gateway environment's
    default domain, wildcard A record to the static IP, linked to the VNet);
  - the two firewall subnets (no NSG on them; the "one NSG per subnet" rule above covers
    the ACA and private-endpoint subnets), the per-subnet rule collections and the final
    deny-all;
  - the static-IP second pass;
  - the DNS policy with its diagnostic setting;
  - VNet flow logs and the log-cap decision;
  - the probe job and the Block-first observation;
  - under S2, the sandbox registry.

  The tree contract forbade all of these (a second NSG, a third subnet, public IPs,
  route tables, extra resource types), so its allowlists widen on purpose, with mutation
  cases; WI#24 did so for the environment, subnet, NSGs, DNS zone and registry.
- **WI#13 under S2.**
  - Sandbox jobs carry no identity at all, which replaces lifecycle `None`.
  - `id-fap-sandbox-pull` and the "AcrPull for exactly two identities" pin go away: one
    identity, one AcrPull.
  - The second registry's pins (WI#24) and its push path (the push host, WI#27) exist. What
    WI#13 still adds is pulling from it: a job image reference built from the registry's
    `uniqueString` name fails the image check closed until WI#13 extends it (see *Push host
    and image allowlist*, residuals).
  - WI#13's acceptance gains the checks above.
  - Its criterion (c) is reworded so the bypass record is the flow-log or firewall-log
    entry, attributed as described above.

**Sources** (all retrieved 2026-10-10):

- [S1] Use Azure Firewall with Azure Container Apps — https://learn.microsoft.com/en-us/azure/container-apps/use-azure-firewall
- [S2] Container Apps outbound traffic control with Azure Firewall (the UDR procedure: `0.0.0.0/0` to the firewall's private IP, "Propagate gateway routes: No") — https://learn.microsoft.com/en-us/azure/container-apps/user-defined-routes
- [S3] Securing a virtual network in Azure Container Apps (NSG rules) — https://learn.microsoft.com/en-us/azure/container-apps/firewall-integration
- [S4] Configure private endpoints and DNS for virtual networks in ACA environments — https://learn.microsoft.com/en-us/azure/container-apps/private-endpoints-with-dns
- [S5] Configure virtual networks in ACA environments (subnet) — https://learn.microsoft.com/en-us/azure/container-apps/custom-virtual-networks
- [S6] Outbound network and FQDN rules for AKS clusters — https://learn.microsoft.com/en-us/azure/aks/outbound-rules-control-egress
- [S7] Azure Firewall features by SKU — https://learn.microsoft.com/en-us/azure/firewall/features-by-sku
- [S8] Managed identities in Azure Container Apps (identity endpoint, `identitySettings` lifecycle) — https://learn.microsoft.com/en-us/azure/container-apps/managed-identity
- [S9] Anonymous pull access in Azure Container Registry — https://learn.microsoft.com/en-us/azure/container-registry/anonymous-pull-access
- [S10] Overview of DNS resolver policy — https://learn.microsoft.com/en-us/azure/dns/dns-security-policy
- [S11] Azure Front Door domain fronting blocking (Microsoft Q&A announcement thread, about customer Front Door resources) — https://learn.microsoft.com/en-us/answers/questions/1461316/take-action-to-stop-domain-fronting

## Technology choices

- **Python 3.12 + official `mcp` SDK** for gateway and agent stub (streamable HTTP
  between sandbox and gateway; stdio from gateway to catalogued servers, which is
  the only launch transport the catalogue accepts today).
- **Two sandbox substrates behind one interface** (SAD §12's local/central split,
  and input to SAD open decision #1 on runtime topology):
  - **Docker** (dev/test): a per-task `--internal` network whose only other member is
    the gateway is the egress control. Fast, free, offline — what `pytest` runs against.
  - **ACA Jobs** (production-shaped; templates as built through WI#16, per the WI#19
    decision record above): one Container Apps Job execution per agent task in the
    internal sandbox environment `cae-fap-sandbox`, on its own subnet; the gateway is an
    internal-only ACA app in the separate gateway environment. The sandbox subnet's NSG
    limits egress to its own subnet, the gateway (443), the anonymous-pull sandbox
    registry's private endpoint, DNS and the two ACA image tags; its route table sends the
    rest to Azure Firewall Basic, which allows only the platform FQDNs, and the VNet's DNS
    resolver policy blocks every name outside an exact allowlist (see *Azure runtime*,
    residual risks, for what stays open). Managed identity, no stored credentials. Subscription:
    `development-platfrom-st`, dedicated resource group.
- **Bicep** for all Azure resources (a subscription-scoped `main.bicep` that creates
  the one RG, and RG-scoped modules for the VNet with its per-subnet NSGs and route
  tables, the two ACA environments, the gateway environment's private DNS, the two
  registries, the three Log Analytics workspaces, managed identities, the firewall, the DNS
  resolver policy, the flow-log storage and the probe job, plus the flow log in
  `NetworkWatcherRG`; see *Azure runtime* above). `infra/**` is a gated path in
  `.claude/gate.json`.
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
