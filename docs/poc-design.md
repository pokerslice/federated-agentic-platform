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

## Technology choices

- **Python 3.12 + official `mcp` SDK** for gateway and agent stub (streamable HTTP
  between sandbox and gateway; stdio or HTTP from gateway to catalogued servers).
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
