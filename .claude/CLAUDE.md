# Project: LF Federated Agentic AI — PoC

PoC for the *Federated Agentic AI Platform Security Architecture Document* (SAD v0.1,
kept as `docs/security-architecture.md`). First slice: **sandboxed agent execution +
approved-MCP-only integration** (SAD §6 runtime isolation, §7 controlled tool plane).
Everything runs locally — Docker for sandboxes, a mock model/tool plane, no Azure.

## Stack
- Python 3.12+ (containerized), official `mcp` SDK for gateway + agent stub
- Two sandbox substrates behind one interface: Docker (dev/test, default for pytest)
  and Azure Container Apps Jobs (production-shaped; one job execution per task)
- Bicep for Azure infra (`infra/`); subscription `development-platfrom-st`,
  auth via `az login` (active session, kjell@tillstrand.com)
- pytest for tests; bash for thin runner scripts

## Work Item Source
- Mock board (`board.env`, `BOARD_PLATFORM=mock`) — state in `.claude/mock-board.json`
  (git-ignored, machine-local by design)

## Repo Hosting & Git
- No remote yet. Forge is the **mock adapter** (`forge.env`, `FORGE_PLATFORM=mock`):
  propose → checks → land cycles are file-backed and offline. Swap to `github` when
  the repo gets a remote.

## Test Command
- `pytest` (from repo root; suites live under `tests/`)

## Lint Command
- `ruff check poc tests` (from repo root; config in `pyproject.toml` `[tool.ruff]`,
  ruff pinned exactly in its `lint` dependency group)

## Local Dev Setup
- Requires: Docker Desktop running, python3, jq
- Note: the Claude Code session sandbox blocks the Docker socket — docker commands
  need a sandbox-exempt run or the user's own shell

## Gotchas & Patterns
- `catalogue/` is the MCP allowlist — it IS the trust boundary the PoC demonstrates.
  Never add an MCP server entry outside tracked work.
- Sandbox containers must never receive long-lived credentials; the gateway holds them.
  On ACA that means managed identity only — no connection strings in job env vars.
- `infra/**` must be added to `.claude/gate.json` protected paths in the same PR that
  first creates `infra/` (gate.json is itself gated, so this happens under the infra
  story's work-item context).
- `az` CLI writes command logs under `~/.azure` — inside the session sandbox that
  write is denied and even read-only `az` calls fail; run az sandbox-exempt.
- `tests/**`, pytest config, harness config and mock state are protected (WI#22) —
  edits need a work-item context.
- Mock board gap: `update_item --field System.Description=` does NOT update the item's
  `.description` (stale-body hazard on re-refine); fixed by direct state patch
  2026-09-29 — pending mechanism: mock.sh fix + conformance test in dotfiles-claude.

## Agent Overrides
- Run security-reviewer on any change touching `catalogue/**` or sandbox egress
  configuration, regardless of diff size.
