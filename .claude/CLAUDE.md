# Project: LF Federated Agentic AI — PoC

PoC for the *Federated Agentic AI Platform Security Architecture Document* (SAD v0.1,
kept as `docs/security-architecture.md`). First slice: **sandboxed agent execution +
approved-MCP-only integration** (SAD §6 runtime isolation, §7 controlled tool plane).
Everything runs locally — Docker for sandboxes, a mock model/tool plane, no Azure.

## Stack
- Python 3.12+ (containerized), official `mcp` SDK for gateway + agent stub
- Docker Desktop for ephemeral sandboxes (non-root, resource limits, default-deny egress)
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
- none yet — add ruff when poc/ gains Python code, then record it here and in
  `.claude/gate.json` `verify_allowlist`

## Local Dev Setup
- Requires: Docker Desktop running, python3, jq
- Note: the Claude Code session sandbox blocks the Docker socket — docker commands
  need a sandbox-exempt run or the user's own shell

## Gotchas & Patterns
- `catalogue/` is the MCP allowlist — it IS the trust boundary the PoC demonstrates.
  Never add an MCP server entry outside tracked work.
- Sandbox containers must never receive long-lived credentials; the gateway holds them.

## Agent Overrides
- Run security-reviewer on any change touching `catalogue/**` or sandbox egress
  configuration, regardless of diff size.
