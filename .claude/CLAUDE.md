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
- **Target state, in force once WI#38's outward steps complete.** Host: GitHub, private,
  `pokerslice/LF_Federated_Agentic_AI`, with an `origin` remote and the `protect-main`
  ruleset applied. `forge.env` already names the **github adapter** (`FORGE_PLATFORM=github`,
  `FORGE_GITHUB_OWNER`, `FORGE_GITHUB_REPO`; coordinates only).
- **Current state:** the outward steps have not run. This clone has no remote, no ruleset
  is applied, and `main` is unprotected, so forge operations through the github adapter
  cannot land anything yet.
- The ruleset is kept as code in `.github/rulesets/protect-main.json`: a PR is required,
  with 0 required approving reviews; the `quality` check is required, with the strict
  up-to-date policy; force-push and deletion are blocked; there are no bypass actors.

## Delivery Path
**Target delivery path, in force once WI#38's outward steps complete.** Until then GitHub
enforces none of it: the workflow has never run on GitHub, and the ruleset is not applied.
- In the target state, changes land on `main` only through a PR whose required `quality`
  check is green. `.github/workflows/quality.yml` runs a pinned actionlint over every
  workflow, then ruff, then the full pytest suite (Docker-backed and infra suites included).
- `tests/conftest.py` fails a session, locally and in CI, when it detects any of these:
  - a skip whose exact node id is not in `tests/ci_skip_allowlist.json`;
  - any xfail outcome;
  - a deselection reported through `pytest_deselected`;
  - a `-m`, `-k`, `--deselect`, `--ignore` or `--ignore-glob` option;
  - its gate plugin being blocked or unregistered;
  - a session that would pass but reports fewer outcomes than it collected;
  - any `conftest.py` other than `tests/conftest.py` being registered;
  - on a whole run, a `test_*.py` under `tests/` that contributed no collected item.
- In CI mode (`LF_POC_APPLY_CI_SKIPS=1`), `tests/conftest.py` refuses to run unless the
  invocation matches the workflow's Test step. That means the exact arguments `-q -rs` from
  the repo root, `pyproject.toml` as the ini file, no `-o` beyond what the pinned `addopts`
  sets, and no collect-only. `PYTEST_ADDOPTS` and `PYTEST_PLUGINS` must be empty, only the
  locked entry-point plugins may load, and the sentinel path must be fresh. It writes the
  sentinel at a clean session end. The Test step then fails unless that sentinel exists and records every collected
  test as passed or as an allowlisted skip, which catches `os._exit` and other early exits.
- The CI skip allowlist holds exactly two tests, pinned in `tests/test_repo_hosting.py`.
  Only the CI run skips them: one azure test (the live subscription what-if) and the
  harness forge-loader test (the runner has no `~/.claude`).
- **CI holds no credential beyond the read-only job `GITHUB_TOKEN`** (`contents: read`;
  the checkout does not persist it). There are no Actions or environment secrets, no
  `id-token`/OIDC, no GitHub expressions and no Azure login. `tests/test_repo_hosting.py`
  loads every workflow with a strict loader and checks it against an allow-list. Azure-marked
  tests stay on the skip allowlist. Automated Azure access is managed identity only; the
  operator's own `az login` stays on the operator's machine.
- This repo has **no integration queue**. That is an explicit deviation from the
  regulated governance rung, which prescribes `landing: queue`, pending dotfiles AB#666.
- Deferred residuals, accepted by the operator:
  - (a) **S2: the required check is defined by the PR it judges.** A PR can change what
    `quality` runs, and its own run then judges it. It can do so through the workflow,
    `tests/conftest.py`, the allowlist, a new `conftest.py`, the pyproject pytest settings,
    a second workflow, or code the tests import. Code running inside the pytest session
    (tests and anything they import) can also rewrite reports or the gate in process, and
    the gate cannot detect that. The ruleset requires 0 approving reviews, so independent
    review is a step in the harness process, not a rule GitHub enforces at merge. Deferred
    to WI#40.
  - (b) **S1: forge authority.** Drain and forge operations run with the operator's own
    admin-scoped `gh` session, not a least-authority token. That session can edit or
    delete the `protect-main` ruleset. Deferred to dotfiles AB#810.
  - (c) **M4: the workflow has not yet run on GitHub.** The ruleset is applied only after
    a green `workflow_dispatch` run on the pushed branch. That run must show the actionlint,
    Docker and Bicep steps passing, and only the two allowlisted skips. Until then, a
    required check that is invalid or never reports would leave `main` unmergeable with no
    bypass actor.
- **WI#38 is not Done when it lands.** It is Done only after the outward steps are verified:
  a green `quality` run on the proving PR, and a direct push to `main` rejected. This
  section and Repo Hosting are then updated to the in-force state, under tracked work.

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
