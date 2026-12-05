# Project: Federated Agentic Platform — PoC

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
- **In force since 2026-10-30 (WI#38).** Host: GitHub, private,
  `pokerslice/federated-agentic-platform` (renamed 2026-12-01), with an `origin` remote
  and the `protect-main` ruleset applied (GitHub ruleset id 26195543). `forge.env` names
  the **github adapter**
  (`FORGE_PLATFORM=github`, `FORGE_GITHUB_OWNER`, `FORGE_GITHUB_REPO`; coordinates only).
- The ruleset is kept as code in `.github/rulesets/protect-main.json`: a PR is required,
  with 0 required approving reviews; the `quality` check is required, with the strict
  up-to-date policy; force-push and deletion are blocked; there are no bypass actors.
  The live ruleset matched the file when it was applied (2026-10-30); GitHub adds its own
  defaults for fields the file leaves unset (all three merge methods allowed, among others).
  It can drift: see residual (b).

## Delivery Path
**In force since 2026-10-30 (WI#38); GitHub enforces it through the `protect-main` ruleset,
subject to residuals (a) and (b) below.**
- Changes land on `main` only through a PR whose required `quality`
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
- In CI mode (`FAP_POC_APPLY_CI_SKIPS=1`), `tests/conftest.py` refuses to run unless the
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
    a second workflow, or code the tests import. The lint step's controls move the same
    way: a PR can change `[tool.ruff]` together with `EXPECTED_RUFF_TABLE` in
    `tests/test_lint_tooling.py`, or `requirements-lint.txt` together with the pyproject
    `lint` group. Code running inside the pytest session (tests and anything they import)
    can also rewrite reports or the gate in process, and the gate cannot detect that. The
    ruleset requires 0 approving reviews, so independent review is a step in the harness
    process, not a rule GitHub enforces at merge. Deferred to WI#40.
  - (b) **S1: forge authority.** Drain and forge operations run with the operator's own
    admin-scoped `gh` session, not a least-authority token. That session can edit or
    delete the `protect-main` ruleset. Deferred to dotfiles AB#810.
- **M4 is closed.** M4 was the risk that a required check which is invalid or never reports
  leaves `main` unmergeable with no bypass actor. The ruleset was applied only after green
  `quality` runs showed every step passing (actionlint, Bicep CLI, Docker, Lint, Test) with
  only the two allowlisted skips: `workflow_dispatch` runs 40635663981 (@eaa95aa) and
  40644851640 (@56f283d) on `feat/reproducible-agent-image`, `pull_request` run 40753130446
  on PR #1 (@aaf0961, the same tree as `main` @82a01a1), and push run 41028136390 on `main`
  @82a01a1. The standing form of the risk remains: if `quality` stops reporting for a reason
  a PR cannot fix (an Actions outage, Actions disabled), the only way back is the operator's
  admin session editing the ruleset (residual (b)). A defect in the workflow or tests can be
  fixed by a PR, because its own run uses its own workflow (residual (a)).
- **Proof that GitHub enforces the ruleset (WI#38, 2026-10-30):**
  - PR #2 was deliberately red (a lint failure, run 41032285265). Merge was refused ("the
    base branch policy prohibits the merge") and it was closed unmerged.
  - PR #3, which carries this section, merged with plain `gh pr merge` after its `quality`
    check passed, without `--admin`.
  - A direct push of a new commit to `main` was rejected with GH013: "Changes must be made
    through a pull request" and "Required status check 'quality' is expected".

## Test Command
- `pytest` (from repo root; suites live under `tests/`)

## Lint Command
- `ruff check --no-cache poc tests` (from repo root; config in `pyproject.toml`
  `[tool.ruff]`, ruff pinned exactly in its `lint` dependency group). The explicit paths
  are part of the command: with `exclude = []` a bare `ruff check` walks the whole tree,
  `.venv` and `.claude/worktrees/` included, and is not supported. `--no-cache` because
  ruff's cache keys on a file's mtime: a file rewritten with its old mtime restored is
  passed from the ungated `.ruff_cache/` unread. CI lints a fresh checkout, so its Lint
  step keeps `ruff check poc tests`.
- Install the linter from hashes only (WI#37):
  `pip install --require-hashes --only-binary=:all: -r requirements-lint.txt`.
  `requirements-lint.txt` pins the same ruff as the `lint` group, with the sha256 of
  every macOS and manylinux wheel; `tests/test_gateway.py` fails if the two disagree.
  Only those wheels are hashed, so the install fails on musllinux (Alpine), Windows and
  `linux_armv6l`: no wheel ruff publishes for those platforms has a listed hash.
  CI still installs ruff by version only until WI#41 switches it.
  <!-- DEFERRED: AB#65 (S3, M1) — CI hash-pin owner -->
- `[tool.ruff]` sets `respect-gitignore = false` and `exclude = []`, so ruff checks every
  `*.py` under `poc/` and `tests/`. No ignore file (`.ignore`, `.gitignore`, git's exclude
  files, including one above the repo root such as `.claude/worktrees/.ignore`, which the
  gate cannot protect) and no built-in exclude (`dist`, `venv`, `.venv`, ...) drops one.
  It also sets `target-version = "py312"`, so the syntax ruff accepts does not follow
  `requires-python`, which sits outside the table.
  `tests/test_lint_tooling.py` pins the whole `[tool.ruff]` table and fails on any other
  ruff config at the repo root or under `poc/` or `tests/`, tracked, untracked or
  git-ignored (a `ruff.toml`, a `.ruff.toml`, a nested `pyproject.toml` with
  `[tool.ruff]`), which would replace it. PGH004 rejects a blanket `noqa`. The same test
  fails on any occurrence of `PGH004` (any case) in a file ruff lints there, since a
  `noqa` naming it, even joined to another code (`E501PGH004`), switches that off, and on
  any `.ipynb` there. Two in-file residuals are left to the edit gate on `**/*.py`: a
  suppression comment naming specific codes (`# noqa: X`, `# ruff: noqa: X`,
  `# ruff: ignore[X]`, `# ruff: disable[X]` ranges) still silences those rules, and an
  isort action comment, which names no code and which PGH004 does not flag, switches off
  or narrows import sorting (I001): `# isort: skip_file` for the file, `# isort: off` up
  to `# isort: on`, `# isort: skip` for one statement, `# isort: split` between blocks,
  and each in its `# ruff: isort:` form.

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
- `tests/**`, pytest config, harness config and mock state are protected (WI#22), as
  are every `.gitignore`, `.gitattributes` and `.gitmodules`, any `.git` below the
  root and any file named `HEAD`, ruff config, every `.ignore`, `.rgignore` and
  `.fdignore` (ripgrep- and fd-based search honour them; ruff stopped reading `.ignore`
  in WI#37),
  dependency and interpreter pin and tool files (requirements/constraints, uv, pip,
  Pipfile, poetry, pdm, pylock, `.python-version`, `.tool-versions`, `runtime.txt`),
  Python modules at any depth (`**/*.py` and compiled forms), root `*.egg-info/**` and
  `*.dist-info/**`, and `docs/**` (WI#29) — edits need a work-item context.
  `.claude/gate.json` is the authoritative list; `tests/test_governance.py` pins a
  required subset of it (`tests/test_infra.py` pins `infra/**`, and
  `tests/test_lint_tooling.py` the lint entries), so an entry outside those subsets can
  be dropped without a test failing. The governance test also fails on any nested
  repository (a submodule, or a directory holding a `.git` or a `HEAD`) outside
  `.claude/worktrees/`, and on an interpreter running from inside the repo anywhere but
  its git-ignored root `.venv`.
- Gate residual (dotfiles AB#747, harness scope): the hook allows every write whose
  git toplevel lookup fails. That covers any path inside the root `.git/` (appending
  `bare = true` to `.git/config` turns the gate off for the whole repo) and any path in
  or below a directory that holds a planted `.git` git cannot open. The `**/.git` entries stop the edit tools
  planting one, but the `.git/` route stays open until the hook is fixed.
  A bare-repository layout (`HEAD` beside `objects/` and `refs/`) fails the lookup the
  same way without any `.git`; `**/HEAD` stops the edit tools writing one (WI#29).

## Agent Overrides
- Run security-reviewer on any change touching `catalogue/**` or sandbox egress
  configuration, regardless of diff size.
<!-- DEFERRED: AB#64 (CR1, R3) — prose-reflow -->
