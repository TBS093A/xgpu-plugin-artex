# xgpu-plugin-artex

An out-of-process security plugin of the xgpu platform (Core is `TBS093A/xgpu-backend`):
- **Artex** runs offensive security engagements within an approved scope.
- **Pod-Artex** does pod-level defense: telemetry, triage and bounded defensive actions.

It requires `xgpu-infra` (never inherits `infra:destroy`) and does not depend on `xgpu-harness`.
Core calls it over the plugin contract: `POST /operations/execute` with a delegation token, plus
`GET /manifest` and `GET /health`.

## Layout

- `xgpu_artex/engagement.py`: engagements, scope revisions, budgets and the emergency stop
- `xgpu_artex/findings.py`: hypotheses vs confirmed findings, and their validation
- `xgpu_artex/pod_defense.py`: signed telemetry, shadow-mode triage, and defensive actions bounded
  by blast radius and TTL
- `xgpu_artex/eval_lab.py`: reproducible red/blue quality gates
- `xgpu_artex/delegation.py`: delegation token verification (fail-closed)
- `xgpu_artex/app.py`: FastAPI. It maps manifest operations to use cases and errors to HTTP.

## Rules

1. **Fail closed.** The plugin starts only with `XGPU_DELEGATION_SECRET` and
   `XGPU_ARTEX_EMITTER_SECRET`. Every operation verifies the token's audience, project and scopes.
   The insecure dev mode is for local development only and is ignored in production.
2. **Scope is law.** Nothing acts outside the engagement's current scope revision. Budgets and the
   emergency stop live out of band: the plugin enforces them, never a model or a prompt. Every
   artifact that runs passes digest-pinned admission (SEC08).
3. **A hypothesis is not a finding.** Only validated evidence becomes a confirmed finding.
4. **Bounded defense.** Every defensive action has a blast-radius limit and a TTL, and shadow mode
   only recommends. Emitted reactions are signed.
5. **Manifest and code move together.**
   - Every manifest operation has a handler.
   - The `ui` block names only declared operations.
   - The manifest version equals the `pyproject.toml` version.
   - Core `develop` accepts the manifest.
   `tests/test_manifest_contract.py` checks all four.
6. **Tests with every change.** They run without Core (`conftest.py` enables the dev mode).

## Commands

```bash
pip install -e ".[dev]"
pytest --cov=xgpu_artex --cov-report=term     # CI fails below COVERAGE_MIN (pre-merge.yml)
ruff check xgpu_artex tests
XGPU_CORE_SRC=../xgpu-backend/application_v2 pytest tests/test_manifest_contract.py
```

## Workflow

- `ci-gate.py`, `build-pr-comment.py` and `ci-shared.py` come from
  [TBS093A/xgpu-ci](https://github.com/TBS093A/xgpu-ci), pinned in `.github/ci-shared.lock`.
  Never edit them here: the `shared-ci` check fails on that. Change them in xgpu-ci, then run
  `python3 ci-shared.py update <commit>`. This repository's rows of the PR comment table are in
  `.github/ci-gates.json`.
- Branch from `develop` (`feat/…`, `fix/…`, `chore/…`). PRs target `develop`, and commits follow
  Conventional Commits with a scope.
- `pre-merge` is the gate. It runs gitleaks, Trivy fs, ruff, pytest with a coverage floor, the
  manifest contract against Core `develop`, and an image build with a smoke test.
- Core's CI validates the manifest of this repo's **latest release** (`plugin-manifests` job in
  xgpu-backend).
- The PR description says what changed and why it was done this way. `/review` runs the
  `reviewer` subagent on the diff.
