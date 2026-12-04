# Developer Guide

- [Project Setup](#project-setup)
- [Quality Gates](#quality-gates)
- [Lint and Format Policy](#lint-and-format-policy)
- [Dependencies](#dependencies)
- [Running Individual Tests](#running-individual-tests)
- [CI](#ci)
- [Releasing](#releasing)

## Project Setup

Install Python 3.14, Make, and
<a href="https://docs.astral.sh/uv/getting-started/installation/" target="_blank" rel="noopener noreferrer">uv</a>
**0.13.10** (pinned in `pyproject.toml`; `.python-version` selects Python).

```bash
make install   # sync .venv from uv.lock, including dev tools
make py-qa     # run all quality gates
```

No environment activation is needed; Make uses `uv run --locked`. `make help` lists all targets; `make clean` removes `.venv` and tool caches.

If `uv` fails with `invalid peer certificate: UnknownIssuer` behind a corporate proxy, point `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to a CA bundle that includes your proxy certificate.

For the Security solution, see [Running Locally](src/security/README.md#running-locally)
and the domain language in [CONTEXT.md](src/security/CONTEXT.md).

## Quality Gates

Local runs and pull-request CI use the same Make targets.

| Command | Purpose |
|---|---|
| `make py-qa` / `make all` | Run every gate below |
| `make lint` | Ruff lint, security (`S`), and complexity (`C90`, max 10) checks on `src/` |
| `make format` | Ruff format check on `src/` (no rewrite) |
| `make typecheck` | mypy |
| `make unit-test` | pytest with at least 80% source coverage (`MIN_COVERAGE` in `Makefile`) |
| `make py-audit` | `uv audit --locked` of runtime and dev dependencies |
| `make lock-check` | `uv.lock` is current and has no private index URLs |
| `make fix` | Apply Ruff fixes and formatting to `src/` (modifies files); also `make lint-fix`, `make format-fix` |

`make py-qa` never modifies files. For an HTML coverage report, run
`uv run --locked pytest tests/ --cov=src --cov-report=html` and open `htmlcov/index.html`.

## Lint and Format Policy

- Ruff is the only linter and formatter. Configuration is in `pyproject.toml`: Python 3.14, 120-character lines, Google-style docstrings.
- Ruff applies to `src/` only. Tests are excluded, so do not reformat them or add annotations/docstrings only to satisfy production rules. They still run in full with pytest and count toward coverage.
- Do not disable security or complexity rules globally; justify any exception narrowly.
- mypy keeps its existing policy (tests are not checked).

## Dependencies

Runtime packages go in `[project.dependencies]`, dev and test tools in `[dependency-groups.dev]`.
After changing either:

```bash
make lock      # resolves against public PyPI
make install
make py-qa
```

Commit `pyproject.toml` and `uv.lock` together; never commit private index URLs or credentials.
Always use `make lock`, never bare `uv lock`, so the lock resolves against public PyPI.
Dependabot updates both. To fix a vulnerable package, run `uv lock --upgrade-package PACKAGE`.
A failed or unreachable audit is a failed check. `uv audit` is experimental in the pinned uv version.

## Running Individual Tests

```bash
uv run --locked pytest tests/security/test_config.py -q
uv run --locked pytest tests/security/test_config.py -k validate -q
```

A global fixture blocks real `gh` subprocess calls; mock external operations.

## CI

`.github/workflows/check_python.yml` runs on pull requests, pushes to `master`, and manual dispatch.
A `detect-py-changes` job (`dorny/paths-filter`) detects Python, dependency, Make, setup-action, and related workflow changes.
When they change (always on manual dispatch), the `Quality Gates` job sets up uv with the shared `setup-python-env` action
and runs `make -k py-qa`; `-k` keeps going after a failed gate, so one run reports every violation.
Otherwise it is skipped. The final **CI Success** job fails if detection or the gates fail;
require this single check in the branch ruleset.

The reusable AquaSec workflow uses the same lock but installs runtime dependencies only.

## Releasing

This project uses GitHub Actions for deployment draft creation. The deployment process is semi-automated by a workflow defined in `.github/workflows/release_draft.yml`.

- **Trigger the workflow**: The `release_draft.yml` workflow is triggered on workflow_dispatch.
- **Create a new draft release**: The workflow creates a new draft release in the repository.
- **Finalize the release draft**: Edit the draft release to add a title, description, and any other necessary details.
- **Publish the release**: Once the draft is ready, publish the release to make it publicly available.
