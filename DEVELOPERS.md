# Developer Guide

- [Project Setup](#project-setup)
- [Quality Gates](#quality-gates)
- [Lint and Format Policy](#lint-and-format-policy)
- [Dependencies](#dependencies)
- [Running Individual Tests](#running-individual-tests)
- [CI](#ci)
- [Releasing](#releasing)

## Project Setup

Install Make and
<a href="https://docs.astral.sh/uv/getting-started/installation/" target="_blank" rel="noopener noreferrer">uv</a>
**0.13.7 or newer 0.13.x**. uv downloads the Python version selected by `.python-version` if needed.

```bash
make install   # sync .venv from uv.lock, including dev tools
make qa        # run all quality gates
```

No environment activation is needed; Make runs tools through uv. `make help` lists all targets.

If `uv` fails with `invalid peer certificate: UnknownIssuer` behind a corporate proxy, point `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to a CA bundle that includes your proxy certificate.

For the Security solution, see [Running Locally](src/security/README.md#running-locally)
and the domain language in [CONTEXT.md](src/security/CONTEXT.md).

## Quality Gates

Local runs and pull-request CI use the same Make targets.

| Command | Purpose |
|---|---|
| `make qa` | Run required quality gates |
| `make lint` | Ruff on `src/`, including security and complexity (max 10); correctness checks (`F`, `E9`, `B`) on `tests/` |
| `make format` | Ruff format check on `src/` (no rewrite) |
| `make typecheck` | mypy |
| `make unit-test` | Full pytest suite with at least 80% source coverage |
| `make audit` | Audit runtime and dev dependencies |
| `make lock-check` | Check that `uv.lock` is consistent with the project configuration |
| `make fix` | Apply Ruff fixes and formatting (modifies files); also `make lint-fix`, `make format-fix` |

`make qa` never modifies files. For an HTML coverage report, run
`uv run --locked pytest tests/ --cov=src --cov-report=html` and open `htmlcov/index.html`.

## Lint and Format Policy

- Ruff is the only linter and formatter. Configuration is in `pyproject.toml`: Python 3.14, 120-character lines, Google-style docstrings.
- Tests get correctness-only lint through Make; do not reformat them or add annotations/docstrings for production rules. Coverage measures `src/` only.
- Do not disable security or complexity rules globally; justify any exception narrowly.
- mypy keeps its existing policy (tests are not checked).

## Dependencies

Runtime packages go in `[project.dependencies]`, dev and test tools in `[dependency-groups.dev]`.
After changing either:

```bash
make lock      # resolves against public PyPI
make install
make qa
```

Commit `pyproject.toml` and `uv.lock` together; never commit private index URLs or credentials.
Use `make lock`: Make defaults to public PyPI, but user-level uv configuration still applies.
For exactly pinned dependencies, update the manifest pin before regenerating the lock.

## Running Individual Tests

```bash
uv run --locked pytest tests/security/test_config.py -q
uv run --locked pytest tests/security/test_config.py -k validate -q
```

A global fixture blocks real `gh` subprocess calls; mock external operations.

## CI

`.github/workflows/check_python.yml` runs on pull requests, pushes to `master`, and manual dispatch.
Python-related changes and manual runs trigger `make -k qa`, which continues after failed gates.
Require **CI Success** in the branch ruleset.
Dependency audits run separately on PRs and weekly.

The reusable AquaSec workflow uses the same locked environment setup.

## Releasing

This project uses GitHub Actions for deployment draft creation. The deployment process is semi-automated by a workflow defined in `.github/workflows/release_draft.yml`.

- **Trigger the workflow**: The `release_draft.yml` workflow is triggered on workflow_dispatch.
- **Create a new draft release**: The workflow creates a new draft release in the repository.
- **Finalize the release draft**: Edit the draft release to add a title, description, and any other necessary details.
- **Publish the release**: Once the draft is ready, publish the release to make it publicly available.
