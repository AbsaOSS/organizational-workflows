Copilot instructions for Organizational Workflows

Purpose
A collection of reusable GitHub Actions workflows with Python automation backends.
Each workflow domain is a self-contained package under `src/`. The workflows are
designed to be called via `workflow_call` from other repositories.

Domain language
Before changing security code, read `src/security/CONTEXT.md` (glossary, lifecycle rules, invariants)
and use its terms in code, logs, tests and docs.

Structure
```text
src/
├── core/                        # Shared foundation (GitHub API, config, helpers)
│   ├── github/                  # GitHub CLI wrappers (issues, projects)
│   │   ├── client.py            # run_gh / run_cmd subprocess helpers
│   │   ├── issues.py            # Issue CRUD (create, edit, comment, labels)
│   │   └── projects.py          # Projects V2 GraphQL (priority sync)
│   ├── config.py                # Logging setup, RUNNER_DEBUG parsing
│   ├── helpers.py               # Pure utilities (sha256, iso_date, normalize_path)
│   ├── models.py                # Shared data models (Issue)
│   ├── priority.py              # Severity-to-priority mapping
│   └── rendering.py             # Generic Markdown template renderer
│
├── security/                    # Security workflow domain
│   ├── main.py                  # Pipeline orchestrator (validate → ensure tracker ready → auth → fetch → parse → sync → notify)
│   ├── config.py                # SecurityConfig dataclass
│   ├── constants.py             # Labels, event types, metadata types, AquaSec API URLs
│   ├── alerts/                  # Alert domain (parsing, models)
│   ├── issues/                  # Issue management (sync, builder, secmeta)
│   ├── notifications/           # Teams Adaptive Card (card, links)
│   ├── services/                # Service classes (authenticator, scan_fetcher, repository_fetcher, issue_syncer, notification_sender)
│   └── trackers/                # Tracker seam: base.py (Tracker protocol), github.py (GitHubTracker)
│
tests/                           # Mirrors src/ structure
```

Python style (production code in `src/`)
- Python 3.14
- Type hints for public functions and classes
- Use `logging.getLogger(__name__)`, not print
- Lazy % formatting in logging: `logger.info("msg %s", var)`
- F-strings in exceptions: `raise ValueError(f"Error {var}")`
- Google-style docstrings
- Single blank line at end of file
- No documentation for `__init__` methods and test modules

Patterns
- Classes with `__init__` cannot throw exceptions
- Use private methods (`_method_name`) for internal class helpers
- All logs must start with "<Domain> -" prefix (e.g., "Security -")
- Ruff is the sole linter and formatter; security and complexity rules must not be globally disabled
- External links should link to a new window
- Relative links in docs must open in the same tab; use Markdown links without `target="_blank"`
- Knowledge Base docs are Markdown files under `docs/`; cross-page links must use relative published paths (e.g., `../toolkit/skills/aquasec-suppress`), never root-relative `/knowledge-base/...` URLs (KB-HTML-003)
- Write product and tool names as spelled by their owners: Markdown, GitHub, AquaSec, Python, Teams
- Use American English (colored, serialize, behavior)

Testing
- Production Ruff lint and formatting rules do not apply to `tests/` in the Make targets; `make lint` and `make lint-fix` use a separate test pass with `--select F,E9,B` (single Ruff config in `pyproject.toml`, no extra `ruff.toml`)
- Do not reformat tests or add annotations/docstrings only to satisfy production style rules
- Change tests for behavior, regression coverage, or necessary fixture updates, not style-only cleanup
- Use pytest for all tests, fixtures, parametrization, and exception assertions
- Never use unittest-style test classes or import directly from `unittest`
- Mirror src structure: `src/security/module.py` -> `tests/security/test_module.py`
- Minimal tests, no redundant tests
- All imports at the top of test files (never inside test functions)
- Use conftest.py fixtures for repeated mocking patterns across tests
- Use the pytest-mock `mocker` fixture for mocking
- Comment sections: `# method_name` before tests
- Use `mocker.patch("module.dependency")` or `mocker.patch.object(Class, "method")`
- Assert pattern: `assert expected == actual`
- Use `pytest.raises(Exception)` for exceptions
- Use `@pytest.mark.parametrize` for data-driven tests (negative/failure scenarios with multiple similar cases)

Quality gates (run after changes, fix only if below threshold)
- Use uv within the range set in `pyproject.toml` and Python selected by `.python-version`
- `pyproject.toml` and committed `uv.lock` are the dependency source of truth; keep runtime and dev dependencies separate
- Use `make install` for locked setup, `make lock` after dependency changes, and commit manifest and lock updates together
- Local and CI gates must use the same Make targets and shared locked uv setup
- Ruff is the sole linter/formatter: lint and format apply to `src/` (`S` security rules and `C90` complexity limit 10 remain enabled); `tests/` get correctness-only lint (`F`, `E9`, `B`)
- Preserve the existing mypy policy; tests are not subject to strict typing
- Run the full pytest suite with at least 80% source coverage; keep tests excluded from source coverage
- Include lock consistency in aggregate QA; run native `uv audit --locked` separately as a non-blocking PR and scheduled check
- Keep checks non-mutating; use `make fix`, `make lint-fix`, or `make format-fix` explicitly to modify `src/`
- Do all changes at once and run the gates afterward
- Run ALWAYS all quality gates at once: `make qa`
- Once a quality gate passes, do not re-run it in different scenarios
