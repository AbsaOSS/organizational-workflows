.DEFAULT_GOAL := help

# Clear inherited index environment settings; user-level uv configuration can still apply.
export UV_INDEX :=
export UV_EXTRA_INDEX_URL :=
export UV_DEFAULT_INDEX := https://pypi.org/simple

.PHONY: help install lock lock-check lint lint-fix format format-fix typecheck unit-test audit fix qa

help: # Show available commands
	@grep -E '^[a-zA-Z_-]+:.*# ' $(MAKEFILE_LIST) | sed 's/:[^#]*# / - /' | sort

install: # Synchronize the locked development environment
	uv sync --locked

lock: # Resolve dependencies against public PyPI and update uv.lock
	uv lock

lock-check: # Check that uv.lock is consistent with the project configuration
	uv lock --check

lint: # Check source lint, security, and complexity; tests get correctness checks only
	uv run --locked ruff check src
	uv run --locked ruff check tests --select F,E9,B

lint-fix: # Apply safe Ruff fixes to source and tests
	uv run --locked ruff check --fix src
	uv run --locked ruff check --fix tests --select F,E9,B

format: # Check production source formatting without modifying files
	uv run --locked ruff format --check src

format-fix: # Apply Ruff formatting to production source
	uv run --locked ruff format src

typecheck: # Run mypy with the existing source-checking policy
	uv run --locked mypy .

unit-test: # Run all tests with at least 80% source coverage
	uv run --locked pytest tests/ --cov=src

audit: # Audit locked runtime and development dependencies
	uv audit --locked

fix: # Apply safe lint fixes, then formatting
	$(MAKE) lint-fix
	$(MAKE) format-fix

qa: lint format typecheck unit-test audit lock-check # Run every quality gate
