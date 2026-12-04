.DEFAULT_GOAL := help

MIN_COVERAGE := 80

.PHONY: help install lock lock-check lint lint-fix format format-fix typecheck unit-test py-audit fix all py-qa clean

help: # Show available commands
	@grep -E '^[a-zA-Z_-]+:.*# ' $(MAKEFILE_LIST) | sed 's/:[^#]*# / - /' | sort

install: # Synchronize the locked development environment
	uv sync --locked

lock: # Resolve dependencies against public PyPI and update uv.lock
	UV_INDEX="" UV_DEFAULT_INDEX=https://pypi.org/simple uv lock

lock-check: # Check that uv.lock is current and uses public package sources
	UV_INDEX="" UV_DEFAULT_INDEX=https://pypi.org/simple uv lock --check
	@if grep -Eq 'artifacts\.bcp|artifactory' uv.lock; then \
		echo "uv.lock contains a private index URL; regenerate with make lock"; \
		exit 1; \
	fi

lint: # Check production source lint, security, and complexity
	uv run --locked ruff check src

lint-fix: # Apply safe Ruff fixes to production source
	uv run --locked ruff check --fix src

format: # Check production source formatting without modifying files
	uv run --locked ruff format --check src

format-fix: # Apply Ruff formatting to production source
	uv run --locked ruff format src

typecheck: # Run mypy with the existing source-checking policy
	uv run --locked mypy .

unit-test: # Run all tests with at least 80% source coverage
	uv run --locked pytest tests/ --cov=src --cov-fail-under=$(MIN_COVERAGE)

py-audit: # Audit locked runtime and development dependencies
	uv audit --locked

fix: lint-fix format-fix # Apply safe lint fixes and formatting

py-qa: lint format typecheck unit-test py-audit lock-check # Run every Python quality gate

all: py-qa # Run every Python quality gate

clean: # Remove the virtual environment, tool caches, and coverage output
	rm -rf .venv .ruff_cache .mypy_cache .pytest_cache .coverage htmlcov
