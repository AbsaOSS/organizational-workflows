# Copyright 2026 ABSA Group Limited
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""The application: reads the inputs, runs the enabled checks and reports them to the runner.

The pipeline of a run: bypass decision, validation of the enabled checks' configuration, retrieval of
the external facts they need, evaluation, the warning policy, then publishing.
"""

import argparse
import logging
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from check_pr_requirements.adapters import actions
from check_pr_requirements.adapters.actions import WorkflowFiles
from check_pr_requirements.adapters.comments import sync_failure_comment
from check_pr_requirements.adapters.gh import GhCli
from check_pr_requirements.adapters.stacks import lookup_stack
from check_pr_requirements.checks.contract import Check, CheckDefinition
from check_pr_requirements.checks.registry import KNOWN_CHECK_IDS, REGISTRY
from check_pr_requirements.configuration import (
    CONTEXT_INPUTS,
    PULL_REQUEST_INPUTS,
    SETTINGS_INPUTS,
    ActionSettings,
    InputSpec,
    InputValues,
    read_pull_request,
    read_settings,
)
from check_pr_requirements.constants import LOG_DATE_FORMAT, LOG_FORMAT, LOGGING_PREFIX
from check_pr_requirements.errors import RECOVERABLE_ERRORS, ConfigError
from check_pr_requirements.models import (
    Bypass,
    CheckResult,
    Fact,
    Facts,
    Guidance,
    PullRequest,
    RunReport,
    Status,
    Value,
)
from check_pr_requirements.reporting import console, summary
from check_pr_requirements.reporting.workflow_commands import annotation_lines


logger = logging.getLogger(__name__)

CONFIG_ERROR_PREFIX = "config error: "


def input_specs() -> tuple[InputSpec, ...]:
    """Every value the action reads: PR data, settings, context, and each check's toggle and inputs."""
    check_specs = tuple(spec for definition in REGISTRY for spec in (definition.toggle, *definition.inputs))
    return PULL_REQUEST_INPUTS + SETTINGS_INPUTS + CONTEXT_INPUTS + check_specs


def find_bypass(pull_request: PullRequest, settings: ActionSettings) -> Bypass | None:
    """The matching bypass, author first, then the first configured skip label the PR carries."""
    author = pull_request.author
    if author and author.lower() in {actor.lower() for actor in settings.skip_actors}:
        return Bypass(subject="author", value=author, input_name="skip-actors")
    pr_labels = {label.lower() for label in pull_request.labels}
    for skip_label in settings.skip_labels:
        if skip_label.lower() in pr_labels:
            return Bypass(subject="label", value=skip_label, input_name="skip-labels")
    return None


def _setting_rows(settings: ActionSettings) -> list[CheckResult]:
    warn_checks_guidance = Guidance(
        ("list only known check ids in ", Value("warn-checks"), f": {' '.join(KNOWN_CHECK_IDS)}.")
    )
    rows = [
        CheckResult(
            name="Warn Checks",
            status=Status.CONFIGURATION_ERROR,
            message=f"{CONFIG_ERROR_PREFIX}unknown check '{warn_id}' in input 'warn-checks'",
            guidance=warn_checks_guidance,
        )
        for warn_id in settings.warn_check_ids
        if warn_id not in KNOWN_CHECK_IDS
    ]
    rows.extend(
        CheckResult(
            name=error.display_name,
            status=Status.CONFIGURATION_ERROR,
            message=f"{CONFIG_ERROR_PREFIX}{error.message}",
            guidance=Guidance(("set ", Value(error.input_name), " to ", Value("true"), " or ", Value("false"), ".")),
        )
        for error in settings.errors
    )
    return rows


@dataclass(frozen=True)
class _ConfiguredCheck:
    definition: CheckDefinition
    check: Check
    required_facts: frozenset[Fact]


def _error_row(definition: CheckDefinition, status: Status, message: str) -> CheckResult:
    return CheckResult(name=definition.name, status=status, message=message, check_id=definition.check_id)


def _execution_error(definition: CheckDefinition, error: Exception) -> CheckResult:
    # Only the exception type is reported: its message may carry PR-controlled text.
    logger.error("%scheck %s raised %s", LOGGING_PREFIX, definition.check_id, type(error).__name__)
    return _error_row(definition, Status.EXECUTION_ERROR, f"internal error: the check raised {type(error).__name__}")


def _configure(
    definition: CheckDefinition, values: InputValues, pull_request: PullRequest
) -> _ConfiguredCheck | CheckResult | None:
    """The configured check, an error row, or None when the check is disabled."""
    try:
        if not values.boolean(definition.toggle.name):
            return None
        check = definition.configure(values)
        return _ConfiguredCheck(definition, check, check.required_facts(pull_request))
    except ConfigError as error:
        return _error_row(definition, Status.CONFIGURATION_ERROR, f"{CONFIG_ERROR_PREFIX}{error}")
    except RECOVERABLE_ERRORS as error:
        return _execution_error(definition, error)


def _gather_facts(required: frozenset[Fact], values: InputValues, pull_request: PullRequest, gh: GhCli) -> Facts:
    stack = None
    if Fact.STACK in required:
        stack = lookup_stack(gh, repository=values.text("repository"), pr_number=pull_request.number)
    return Facts(release_notes_outcome=values.text("release-notes-outcome"), stack=stack)


def _evaluate(configured: _ConfiguredCheck, pull_request: PullRequest, facts: Facts) -> CheckResult:
    definition = configured.definition
    logger.debug("%srunning check %s", LOGGING_PREFIX, definition.check_id)
    try:
        failure = configured.check.evaluate(pull_request, facts)
        if failure is None:
            return CheckResult(name=definition.name, status=Status.PASSED, check_id=definition.check_id)
        return CheckResult(
            name=definition.name,
            status=Status.FAILED,
            message=failure.reason,
            check_id=definition.check_id,
            guidance=configured.check.guidance(),
        )
    except ConfigError as error:
        return _error_row(definition, Status.CONFIGURATION_ERROR, f"{CONFIG_ERROR_PREFIX}{error}")
    except RECOVERABLE_ERRORS as error:
        return _execution_error(definition, error)


def apply_warning_policy(results: list[CheckResult], warn_check_ids: tuple[str, ...]) -> list[CheckResult]:
    """Mark failed requirements of checks listed in warn-checks as warnings; errors always block."""
    return [
        replace(result, warning_only=True)
        if result.status is Status.FAILED and result.check_id in warn_check_ids
        else result
        for result in results
    ]


def run_checks(values: InputValues, pull_request: PullRequest, settings: ActionSettings, gh: GhCli) -> RunReport:
    """Action-level setting errors first, then one row per enabled check in registry order."""
    rows: list[CheckResult | _ConfiguredCheck] = []
    for definition in REGISTRY:
        configured = _configure(definition, values, pull_request)
        if configured is not None:
            rows.append(configured)
    required: frozenset[Fact] = frozenset().union(
        *(row.required_facts for row in rows if isinstance(row, _ConfiguredCheck))
    )
    facts = _gather_facts(required, values, pull_request, gh)
    results = [row if isinstance(row, CheckResult) else _evaluate(row, pull_request, facts) for row in rows]
    return RunReport(tuple(_setting_rows(settings) + apply_warning_policy(results, settings.warn_check_ids)))


@dataclass(frozen=True)
class _Run:
    values: InputValues
    pull_request: PullRequest
    settings: ActionSettings
    files: WorkflowFiles
    gh: GhCli


def _update_comment(run: _Run, *, result: str, summary_markdown: str) -> None:
    if not run.settings.comment_on_failure:
        return
    # The comment never changes the outcome of the job, even when it fails unexpectedly.
    try:
        sync_failure_comment(
            run.gh,
            repository=run.values.text("repository"),
            pr_number=run.pull_request.number,
            result=result,
            summary=summary_markdown,
        )
    except RECOVERABLE_ERRORS as error:
        logger.warning("%sPR comment not updated: unexpected %s", LOGGING_PREFIX, type(error).__name__)


def _publish_bypass(run: _Run, bypass: Bypass) -> None:
    markdown = summary.render_bypass_summary(bypass)
    reason = summary.skip_reason(bypass)
    actions.append_step_summary(run.files, markdown)
    actions.write_outputs(
        run.files,
        {
            "summary": markdown,
            "failed-checks": "",
            "result": "pass",
            "pass-count": "0",
            "fail-count": "0",
            "warn-count": "0",
            "total-count": "0",
            "skipped": "true",
            "skip-reason": reason,
        },
    )
    actions.emit(console.render_bypass(reason))
    _update_comment(run, result="pass", summary_markdown=markdown)


def _publish_report(run: _Run, report: RunReport) -> None:
    markdown = summary.render_summary(report)
    actions.append_step_summary(run.files, markdown)
    actions.write_outputs(
        run.files,
        {
            "result": report.result,
            "pass-count": str(report.pass_count),
            "fail-count": str(report.fail_count),
            "warn-count": str(report.warn_count),
            "total-count": str(report.total_count),
            "skipped": "false",
            "skip-reason": "",
            "failed-checks": ",".join(report.failed_check_ids),
            "summary": markdown,
        },
    )
    annotations = annotation_lines(report) if run.settings.annotations else []
    actions.emit(annotations + console.render_report(report))
    _update_comment(run, result=report.result, summary_markdown=markdown)


def _run(run: _Run) -> int:
    bypass = find_bypass(run.pull_request, run.settings)
    if bypass:
        _publish_bypass(run, bypass)
        return 0
    report = run_checks(run.values, run.pull_request, run.settings, run.gh)
    _publish_report(run, report)
    return 1 if report.blocking_count else 0


def _detect_bypass(run: _Run) -> int:
    """Write only bypassed=true|false, so the action can skip steps that run before the checks."""
    actions.write_outputs(run.files, {"bypassed": "true" if find_bypass(run.pull_request, run.settings) else "false"})
    return 0


def _record_internal_failure(files: WorkflowFiles) -> None:
    try:
        actions.write_outputs(files, {"result": "fail"})
    except OSError as error:
        logger.error("%scould not write the result output: %s", LOGGING_PREFIX, type(error).__name__)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="check_pr_requirements", description="Validate pull request requirements.")
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("run", help="run the checks and report them (default)")
    commands.add_parser("detect-bypass", help="only write bypassed=true|false to GITHUB_OUTPUT")
    return parser.parse_args(argv)


def _configure_logging(*, verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format=LOG_FORMAT,
        datefmt=LOG_DATE_FORMAT,
        handlers=[logging.StreamHandler(sys.stdout)],
        force=True,
    )


def execute(command: str | None, environ: Mapping[str, str], working_directory: Path) -> int:
    """Run a command (`run` when None, or `detect-bypass`) against the given environment; returns the exit code."""
    files = WorkflowFiles.from_environ(environ)
    try:
        values = InputValues.from_environ(input_specs(), environ)
        run = _Run(
            values=values,
            pull_request=read_pull_request(values),
            settings=read_settings(values),
            files=files,
            gh=GhCli.discover(environ, working_directory),
        )
        if command == "detect-bypass":
            return _detect_bypass(run)
        return _run(run)
    except RECOVERABLE_ERRORS as error:
        # Only the exception type is logged: its message may carry PR-controlled text.
        logger.error("%sunexpected %s; reporting the run as failed", LOGGING_PREFIX, type(error).__name__)
        _record_internal_failure(files)
        return 1


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the requested command and return the exit code."""
    args = _parse_args(argv)
    actions.use_utf8_streams()
    _configure_logging(verbose=args.verbose or os.environ.get("RUNNER_DEBUG") == "1")
    return execute(args.command, os.environ, Path.cwd())
