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

"""Tests for the application pipeline: bypass, configuration, facts, evaluation and the warning policy."""

from collections.abc import Mapping

import pytest
from pytest_mock import MockerFixture
from support import ALL_CHECKS_DISABLED, inputs

from check_pr_requirements.adapters.gh import GhCli
from check_pr_requirements.application import apply_warning_policy, find_bypass, input_specs, run_checks
from check_pr_requirements.checks import title
from check_pr_requirements.checks.registry import KNOWN_CHECK_IDS, REGISTRY
from check_pr_requirements.configuration import InputValues, read_pull_request, read_settings
from check_pr_requirements.models import Bypass, CheckResult, RunReport, StackedPullRequest, StackLookup, Status

ONLY_TITLE = {**ALL_CHECKS_DISABLED, "check-title": "true"}
ONLY_TARGET = {**ALL_CHECKS_DISABLED, "check-target-branch": "true"}
STACKED = {**ONLY_TARGET, "target-branch": "feature/layer-1", "pr-number": "11", "repository": "org/repo"}
VALID_PR = {"pr-title": "feat: add login #1", "pr-body": "A long enough description for #42"}


def report_for(values: Mapping[str, str]) -> RunReport:
    """Run the checks on inputs given by name, without gh."""
    input_values = InputValues.from_names(input_specs(), values)
    return run_checks(input_values, read_pull_request(input_values), read_settings(input_values), GhCli(None))


def bypass_for(values: Mapping[str, str]) -> Bypass | None:
    """The bypass decision for inputs given by name."""
    input_values = InputValues.from_names(input_specs(), values)
    return find_bypass(read_pull_request(input_values), read_settings(input_values))


@pytest.mark.unit
class TestFindBypass:
    """skip-actors and skip-labels."""

    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            (
                {"pr-author": "dependabot[bot]", "skip-actors": "dependabot[bot]"},
                Bypass("author", "dependabot[bot]", "skip-actors"),
            ),
            (
                {"pr-author": "Dependabot[bot]", "skip-actors": "dependabot[bot]"},
                Bypass("author", "Dependabot[bot]", "skip-actors"),
            ),
            (
                {"pr-author": "renovate[bot]", "skip-actors": "dependabot[bot], renovate[bot]"},
                Bypass("author", "renovate[bot]", "skip-actors"),
            ),
            (
                {"pr-author": "renovate[bot]", "skip-actors": "dependabot[bot]\nrenovate[bot]\n"},
                Bypass("author", "renovate[bot]", "skip-actors"),
            ),
            (
                {"labels": "automated, skip-checks", "skip-labels": "skip-checks"},
                Bypass("label", "skip-checks", "skip-labels"),
            ),
            ({"labels": "Skip-Checks", "skip-labels": "skip-checks"}, Bypass("label", "skip-checks", "skip-labels")),
            ({"labels": "b,a", "skip-labels": "A,B"}, Bypass("label", "A", "skip-labels")),
            (
                {"pr-author": "bot", "skip-actors": "bot", "labels": "a", "skip-labels": "a"},
                Bypass("author", "bot", "skip-actors"),
            ),
        ],
    )
    def test_matching_author_or_label_bypasses(self, values: dict[str, str], expected: Bypass) -> None:
        assert expected == bypass_for(values)

    @pytest.mark.parametrize(
        "values",
        [
            {"pr-author": "some-human", "skip-actors": "dependabot[bot]"},
            {"pr-author": "dependabot[bot]", "skip-actors": ""},
            {"pr-author": "", "skip-actors": " , "},
            {"labels": "bug,enhancement", "skip-labels": "skip-checks"},
            {"labels": "skip-checks", "skip-labels": ""},
            {"labels": "", "skip-labels": "skip-checks"},
            {},
        ],
    )
    def test_no_match_means_no_bypass(self, values: dict[str, str]) -> None:
        assert bypass_for(values) is None


@pytest.mark.unit
class TestRunChecks:
    """Which checks run, in which order, and how their rows are counted."""

    def test_default_checks_run_in_registry_order(self) -> None:
        report = report_for(VALID_PR)

        assert ["PR Title", "PR Description", "Issue Reference"] == [result.name for result in report.results]

    def test_default_checks_pass_for_a_valid_pr(self) -> None:
        report = report_for(VALID_PR)

        assert ("pass", 3, 0, 0, 3) == (
            report.result,
            report.pass_count,
            report.fail_count,
            report.warn_count,
            report.total_count,
        )

    def test_all_checks_enabled_appear_in_registry_order(self) -> None:
        report = report_for(dict.fromkeys(ALL_CHECKS_DISABLED, "true"))

        assert [definition.check_id for definition in REGISTRY] == [result.check_id for result in report.results]

    def test_all_checks_disabled_passes_with_no_rows(self) -> None:
        report = report_for(ALL_CHECKS_DISABLED)

        assert ((), "pass") == (report.results, report.result)

    def test_failures_are_counted_and_listed(self) -> None:
        report = report_for(inputs(pr_title="bad title", pr_body=""))

        assert ["title", "description", "issue-reference"] == report.failed_check_ids
        assert ("fail", 0, 3, 3) == (report.result, report.pass_count, report.fail_count, report.total_count)

    def test_failed_row_carries_its_guidance(self) -> None:
        report = report_for({**ONLY_TITLE, "pr-title": "bad"})

        assert (
            report.results[0].guidance
            == title.TitleCheck.from_inputs(InputValues.from_names(title.INPUTS, {})).guidance()
        )

    @pytest.mark.parametrize("toggle", ["True", "TRUE", "true"])
    def test_toggle_accepts_any_letter_case(self, toggle: str) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, "check-title": toggle, "pr-title": "bad title"})

        assert Status.FAILED == report.results[0].status

    def test_invalid_toggle_is_a_configuration_error_for_that_check(self) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, "check-title": "yes", "check-label": "1"})

        assert [("title", Status.CONFIGURATION_ERROR), ("label", Status.CONFIGURATION_ERROR)] == [
            (result.check_id, result.status) for result in report.results
        ]

    def test_invalid_toggle_names_the_input(self) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, "check-title": "yes"})

        assert "config error: input 'check-title' must be true or false, got 'yes'" == report.results[0].message

    def test_disabled_check_with_invalid_configuration_is_not_reported(self) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, "title-formats": "bogus", "max-files-changed": "ten"})

        assert ((), "pass") == (report.results, report.result)


@pytest.mark.unit
class TestConfigurationBeforePrData:
    """An enabled check's configuration is validated even when its PR data is missing."""

    @pytest.mark.parametrize(
        ("values", "input_name"),
        [
            ({"check-title": "true", "pr-title": "", "title-require-scope": "yes"}, "title-require-scope"),
            ({"check-branch-name": "true", "pr-branch": "", "branch-require-ticket": "yes"}, "branch-require-ticket"),
            ({"check-branch-name": "true", "pr-branch": "", "branch-pattern": "(["}, "branch-pattern"),
            ({"check-pr-size": "true", "files-changed": "", "max-files-changed": "ten"}, "max-files-changed"),
            ({"check-pr-size": "true", "files-changed": "", "max-lines-changed": "x"}, "max-lines-changed"),
            ({"check-target-branch": "true", "target-branch": "", "allow-stacked-prs": "maybe"}, "allow-stacked-prs"),
            ({"check-description": "true", "pr-body": "", "description-min-length": "x"}, "description-min-length"),
            (
                {"check-issue-reference": "true", "pr-body": "", "issue-reference-require-keyword": "x"},
                "issue-reference-require-keyword",
            ),
        ],
    )
    def test_missing_pr_data_does_not_hide_invalid_configuration(self, values: dict[str, str], input_name: str) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, **values})

        assert Status.CONFIGURATION_ERROR == report.results[0].status
        assert f"input '{input_name}'" in report.results[0].message


@pytest.mark.unit
class TestErrorClassification:
    """Configuration errors and execution failures are distinct and never downgraded."""

    def test_unexpected_exception_is_an_execution_error(self, mocker: MockerFixture) -> None:
        mocker.patch.object(title.TitleCheck, "evaluate", side_effect=ZeroDivisionError("PR text secret"))

        result = report_for({**ONLY_TITLE, "pr-title": "secret"}).results[0]

        assert (Status.EXECUTION_ERROR, "internal error: the check raised ZeroDivisionError") == (
            result.status,
            result.message,
        )

    def test_exception_while_configuring_is_an_execution_error(self, mocker: MockerFixture) -> None:
        mocker.patch.object(title.TitleConfiguration, "from_inputs", side_effect=KeyError("x"))

        assert Status.EXECUTION_ERROR == report_for(ONLY_TITLE).results[0].status

    def test_execution_error_does_not_stop_the_other_checks(self, mocker: MockerFixture) -> None:
        mocker.patch.object(title.TitleCheck, "evaluate", side_effect=ZeroDivisionError)

        report = report_for(VALID_PR)

        assert [Status.PASSED, Status.PASSED] == [result.status for result in report.results[1:]]

    def test_execution_error_is_logged_by_type_only(
        self, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        mocker.patch.object(title.TitleCheck, "evaluate", side_effect=ZeroDivisionError("PR text secret"))

        report_for(ONLY_TITLE)

        assert ("ZeroDivisionError" in caplog.text, "secret" in caplog.text) == (True, False)

    def test_execution_error_in_a_warned_check_still_blocks(self, mocker: MockerFixture) -> None:
        mocker.patch.object(title.TitleCheck, "evaluate", side_effect=ZeroDivisionError)

        report = report_for({**ONLY_TITLE, "warn-checks": "title"})

        assert ("fail", ["title"], 0) == (report.result, report.failed_check_ids, report.warn_count)

    def test_configuration_error_in_a_warned_check_still_blocks(self) -> None:
        report = report_for({**ONLY_TITLE, "pr-title": "feat: ok", "warn-checks": "title", "title-formats": "custom"})

        assert ("fail", ["title"]) == (report.result, report.failed_check_ids)
        assert "config error: title format 'custom' requires input 'title-pattern' to be set" == (
            report.results[0].message
        )


@pytest.mark.unit
class TestWarningPolicy:
    """warn-checks turns failed requirements into warnings."""

    @pytest.mark.parametrize("warn_checks", ["title", "TITLE", " title ,pr-size", "title\npr-size"])
    def test_failure_listed_in_warn_checks_becomes_a_warning(self, warn_checks: str) -> None:
        report = report_for({**ONLY_TITLE, "pr-title": "bad title", "warn-checks": warn_checks})

        assert ("pass", 0, 0, 1, 1, []) == (
            report.result,
            report.pass_count,
            report.fail_count,
            report.warn_count,
            report.total_count,
            report.failed_check_ids,
        )

    def test_warn_checks_does_not_affect_other_checks(self) -> None:
        report = report_for({**ONLY_TITLE, "pr-title": "bad title", "warn-checks": "description"})

        assert not report.results[0].warning_only

    @pytest.mark.parametrize("status", [Status.CONFIGURATION_ERROR, Status.EXECUTION_ERROR, Status.PASSED])
    def test_only_failed_requirements_are_downgraded(self, status: Status) -> None:
        results = apply_warning_policy([CheckResult("PR Title", status, check_id="title")], ("title",))

        assert not results[0].warning_only


@pytest.mark.unit
class TestSettingRows:
    """Rows for invalid action-level settings."""

    @pytest.mark.parametrize("unknown", ["unknown-check", "*", "Title-Format"])
    def test_unknown_warn_check_id_is_an_uncounted_configuration_error(self, unknown: str) -> None:
        report = report_for({**ONLY_TITLE, "pr-title": "feat: valid #1", "warn-checks": unknown})

        warn_row = report.results[0]
        assert ("Warn Checks", Status.CONFIGURATION_ERROR, None) == (warn_row.name, warn_row.status, warn_row.check_id)
        assert f"config error: unknown check '{unknown.lower()}' in input 'warn-checks'" == warn_row.message
        assert (1, 0, 1, 1, "fail") == (
            report.pass_count,
            report.fail_count,
            report.total_count,
            report.config_error_count,
            report.result,
        )

    def test_warn_checks_guidance_lists_the_known_ids(self) -> None:
        guidance = report_for({**ALL_CHECKS_DISABLED, "warn-checks": "nope"}).results[0].guidance

        assert guidance is not None
        assert f": {' '.join(KNOWN_CHECK_IDS)}." == guidance.instruction[-1]

    def test_action_level_errors_come_first_in_order(self) -> None:
        report = report_for(
            {
                **ONLY_TITLE,
                "pr-title": "feat: ok",
                "warn-checks": "a,b",
                "annotations": "nah",
                "comment-on-failure": "treu",
            }
        )

        assert ["Warn Checks", "Warn Checks", "Annotations", "Comment On Failure", "PR Title"] == [
            result.name for result in report.results
        ]

    def test_invalid_boolean_setting_names_the_input(self) -> None:
        report = report_for({**ALL_CHECKS_DISABLED, "comment-on-failure": "treu"})

        assert "config error: input 'comment-on-failure' must be true or false, got 'treu'" == report.results[0].message


@pytest.mark.unit
class TestStackFacts:
    """The stack is looked up only when a check needs it, and handed to the check."""

    def test_stack_is_looked_up_for_a_target_outside_the_list(self, mocker: MockerFixture) -> None:
        lookup = mocker.patch("check_pr_requirements.application.lookup_stack", return_value=StackLookup.unavailable())

        report_for(STACKED)

        assert ("org/repo", "11") == (lookup.call_args.kwargs["repository"], lookup.call_args.kwargs["pr_number"])

    def test_stacked_pr_passes(self, mocker: MockerFixture) -> None:
        stack = StackLookup(True, 11, (StackedPullRequest(10, "open", "feature/layer-1"),))
        mocker.patch("check_pr_requirements.application.lookup_stack", return_value=stack)

        assert Status.PASSED == report_for(STACKED).results[0].status

    @pytest.mark.parametrize(
        "values",
        [
            {"allowed-target-branches": "feature/*"},
            {"allow-stacked-prs": "false"},
            {"target-branch": ""},
            {"check-target-branch": "false"},
            {"allow-stacked-prs": "maybe"},
        ],
    )
    def test_no_lookup_when_it_cannot_change_the_result(self, mocker: MockerFixture, values: dict[str, str]) -> None:
        lookup = mocker.patch("check_pr_requirements.application.lookup_stack")

        report_for({**STACKED, **values})

        lookup.assert_not_called()
