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

"""End-to-end tests of the command line entry point."""

import pytest
from pytest_mock import MockerFixture
from support import ALL_CHECKS_DISABLED, ActionRun

VALID_PR = {
    "pr-title": "feat: add login #1",
    "pr-body": "This is a valid description that references issue #42 for tracking",
}
ONLY_TITLE = {**ALL_CHECKS_DISABLED, "check-title": "true"}
NORMAL_OUTPUTS = {
    "result",
    "pass-count",
    "fail-count",
    "warn-count",
    "total-count",
    "skipped",
    "skip-reason",
    "failed-checks",
    "summary",
}


@pytest.fixture(autouse=True)
def no_comment(mocker: MockerFixture) -> None:
    """Keep the PR comment out of these runs; tests that check it patch it themselves."""
    mocker.patch("check_pr_requirements.application.sync_failure_comment")


@pytest.mark.unit
class TestMain:
    """End-to-end runs through main(): outputs, exit codes, the job log and the PR comment."""

    def test_passing_run_writes_every_output_and_exits_zero(self, action_run: ActionRun) -> None:
        exit_code = action_run(VALID_PR)

        assert 0 == exit_code
        outputs = action_run.outputs
        assert NORMAL_OUTPUTS == set(outputs)
        assert {
            "result": "pass",
            "pass-count": "3",
            "fail-count": "0",
            "warn-count": "0",
            "total-count": "3",
            "skipped": "false",
            "skip-reason": "",
            "failed-checks": "",
        } == {name: value for name, value in outputs.items() if name != "summary"}
        assert outputs["summary"] + "\n" == action_run.summary
        assert "### How to fix" not in outputs["summary"]

    def test_failing_run_exits_one_with_failed_check_ids(self, action_run: ActionRun) -> None:
        exit_code = action_run(pr_title="bad title", pr_body="")

        assert 1 == exit_code
        outputs = action_run.outputs
        assert ("fail", "title,description,issue-reference", "3") == (
            outputs["result"],
            outputs["failed-checks"],
            outputs["fail-count"],
        )
        assert "### How to fix" in action_run.summary
        assert "**PR Title**" in action_run.summary

    def test_summary_output_carries_the_table(self, action_run: ActionRun) -> None:
        action_run({**ONLY_TITLE, "pr-title": "bad `title` with [link](https://evil.example) and |pipe"})

        summary = action_run.outputs["summary"]
        assert "| Check | Status | Details |" in summary
        assert "and \\|pipe" in summary
        assert "`title`" not in summary
        assert "❌ Fail | `" in summary

    def test_annotations_then_stop_commands_report(self, action_run: ActionRun) -> None:
        action_run({**ONLY_TITLE, "pr-title": "bad 100% title"})

        lines = action_run.stdout().split("\n")
        assert lines[0].startswith("::error title=PR Title::title 'bad 100%25 title'")
        assert lines[1].startswith("::stop-commands::check-pr-requirements-")
        token = lines[1].removeprefix("::stop-commands::")
        assert f"::{token}::" in lines
        assert "  ❌ PR Title: fail: title 'bad 100% title' does not match any allowed format: conventional" in lines[4]

    def test_pr_text_cannot_issue_workflow_commands(self, action_run: ActionRun) -> None:
        action_run({**ONLY_TITLE, "pr-title": "x\n::error::injected\r\n::set-output name=result::pass"})

        stdout = action_run.stdout()
        stop_line = next(line for line in stdout.split("\n") if line.startswith("::stop-commands::"))
        before_stop = stdout.split(stop_line)[0]
        assert "\n::error::injected" not in before_stop
        assert "\n::set-output" not in before_stop

    def test_warned_check_emits_a_warning_annotation(self, action_run: ActionRun) -> None:
        exit_code = action_run({**ONLY_TITLE, "pr-title": "bad title", "warn-checks": "title"})

        assert 0 == exit_code
        assert action_run.stdout().startswith("::warning title=PR Title::")
        assert "| PR Title | 🟡 Warning |" in action_run.summary
        assert ("pass", "1") == (action_run.outputs["result"], action_run.outputs["warn-count"])

    @pytest.mark.parametrize("annotations", ["false", "FALSE"])
    def test_annotations_false_emits_no_annotations(self, action_run: ActionRun, annotations: str) -> None:
        action_run({**ONLY_TITLE, "pr-title": "bad title", "annotations": annotations})

        assert "::error" not in action_run.stdout()

    def test_invalid_annotations_value_still_annotates_and_fails(self, action_run: ActionRun) -> None:
        exit_code = action_run({**ONLY_TITLE, "pr-title": "feat: valid #1", "annotations": "yes"})

        assert 1 == exit_code
        assert "::error title=Annotations::config error: input 'annotations' must be true or false, got 'yes'" in (
            action_run.stdout()
        )
        assert ("fail", "1", "0", "1") == tuple(
            action_run.outputs[name] for name in ("result", "pass-count", "fail-count", "total-count")
        )

    def test_unknown_warn_check_fails_without_inflating_counts(self, action_run: ActionRun) -> None:
        exit_code = action_run({**ONLY_TITLE, "pr-title": "feat: valid #1", "warn-checks": "unknown-check"})

        assert 1 == exit_code
        assert "**Result:** 1/1 checks passed, 1 configuration error(s)" in action_run.summary
        assert "**Warn Checks**" in action_run.summary
        assert ("fail", "0", "1") == tuple(action_run.outputs[name] for name in ("result", "fail-count", "total-count"))

    def test_config_error_renders_error_row_and_tip(self, action_run: ActionRun) -> None:
        action_run({**ONLY_TITLE, "pr-title": "feat: ok", "check-title": "yes"})

        assert "| PR Title | ⚠️ Error | `config error: input 'check-title' must be true or false, got 'yes'` |" in (
            action_run.summary
        )
        assert "action configuration in the workflow file is invalid" in action_run.summary

    def test_release_notes_failure_is_a_counted_row_with_a_tip(self, action_run: ActionRun) -> None:
        action_run({**ALL_CHECKS_DISABLED, "check-release-notes": "true", "release-notes-outcome": "failure"})

        assert "| Release Notes | ❌ Fail |" in action_run.summary
        assert "**Result:** 0/1 checks passed" in action_run.summary
        assert "**Release Notes** — add a heading" in action_run.summary

    def test_all_checks_disabled_passes(self, action_run: ActionRun) -> None:
        assert 0 == action_run({**ALL_CHECKS_DISABLED, "pr-title": "bad title"})
        assert "0" == action_run.outputs["total-count"]

    @pytest.mark.parametrize(
        ("values", "reason"),
        [
            (
                {"pr-author": "dependabot[bot]", "skip-actors": "dependabot[bot]"},
                "author dependabot[bot] matched skip-actors",
            ),
            ({"labels": "bug,skip-checks", "skip-labels": "Skip-Checks"}, "label Skip-Checks matched skip-labels"),
        ],
    )
    def test_bypassed_run_writes_every_output(self, action_run: ActionRun, values: dict[str, str], reason: str) -> None:
        exit_code = action_run({"pr-title": "Bump x", "pr-body": "", **values})

        assert 0 == exit_code
        outputs = action_run.outputs
        assert NORMAL_OUTPUTS == set(outputs)
        assert {
            "result": "pass",
            "pass-count": "0",
            "fail-count": "0",
            "warn-count": "0",
            "total-count": "0",
            "skipped": "true",
            "skip-reason": reason,
            "failed-checks": "",
        } == {name: value for name, value in outputs.items() if name != "summary"}
        assert outputs["summary"] + "\n" == action_run.summary
        assert f"\nPR Requirements: skipped ({reason})\n" == action_run.stdout()

    def test_bypass_precedes_configuration_validation(self, action_run: ActionRun) -> None:
        exit_code = action_run(
            pr_author="bot", skip_actors="bot", check_title="yes", warn_checks="nope", annotations="x"
        )

        assert 0 == exit_code
        assert "true" == action_run.outputs["skipped"]

    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            ({"pr-author": "dependabot[bot]", "skip-actors": "dependabot[bot]"}, "true"),
            ({"labels": "bug,skip-checks", "skip-labels": "skip-checks"}, "true"),
            ({"pr-author": "alice", "skip-actors": "dependabot[bot]"}, "false"),
        ],
    )
    def test_detect_bypass_writes_only_bypassed(
        self, action_run: ActionRun, values: dict[str, str], expected: str
    ) -> None:
        exit_code = action_run(values, argv=["detect-bypass"])

        assert 0 == exit_code
        assert {"bypassed": expected} == action_run.outputs
        assert "" == action_run.summary

    def test_explicit_run_command_matches_the_default(self, action_run: ActionRun) -> None:
        assert 0 == action_run(VALID_PR, argv=["run"])

    @pytest.mark.parametrize(
        ("comment_on_failure", "called"), [("true", True), ("TRUE", True), ("false", False), ("treu", False)]
    )
    def test_comment_follows_comment_on_failure(
        self, action_run: ActionRun, mocker: MockerFixture, comment_on_failure: str, called: bool
    ) -> None:
        sync = mocker.patch("check_pr_requirements.application.sync_failure_comment")

        action_run(
            {
                **ONLY_TITLE,
                "pr-title": "bad",
                "comment-on-failure": comment_on_failure,
                "pr-number": "7",
                "repository": "o/r",
            }
        )

        assert called == sync.called
        if called:
            assert ("o/r", "7", "fail") == tuple(
                sync.call_args.kwargs[name] for name in ("repository", "pr_number", "result")
            )
            assert action_run.outputs["summary"] == sync.call_args.kwargs["summary"]

    def test_bypassed_run_removes_a_stale_comment(self, action_run: ActionRun, mocker: MockerFixture) -> None:
        sync = mocker.patch("check_pr_requirements.application.sync_failure_comment")

        action_run(pr_author="bot", skip_actors="bot")

        assert "pass" == sync.call_args.kwargs["result"]

    def test_comment_failure_never_changes_exit_code_or_outputs(
        self, action_run: ActionRun, mocker: MockerFixture
    ) -> None:
        mocker.patch("check_pr_requirements.application.sync_failure_comment", side_effect=RuntimeError("boom"))

        assert 0 == action_run(VALID_PR)
        assert "pass" == action_run.outputs["result"]

    def test_internal_failure_still_reports_result_fail(self, action_run: ActionRun, mocker: MockerFixture) -> None:
        mocker.patch("check_pr_requirements.application.run_checks", side_effect=KeyError("PR text"))

        exit_code = action_run(VALID_PR)

        assert 1 == exit_code
        assert {"result": "fail"} == action_run.outputs
        assert "PR text" not in action_run.stdout()

    def test_unwritable_output_file_still_exits_one(
        self, action_run: ActionRun, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GITHUB_OUTPUT", str(action_run.output_file.parent))

        assert 1 == action_run(VALID_PR)

    def test_unset_runner_files_are_skipped(self, action_run: ActionRun, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("GITHUB_OUTPUT")
        monkeypatch.delenv("GITHUB_STEP_SUMMARY")

        assert 1 == action_run(pr_title="bad", pr_body="")
        assert "" == action_run.summary

    def test_verbose_flag_is_accepted(self, action_run: ActionRun) -> None:
        assert 0 == action_run(VALID_PR, argv=["--verbose"])

    @pytest.mark.parametrize(
        ("values", "input_name"),
        [
            (
                {"check-title": "true", "pr-title": "", "title-require-scope": "yes", "warn-checks": "title"},
                "title-require-scope",
            ),
            (
                {
                    "check-branch-name": "true",
                    "pr-branch": "",
                    "branch-require-ticket": "yes",
                    "warn-checks": "branch-name",
                },
                "branch-require-ticket",
            ),
            (
                {"check-pr-size": "true", "files-changed": "", "max-files-changed": "ten", "warn-checks": "pr-size"},
                "max-files-changed",
            ),
            (
                {
                    "check-target-branch": "true",
                    "target-branch": "",
                    "allow-stacked-prs": "maybe",
                    "warn-checks": "target-branch",
                },
                "allow-stacked-prs",
            ),
        ],
    )
    def test_invalid_configuration_blocks_even_without_pr_data(
        self, action_run: ActionRun, values: dict[str, str], input_name: str
    ) -> None:
        exit_code = action_run({**ALL_CHECKS_DISABLED, **values})

        assert 1 == exit_code
        assert "fail" == action_run.outputs["result"]
        assert f"input '{input_name}'" in action_run.summary

    def test_crashed_check_is_not_reported_as_invalid_configuration(
        self, action_run: ActionRun, mocker: MockerFixture
    ) -> None:
        mocker.patch("check_pr_requirements.checks.title.TitleCheck.evaluate", side_effect=ZeroDivisionError("PR text"))

        exit_code = action_run({**ONLY_TITLE, "pr-title": "feat: ok", "warn-checks": "title"})

        assert 1 == exit_code
        assert "configuration in the workflow file is invalid" not in action_run.summary
        assert "PR text" not in action_run.summary
