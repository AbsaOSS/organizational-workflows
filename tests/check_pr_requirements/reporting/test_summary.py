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

"""Tests for the markdown summary."""

import pytest

from check_pr_requirements.models import Bypass, CheckResult, Guidance, RunReport, Status, Value
from check_pr_requirements.reporting.summary import (
    render_bypass_summary,
    render_guidance,
    render_summary,
    skip_reason,
)

TABLE_HEADER = "## PR Requirements Check\n\n| Check | Status | Details |\n|-------|--------|---------|\n"
HOW_TO_FIX = "\n### How to fix\n\nThe checks above must pass before this PR can merge.\n\n"


@pytest.mark.unit
class TestRenderSummary:
    """The results table, the result line and the "How to fix" section."""

    def test_passing_run_has_no_how_to_fix(self) -> None:
        report = RunReport((CheckResult("PR Title", Status.PASSED, check_id="title"),))

        assert TABLE_HEADER + "| PR Title | ✅ Pass | - |\n\n**Result:** 1/1 checks passed" == render_summary(report)

    def test_every_status_and_the_how_to_fix_section(self) -> None:
        report = RunReport(
            (
                CheckResult(
                    "Warn Checks",
                    Status.CONFIGURATION_ERROR,
                    "config error: unknown",
                    guidance=Guidance(("tip",)),
                ),
                CheckResult("PR Title", Status.FAILED, "bad", "title", Guidance(("tip",), (("more",),))),
                CheckResult("PR Size", Status.FAILED, "big", "pr-size", Guidance(("never shown",)), warning_only=True),
                CheckResult("Label Presence", Status.CONFIGURATION_ERROR, "config error: x", "label"),
                CheckResult("Branch Name", Status.PASSED, check_id="branch-name"),
            )
        )

        assert (
            TABLE_HEADER + "| Warn Checks | ⚠️ Error | `config error: unknown` |\n"
            "| PR Title | ❌ Fail | `bad` |\n"
            "| PR Size | 🟡 Warning | `big` |\n"
            "| Label Presence | ⚠️ Error | `config error: x` |\n"
            "| Branch Name | ✅ Pass | - |\n"
            "\n"
            "**Result:** 1/4 checks passed, 1 with warnings, 1 configuration error(s)\n"
            + HOW_TO_FIX
            + "- **Warn Checks** — tip\n"
            "- **PR Title** — tip\n"
            "  - more\n"
            "- **Label Presence** — the action configuration in the workflow file is invalid; "
            "fix the input named in the details above."
        ) == render_summary(report)

    def test_execution_error_points_at_the_log_not_the_configuration(self) -> None:
        report = RunReport(
            (CheckResult("PR Title", Status.EXECUTION_ERROR, "internal error: the check raised KeyError", "title"),)
        )

        assert render_summary(report).endswith(
            HOW_TO_FIX + "- **PR Title** — the check could not run because of an error in the action, not in this PR "
            "or its configuration; the job log names the error type. Re-run the job, and report it at "
            "https://github.com/AbsaOSS/check-pr-requirements/issues if it persists."
        )

    def test_execution_error_shows_as_an_error_row(self) -> None:
        report = RunReport((CheckResult("PR Title", Status.EXECUTION_ERROR, "internal error: x", "title"),))

        assert "| PR Title | ⚠️ Error | `internal error: x` |" in render_summary(report)

    def test_warnings_only_mention_warnings_without_how_to_fix(self) -> None:
        report = RunReport(
            (
                CheckResult("PR Title", Status.FAILED, "bad", "title", warning_only=True),
                CheckResult("PR Size", Status.PASSED, check_id="pr-size"),
            )
        )

        assert render_summary(report).endswith("**Result:** 1/2 checks passed, 1 with warnings")

    def test_details_are_inert_code_spans(self) -> None:
        report = RunReport((CheckResult("PR Title", Status.FAILED, "bad `title`\nwith |pipe|", "title"),))

        assert "| PR Title | ❌ Fail | `bad title with \\|pipe\\|` |" in render_summary(report)

    def test_empty_detail_is_a_dash(self) -> None:
        report = RunReport((CheckResult("PR Title", Status.FAILED, "``", "title"),))

        assert "| PR Title | ❌ Fail | - |" in render_summary(report)


@pytest.mark.unit
class TestRenderGuidance:
    """Formatting of check guidance: bullets, bold names and code spans."""

    def test_instruction_and_details_become_bullets(self) -> None:
        guidance = Guidance(("set ", Value("x"), "."), (("first",), ("second ", Value("y"))))

        assert ["- **Name** — set `x`.", "  - first", "  - second `y`"] == render_guidance("Name", guidance)

    def test_values_are_inert_code_spans(self) -> None:
        assert ["- **Name** — `ab c`"] == render_guidance("Name", Guidance((Value("a`b\nc"),)))

    @pytest.mark.parametrize(("value", "expected"), [(Value(""), "`-`"), (Value("``", "main"), "`main`")])
    def test_empty_value_shows_its_fallback(self, value: Value, expected: str) -> None:
        assert [f"- **Name** — {expected}"] == render_guidance("Name", Guidance((value,)))


@pytest.mark.unit
class TestBypassSummary:
    """The summary and reason of a bypassed run."""

    def test_bypass_summary_is_inert(self) -> None:
        bypass = Bypass("label", "skip`me\nnow", "skip-labels")

        assert (
            "## PR Requirements Check\n\nChecks skipped: label `skipme now` matched `skip-labels`."
            == render_bypass_summary(bypass)
        )

    def test_skip_reason_is_inert(self) -> None:
        assert "label skipme now matched skip-labels" == skip_reason(Bypass("label", "skip`me\nnow", "skip-labels"))
