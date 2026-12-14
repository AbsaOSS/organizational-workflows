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

"""Tests for the log report."""

import pytest

from check_pr_requirements.models import CheckResult, RunReport, Status
from check_pr_requirements.reporting.console import render_bypass, render_report


@pytest.mark.unit
class TestRenderReport:
    """The report block of the job log."""

    def test_report_is_wrapped_in_stop_commands(self) -> None:
        report = RunReport(
            (
                CheckResult("Warn Checks", Status.CONFIGURATION_ERROR, "config error: unknown"),
                CheckResult("PR Title", Status.FAILED, "bad\n::error::injected", "title"),
                CheckResult("PR Size", Status.FAILED, "big", "pr-size", warning_only=True),
                CheckResult("Label Presence", Status.CONFIGURATION_ERROR, "config error: x", "label"),
                CheckResult("Target Branch", Status.EXECUTION_ERROR, "internal error: x", "target-branch"),
                CheckResult("Branch Name", Status.PASSED, check_id="branch-name"),
            )
        )

        assert [
            "::stop-commands::token",
            "",
            "PR Requirements: 1/5 passed, 1 with warnings, 1 configuration error(s)",
            "  ⚠️ Warn Checks: config error: unknown",
            "  ❌ PR Title: fail: bad\n::error::injected",
            "  🟡 PR Size: fail: big",
            "  ⚠️ Label Presence: config error: x",
            "  ⚠️ Target Branch: internal error: x",
            "  ✅ Branch Name",
            "::token::",
        ] == render_report(report, "token")

    def test_default_token_is_prefixed(self) -> None:
        assert render_report(RunReport())[0].startswith("::stop-commands::check-pr-requirements-")

    def test_default_token_is_random(self) -> None:
        assert render_report(RunReport())[0] != render_report(RunReport())[0]


@pytest.mark.unit
class TestRenderBypass:
    """The log lines of a bypassed run."""

    def test_bypass_line(self) -> None:
        expected = ["", "PR Requirements: skipped (author bot matched skip-actors)"]

        assert expected == render_bypass("author bot matched skip-actors")
