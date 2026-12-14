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

"""Tests for workflow command text: escaping, annotations and output entries."""

import pytest
from pytest_mock import MockerFixture
from support import parse_outputs

from check_pr_requirements.models import CheckResult, RunReport, Status
from check_pr_requirements.reporting.workflow_commands import (
    annotation_lines,
    escape_data,
    escape_property,
    format_outputs,
)


@pytest.mark.unit
class TestEscaping:
    """Escaping of workflow command messages and properties."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [("100%", "100%25"), ("a\r\nb", "a%0D%0Ab"), ("::x::", "::x::"), ("%0A", "%250A")],
    )
    def test_escape_data(self, value: str, expected: str) -> None:
        assert expected == escape_data(value)

    def test_escape_property_also_escapes_colon_and_comma(self) -> None:
        assert "a%3A b%2C c%25%0A" == escape_property("a: b, c%\n")


@pytest.mark.unit
class TestAnnotations:
    """One annotation per blocking or warning row."""

    def test_annotations_for_blocking_and_warning_rows_only(self) -> None:
        report = RunReport(
            (
                CheckResult("Warn Checks", Status.CONFIGURATION_ERROR, "config error: unknown"),
                CheckResult("PR Title", Status.FAILED, "title 'bad 100%\n::x' fails", "title"),
                CheckResult("PR Size", Status.FAILED, "big", "pr-size", warning_only=True),
                CheckResult("Label: one, two", Status.CONFIGURATION_ERROR, "config error: x", "label"),
                CheckResult("Target Branch", Status.EXECUTION_ERROR, "internal error: x", "target-branch"),
                CheckResult("Branch Name", Status.PASSED, check_id="branch-name"),
            )
        )

        assert [
            "::error title=Warn Checks::config error: unknown",
            "::error title=PR Title::title 'bad 100%25%0A::x' fails",
            "::warning title=PR Size::big",
            "::error title=Label%3A one%2C two::config error: x",
            "::error title=Target Branch::internal error: x",
        ] == annotation_lines(report)


@pytest.mark.unit
class TestOutputs:
    """GITHUB_OUTPUT entries."""

    def test_outputs_round_trip_multiline_values(self) -> None:
        outputs = {"summary": "## Title\n\n| a | b |", "skip-reason": "", "result": "fail"}

        assert outputs == parse_outputs(format_outputs(outputs))

    def test_output_entry_uses_a_random_delimiter(self) -> None:
        lines = format_outputs({"result": "fail"}).split("\n")

        assert lines[0].startswith("result<<ghadelimiter_")
        assert ["fail", lines[0].removeprefix("result<<"), ""] == lines[1:]

    def test_delimiter_is_regenerated_when_the_value_contains_it(self, mocker: MockerFixture) -> None:
        mocker.patch(
            "check_pr_requirements.reporting.workflow_commands.uuid.uuid4", side_effect=["clash", "clash", "fresh"]
        )

        assert "x<<ghadelimiter_fresh\nghadelimiter_clash\nghadelimiter_fresh\n" == format_outputs(
            {"x": "ghadelimiter_clash"}
        )
