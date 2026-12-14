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

"""Tests for the GitHub Actions runner adapter: file commands and the job log."""

from pathlib import Path

import pytest
from support import parse_outputs

from check_pr_requirements.adapters.actions import WorkflowFiles, append_step_summary, emit, write_outputs


@pytest.mark.unit
class TestFileCommands:
    """GITHUB_OUTPUT and GITHUB_STEP_SUMMARY."""

    def test_outputs_are_appended(self, tmp_path: Path) -> None:
        files = WorkflowFiles(str(tmp_path / "out"), str(tmp_path / "summary"))

        write_outputs(files, {"a": "1"})
        write_outputs(files, {"b": "2"})

        assert {"a": "1", "b": "2"} == parse_outputs((tmp_path / "out").read_text(encoding="utf-8"))

    def test_summary_is_appended_with_lf_line_endings(self, tmp_path: Path) -> None:
        files = WorkflowFiles(str(tmp_path / "out"), str(tmp_path / "summary"))

        append_step_summary(files, "## Summary\nline")

        assert b"## Summary\nline\n" == (tmp_path / "summary").read_bytes()

    def test_files_come_from_the_environment(self) -> None:
        environ = {"GITHUB_OUTPUT": "/runner/out", "GITHUB_STEP_SUMMARY": "/runner/summary"}

        assert WorkflowFiles("/runner/out", "/runner/summary") == WorkflowFiles.from_environ(environ)

    def test_unset_files_are_skipped_silently(self) -> None:
        files = WorkflowFiles.from_environ({})

        write_outputs(files, {"a": "1"})
        append_step_summary(files, "x")

        assert WorkflowFiles("", "") == files


@pytest.mark.unit
class TestEmit:
    """The job log protocol on stdout."""

    def test_lines_are_printed_verbatim(self, capsys: pytest.CaptureFixture[str]) -> None:
        emit(["::error title=x::y", "", "plain"])

        assert "::error title=x::y\n\nplain\n" == capsys.readouterr().out
