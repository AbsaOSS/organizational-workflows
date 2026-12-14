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

"""The GitHub Actions runner: file commands (GITHUB_OUTPUT, GITHUB_STEP_SUMMARY) and the job log."""

import io
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from check_pr_requirements.reporting.workflow_commands import format_outputs


@dataclass(frozen=True)
class WorkflowFiles:
    """Paths of the runner's file commands; empty when the variable is unset."""

    output_path: str = ""
    summary_path: str = ""

    @classmethod
    def from_environ(cls, environ: Mapping[str, str]) -> WorkflowFiles:
        """Read GITHUB_OUTPUT and GITHUB_STEP_SUMMARY."""
        return cls(environ.get("GITHUB_OUTPUT", ""), environ.get("GITHUB_STEP_SUMMARY", ""))


def _append(path: str, text: str) -> None:
    if not path:
        return
    with Path(path).open("a", encoding="utf-8", newline="") as file:
        file.write(text)


def write_outputs(files: WorkflowFiles, outputs: Mapping[str, str]) -> None:
    """Append step outputs to GITHUB_OUTPUT (skipped when it is unset)."""
    _append(files.output_path, format_outputs(outputs))


def append_step_summary(files: WorkflowFiles, markdown: str) -> None:
    """Append markdown to the job summary (skipped when GITHUB_STEP_SUMMARY is unset)."""
    _append(files.summary_path, f"{markdown}\n")


def use_utf8_streams() -> None:
    """Write the job log as UTF-8 with LF line endings on every runner.

    Windows runners default to a legacy code page, which cannot encode the status emoji, and to CRLF.
    """
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", newline="\n")


def emit(lines: list[str]) -> None:
    """Write workflow commands and the report block to stdout, which the runner reads as a protocol.

    This is the one deliberate exception to "no print in production code": annotations and
    ::stop-commands:: must reach stdout verbatim, not through the logging formatter. Callers pass text
    that is already escaped or wrapped in ::stop-commands::.
    """
    for line in lines:
        print(line)
