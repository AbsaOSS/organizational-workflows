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

"""Plain-text report for the job log."""

import secrets

from check_pr_requirements.constants import STOP_COMMANDS_PREFIX
from check_pr_requirements.models import CheckResult, RunReport, Status
from check_pr_requirements.reporting.summary import result_line_extras


def _icon(result: CheckResult) -> str:
    if result.status is Status.PASSED:
        return "✅"
    if result.status is Status.FAILED:
        return "🟡" if result.warning_only else "❌"
    return "⚠️"


def _row(result: CheckResult) -> str:
    if result.status is Status.PASSED:
        return f"  {_icon(result)} {result.name}"
    prefix = "fail: " if result.status is Status.FAILED else ""
    return f"  {_icon(result)} {result.name}: {prefix}{result.message}"


def render_report(report: RunReport, stop_token: str | None = None) -> list[str]:
    """The report lines, wrapped in ::stop-commands:: so PR-controlled text cannot issue workflow commands."""
    token = stop_token or f"{STOP_COMMANDS_PREFIX}{secrets.token_hex(16)}"
    lines = [
        f"::stop-commands::{token}",
        "",
        f"PR Requirements: {report.pass_count}/{report.total_count} passed{result_line_extras(report)}",
    ]
    lines.extend(_row(result) for result in report.results)
    lines.append(f"::{token}::")
    return lines


def render_bypass(reason: str) -> list[str]:
    """Log lines of a bypassed run; the reason is already inert."""
    return ["", f"PR Requirements: skipped ({reason})"]
