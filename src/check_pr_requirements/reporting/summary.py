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

"""Markdown summary shared by the job summary, the `summary` output and the PR comment."""

from check_pr_requirements.models import Bypass, CheckResult, Guidance, GuidanceText, RunReport, Status, Value


HEADING = "## PR Requirements Check"
ISSUES_URL = "https://github.com/AbsaOSS/check-pr-requirements/issues"

_CONFIGURATION_ERROR_TIP = (
    "the action configuration in the workflow file is invalid; fix the input named in the details above."
)
_EXECUTION_ERROR_TIP = (
    "the check could not run because of an error in the action, not in this PR or its configuration; "
    f"the job log names the error type. Re-run the job, and report it at {ISSUES_URL} if it persists."
)


def inert(text: str) -> str:
    """Flatten newlines and drop backticks so PR-controlled text cannot break out of a code span."""
    return text.replace("\n", " ").replace("`", "")


def code_span(value: str, fallback: str = "-") -> str:
    """A value as an inert inline code span, or the fallback when nothing is left of it."""
    return f"`{inert(value) or fallback}`"


def _text(parts: GuidanceText) -> str:
    return "".join(code_span(part.text, part.fallback) if isinstance(part, Value) else part for part in parts)


def render_guidance(name: str, guidance: Guidance) -> list[str]:
    """The "How to fix" bullet of one row: the instruction, then its details as sub-bullets."""
    lines = [f"- **{name}** — {_text(guidance.instruction)}"]
    lines.extend(f"  - {_text(detail)}" for detail in guidance.details)
    return lines


def _status(result: CheckResult) -> str:
    if result.status is Status.PASSED:
        return "✅ Pass"
    if result.status is Status.FAILED:
        return "🟡 Warning" if result.warning_only else "❌ Fail"
    return "⚠️ Error"


def _detail(result: CheckResult) -> str:
    if result.status is Status.PASSED:
        return "-"
    detail = inert(result.message).replace("|", "\\|")
    return f"`{detail}`" if detail else "-"


def result_line_extras(report: RunReport) -> str:
    """The warning and configuration error suffix of the result line, e.g. ', 1 with warnings'."""
    extras = ""
    if report.warn_count:
        extras += f", {report.warn_count} with warnings"
    if report.config_error_count:
        extras += f", {report.config_error_count} configuration error(s)"
    return extras


def _fix_for(result: CheckResult) -> list[str]:
    if not result.is_blocking:
        return []
    if result.status is Status.EXECUTION_ERROR:
        return render_guidance(result.name, Guidance((_EXECUTION_ERROR_TIP,)))
    if result.guidance is not None:
        return render_guidance(result.name, result.guidance)
    return render_guidance(result.name, Guidance((_CONFIGURATION_ERROR_TIP,)))


def _how_to_fix(report: RunReport) -> list[str]:
    lines = ["", "### How to fix", "", "The checks above must pass before this PR can merge.", ""]
    for result in report.results:
        lines.extend(_fix_for(result))
    return lines


def render_summary(report: RunReport) -> str:
    """The results table, the result line and, when the PR is blocked, the "How to fix" section."""
    lines = [HEADING, "", "| Check | Status | Details |", "|-------|--------|---------|"]
    lines.extend(f"| {result.name} | {_status(result)} | {_detail(result)} |" for result in report.results)
    lines.append("")
    lines.append(f"**Result:** {report.pass_count}/{report.total_count} checks passed{result_line_extras(report)}")
    if report.blocking_count:
        lines.extend(_how_to_fix(report))
    return "\n".join(lines)


def skip_reason(bypass: Bypass) -> str:
    """Plain-text bypass reason, e.g. 'author dependabot[bot] matched skip-actors'."""
    return f"{bypass.subject} {inert(bypass.value)} matched {bypass.input_name}"


def render_bypass_summary(bypass: Bypass) -> str:
    """Summary of a bypassed run."""
    return f"{HEADING}\n\nChecks skipped: {bypass.subject} `{inert(bypass.value)}` matched `{bypass.input_name}`."
