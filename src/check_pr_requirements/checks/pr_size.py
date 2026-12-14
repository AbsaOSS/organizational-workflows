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

"""PR size check: changed files and, optionally, changed lines stay within limits."""

from dataclasses import dataclass

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition, missing_pr_data
from check_pr_requirements.configuration import InputSpec, InputValues, is_whole_number, parse_whole_number
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, GuidanceText, PullRequest, Value


INPUTS = (
    InputSpec("max-files-changed", constants.DEFAULT_MAX_FILES_CHANGED),
    InputSpec("max-lines-changed"),
)


@dataclass(frozen=True)
class PrSizeConfiguration:
    """Validated size limits; `max_lines` is None when changed lines are not limited."""

    max_files: int
    max_lines: int | None

    @classmethod
    def from_inputs(cls, values: InputValues) -> PrSizeConfiguration:
        """Validate the size limits; raises ConfigError when one is invalid."""
        return cls(
            max_files=values.whole_number("max-files-changed"),
            max_lines=values.optional_whole_number("max-lines-changed"),
        )


def _line_counts_failure(additions: str, deletions: str) -> Failure | None:
    """The failure when the line counts are missing or not whole numbers."""
    for name, value in (("additions", additions), ("deletions", deletions)):
        if not value:
            return missing_pr_data(name)
    if not (is_whole_number(additions) and is_whole_number(deletions)):
        return Failure(f"invalid line counts (additions '{additions}', deletions '{deletions}')")
    return None


class PrSizeCheck:
    """The PR changes no more files (or lines, with max-lines-changed) than allowed."""

    def __init__(self, configuration: PrSizeConfiguration) -> None:
        """Check PR sizes against validated limits."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> PrSizeCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(PrSizeConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The size check needs no external information."""
        return NO_FACTS

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail when a limit is exceeded; a non-numeric files-changed is a configuration error.

        Raises:
            ConfigError: files-changed is set but not a whole number.
        """
        if not pull_request.files_changed:
            return missing_pr_data("files-changed")
        files_changed = parse_whole_number("files-changed", pull_request.files_changed)
        configuration = self.configuration

        exceeded = []
        if files_changed > configuration.max_files:
            exceeded.append(f"PR changes {files_changed} files (maximum {configuration.max_files})")
        if configuration.max_lines is not None:
            line_counts_failure = _line_counts_failure(pull_request.additions, pull_request.deletions)
            if line_counts_failure:
                return line_counts_failure
            lines_changed = int(pull_request.additions) + int(pull_request.deletions)
            if lines_changed > configuration.max_lines:
                exceeded.append(f"PR changes {lines_changed} lines (maximum {configuration.max_lines})")
        return Failure("; ".join(exceeded)) if exceeded else None

    def guidance(self) -> Guidance:
        """How to bring the PR within the limits."""
        configuration = self.configuration
        details: tuple[GuidanceText, ...] = ()
        if configuration.max_lines is not None:
            details = (
                ("Keep changed lines (additions + deletions) at or below ", Value(str(configuration.max_lines)), "."),
            )
        return Guidance(
            instruction=(
                "keep changed files at or below ",
                Value(str(configuration.max_files), "50"),
                "; split larger changes into smaller PRs.",
            ),
            details=details,
        )


DEFINITION = CheckDefinition(check_id="pr-size", name="PR Size", inputs=INPUTS, configure=PrSizeCheck.from_inputs)
