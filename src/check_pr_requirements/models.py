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

"""Domain models: pull request facts, check results with their warning policy, guidance and the run report."""

from dataclasses import dataclass
from enum import StrEnum


@dataclass(frozen=True)
class PullRequest:
    """The pull request as the event (or the workflow) describes it; an empty value means not provided.

    The counts stay as given: a check that needs them as numbers validates them, so malformed wiring is
    reported only when that check is enabled.
    """

    title: str = ""
    body: str = ""
    branch: str = ""
    number: str = ""
    target_branch: str = ""
    files_changed: str = ""
    additions: str = ""
    deletions: str = ""
    labels: tuple[str, ...] = ()
    author: str = ""


class Fact(StrEnum):
    """External information a check can ask the application to obtain before it is evaluated."""

    STACK = "stack"


@dataclass(frozen=True)
class StackedPullRequest:
    """One pull request of a stack, as reported by the GitHub stacks API."""

    number: int
    state: str
    head_ref: str


@dataclass(frozen=True)
class StackLookup:
    """The stack of a pull request; `available` is False when it could not be looked up."""

    available: bool
    pull_request_number: int = 0
    members: tuple[StackedPullRequest, ...] = ()

    @classmethod
    def unavailable(cls) -> StackLookup:
        """A lookup that could not be made or whose response could not be used."""
        return cls(available=False)


@dataclass(frozen=True)
class Facts:
    """External information handed to the checks; `stack` is None when no check asked for it."""

    release_notes_outcome: str = ""
    stack: StackLookup | None = None


@dataclass(frozen=True)
class Value:
    """A configured value or an example, shown verbatim; `fallback` is shown when it is empty."""

    text: str
    fallback: str = "-"


GuidanceText = tuple[str | Value, ...]


@dataclass(frozen=True)
class Guidance:
    """How to fix a failed requirement: one instruction and optional details, without any formatting."""

    instruction: GuidanceText
    details: tuple[GuidanceText, ...] = ()


@dataclass(frozen=True)
class Failure:
    """A requirement the pull request does not meet, with the reason."""

    reason: str


class Status(StrEnum):
    """What happened to one summary row."""

    PASSED = "passed"
    FAILED = "failed"
    CONFIGURATION_ERROR = "configuration-error"
    EXECUTION_ERROR = "execution-error"


@dataclass(frozen=True)
class CheckResult:
    """One row of the summary table.

    `check_id` is None for rows about action-level settings, which are not counted as checks.
    `warning_only` is the policy applied to a failed requirement listed in warn-checks; it never applies
    to configuration or execution errors.
    """

    name: str
    status: Status
    message: str = ""
    check_id: str | None = None
    guidance: Guidance | None = None
    warning_only: bool = False

    @property
    def is_warning(self) -> bool:
        """A failed requirement that does not block the PR."""
        return self.status is Status.FAILED and self.warning_only

    @property
    def is_blocking(self) -> bool:
        """Whether this row fails the job."""
        return self.status is not Status.PASSED and not self.is_warning


@dataclass(frozen=True)
class RunReport:
    """All rows of a run, in display order, with the derived counts."""

    results: tuple[CheckResult, ...] = ()

    @property
    def _check_rows(self) -> list[CheckResult]:
        return [result for result in self.results if result.check_id is not None]

    @property
    def pass_count(self) -> int:
        """Checks that passed."""
        return sum(1 for result in self._check_rows if result.status is Status.PASSED)

    @property
    def warn_count(self) -> int:
        """Failed checks reported as warnings."""
        return sum(1 for result in self._check_rows if result.is_warning)

    @property
    def fail_count(self) -> int:
        """Checks that failed, are misconfigured or could not run."""
        return sum(1 for result in self._check_rows if result.is_blocking)

    @property
    def config_error_count(self) -> int:
        """Invalid action-level settings (not counted as checks)."""
        return sum(1 for result in self.results if result.check_id is None)

    @property
    def total_count(self) -> int:
        """Checks that ran."""
        return len(self._check_rows)

    @property
    def blocking_count(self) -> int:
        """Rows that fail the job."""
        return self.fail_count + self.config_error_count

    @property
    def result(self) -> str:
        """Overall result: pass or fail."""
        return "fail" if self.blocking_count else "pass"

    @property
    def failed_check_ids(self) -> list[str]:
        """Ids of blocking checks, in registry order."""
        return [result.check_id for result in self._check_rows if result.check_id and result.is_blocking]


@dataclass(frozen=True)
class Bypass:
    """Why all checks are skipped: e.g. subject `author`, value `dependabot[bot]`, input `skip-actors`."""

    subject: str
    value: str
    input_name: str
