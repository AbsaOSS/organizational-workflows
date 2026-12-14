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

"""Branch name check: the source branch matches a pattern and, optionally, carries a ticket."""

import re
from dataclasses import dataclass

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition, missing_pr_data
from check_pr_requirements.configuration import InputSpec, InputValues
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, GuidanceText, PullRequest, Value


INPUTS = (
    InputSpec("branch-pattern", constants.DEFAULT_BRANCH_PATTERN),
    InputSpec("branch-require-ticket", "false"),
    InputSpec("branch-ticket-pattern", constants.DEFAULT_BRANCH_TICKET_PATTERN),
)


@dataclass(frozen=True)
class BranchNameConfiguration:
    """Validated branch name configuration."""

    pattern: re.Pattern[str]
    ticket_pattern: re.Pattern[str]
    require_ticket: bool

    @classmethod
    def from_inputs(cls, values: InputValues) -> BranchNameConfiguration:
        """Validate the branch name inputs; raises ConfigError when one is invalid."""
        return cls(
            pattern=values.pattern("branch-pattern"),
            ticket_pattern=values.pattern("branch-ticket-pattern"),
            require_ticket=values.boolean("branch-require-ticket"),
        )


class BranchNameCheck:
    """The branch matches branch-pattern and, when required, carries a ticket."""

    def __init__(self, configuration: BranchNameConfiguration) -> None:
        """Check branch names against a validated configuration."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> BranchNameCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(BranchNameConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The branch name check needs no external information."""
        return NO_FACTS

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail when the branch does not match branch-pattern or lacks a required ticket."""
        branch = pull_request.branch
        if not branch:
            return missing_pr_data("pr-branch")
        configuration = self.configuration
        if not configuration.pattern.search(branch):
            return Failure(f"branch name '{branch}' does not match pattern '{configuration.pattern.pattern}'")
        if configuration.require_ticket and not configuration.ticket_pattern.search(branch):
            return Failure(
                f"branch name '{branch}' must include a ticket after the prefix "
                f"(expected pattern '{configuration.ticket_pattern.pattern}', e.g. feature/123-user-login)"
            )
        return None

    def guidance(self) -> Guidance:
        """How to name the branch."""
        configuration = self.configuration
        details: tuple[GuidanceText, ...] = ()
        if configuration.require_ticket:
            details = (
                (
                    "Must include a ticket after the prefix, matching ",
                    Value(configuration.ticket_pattern.pattern),
                    ", e.g. ",
                    Value("feature/123-add-login"),
                    ".",
                ),
            )
        return Guidance(
            instruction=(
                "the branch name must match ",
                Value(configuration.pattern.pattern),
                ", e.g. ",
                Value("feature/add-login"),
                ".",
            ),
            details=details,
        )


DEFINITION = CheckDefinition(
    check_id="branch-name", name="Branch Name", inputs=INPUTS, configure=BranchNameCheck.from_inputs
)
