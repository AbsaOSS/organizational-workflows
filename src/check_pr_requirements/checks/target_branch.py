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

"""Target branch check: the PR targets an allowed branch or the head of the PR below it in a stack."""

from dataclasses import dataclass
from fnmatch import fnmatchcase

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition, missing_pr_data
from check_pr_requirements.configuration import InputSpec, InputValues, ListInput, split_items
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, PullRequest, StackLookup, Value


INPUTS = (
    InputSpec("allowed-target-branches"),
    InputSpec("allow-stacked-prs", constants.DEFAULT_ALLOW_STACKED_PRS),
    InputSpec("repo-default-branch", action_input=False),
)

_STACK_UNAVAILABLE = " (the stack of this PR could not be looked up)"


@dataclass(frozen=True)
class TargetBranchConfiguration:
    """Validated target branch configuration."""

    allowed: ListInput
    allow_stacked_prs: bool

    @classmethod
    def from_inputs(cls, values: InputValues) -> TargetBranchConfiguration:
        """The allowed list (explicit, else the repository default branch, else main,master) and the stack setting.

        Raises:
            ConfigError: allow-stacked-prs is not a boolean.
        """
        allowed_text = values.text("allowed-target-branches") or values.text("repo-default-branch")
        allowed_text = allowed_text or constants.DEFAULT_ALLOWED_TARGET_BRANCHES
        items = split_items(allowed_text)
        # A multi-line list (e.g. a YAML block scalar) is shown on one line in messages and guidance.
        display = ",".join(items) if "\n" in allowed_text else allowed_text
        return cls(
            allowed=ListInput(items=items, text=display),
            allow_stacked_prs=values.boolean("allow-stacked-prs"),
        )


def targets_open_pr_in_stack(stack: StackLookup, target_branch: str) -> bool:
    """Whether another open PR in the stack has the target branch as its head."""
    return any(
        member.number != stack.pull_request_number and member.state == "open" and member.head_ref == target_branch
        for member in stack.members
    )


class TargetBranchCheck:
    """The PR targets an allowed branch (globs, where * also matches /) or a stacked PR head."""

    def __init__(self, configuration: TargetBranchConfiguration) -> None:
        """Check target branches against a validated configuration."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> TargetBranchCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(TargetBranchConfiguration.from_inputs(values))

    def _is_allowed(self, target: str) -> bool:
        return any(fnmatchcase(target, pattern) for pattern in self.configuration.allowed.items)

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The stack, only when the target is not allowed by the list and stacked PRs count."""
        target = pull_request.target_branch
        if not target or self._is_allowed(target) or not self.configuration.allow_stacked_prs:
            return NO_FACTS
        return frozenset({Fact.STACK})

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail unless the target is allowed by the list or is the head of another open PR in the stack."""
        target = pull_request.target_branch
        if not target:
            return missing_pr_data("target-branch")
        if self._is_allowed(target):
            return None
        message = f"target branch '{target}' not in allowed list: {self.configuration.allowed.text}"
        if not self.configuration.allow_stacked_prs:
            return Failure(message)
        stack = facts.stack
        if stack is None or not stack.available:
            return Failure(message + _STACK_UNAVAILABLE)
        if targets_open_pr_in_stack(stack, target):
            return None
        return Failure(message)

    def guidance(self) -> Guidance:
        """Where to retarget the PR."""
        return Guidance(
            ("retarget the PR to an allowed branch: ", Value(self.configuration.allowed.text, "main, master"), ".")
        )


DEFINITION = CheckDefinition(
    check_id="target-branch", name="Target Branch", inputs=INPUTS, configure=TargetBranchCheck.from_inputs
)
