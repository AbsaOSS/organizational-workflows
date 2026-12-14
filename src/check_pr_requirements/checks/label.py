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

"""Label check: the PR carries at least one label, or every required label."""

from dataclasses import dataclass

from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition
from check_pr_requirements.configuration import InputSpec, InputValues, ListInput
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, PullRequest, Value


INPUTS = (InputSpec("required-labels"),)


@dataclass(frozen=True)
class LabelConfiguration:
    """The labels the PR must carry; none means any label will do."""

    required_labels: ListInput

    @classmethod
    def from_inputs(cls, values: InputValues) -> LabelConfiguration:
        """Read the label inputs."""
        return cls(required_labels=values.items("required-labels"))


class LabelCheck:
    """The PR has labels, including every required one (compared ignoring case)."""

    def __init__(self, configuration: LabelConfiguration) -> None:
        """Check labels against the configuration."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> LabelCheck:
        """The check configured from its inputs."""
        return cls(LabelConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The label check needs no external information."""
        return NO_FACTS

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail when the PR has no labels or misses a required one."""
        labels = {label.lower() for label in pull_request.labels}
        if not labels:
            return Failure("PR has no labels")
        required = self.configuration.required_labels.items
        missing = [label for label in required if label.lower() not in labels]
        if missing:
            return Failure(f"missing required labels: {' '.join(missing)}")
        return None

    def guidance(self) -> Guidance:
        """Which labels to add."""
        required = self.configuration.required_labels
        if required.items:
            return Guidance(("add the required label(s): ", Value(required.text), "."))
        return Guidance(("add at least one label to the PR.",))


DEFINITION = CheckDefinition(check_id="label", name="Label Presence", inputs=INPUTS, configure=LabelCheck.from_inputs)
