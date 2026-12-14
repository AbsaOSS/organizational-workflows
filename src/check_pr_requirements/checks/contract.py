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

"""The contract every check fulfils and the definition that registers it."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from check_pr_requirements.configuration import InputSpec, InputValues
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, PullRequest


NO_FACTS: frozenset[Fact] = frozenset()


class Check(Protocol):
    """A configured check; it evaluates typed data only and performs no I/O."""

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """External information the evaluation of this pull request needs; usually NO_FACTS."""

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """None when the pull request meets the requirement, the failure otherwise.

        Raises:
            ConfigError: PR data wired through an input is malformed, e.g. a non-numeric files-changed.
        """

    def guidance(self) -> Guidance:
        """How to fix a failure, from the check's configuration."""


@dataclass(frozen=True)
class CheckDefinition:
    """A check as the registry lists it.

    `configure` builds the check from the values of `inputs`, raising ConfigError when any of them is
    invalid; it is only called when the check is enabled.
    """

    check_id: str
    name: str
    inputs: tuple[InputSpec, ...]
    configure: Callable[[InputValues], Check]
    enabled_by_default: bool = False

    @property
    def toggle(self) -> InputSpec:
        """The input that enables the check, e.g. check-pr-size."""
        return InputSpec(f"check-{self.check_id}", "true" if self.enabled_by_default else "false")


def missing_pr_data(input_name: str) -> Failure:
    """The failure for PR data that is empty, e.g. outside a pull_request event."""
    return Failure(f"input '{input_name}' is empty (run on a pull_request event or pass it explicitly)")
