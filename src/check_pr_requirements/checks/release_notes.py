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

"""Release notes check: reports the outcome of the AbsaOSS/release-notes-presence-check step.

The release notes rules live in that external action; this check only turns its outcome into a row.
"""

from dataclasses import dataclass

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition
from check_pr_requirements.configuration import InputSpec, InputValues, ListInput
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, GuidanceText, PullRequest, Value


INPUTS = (
    InputSpec("release-notes-tag", constants.DEFAULT_RELEASE_NOTES_TAG),
    # An explicitly empty value means "no skip labels" for the guidance.
    InputSpec("release-notes-skip-labels", constants.DEFAULT_RELEASE_NOTES_SKIP_LABELS, keep_explicit_empty=True),
)


@dataclass(frozen=True)
class ReleaseNotesConfiguration:
    """The release notes settings shown in the guidance."""

    tag: str
    skip_labels: ListInput

    @classmethod
    def from_inputs(cls, values: InputValues) -> ReleaseNotesConfiguration:
        """Read the release notes inputs."""
        return cls(tag=values.text("release-notes-tag"), skip_labels=values.items("release-notes-skip-labels"))


class ReleaseNotesCheck:
    """The external release notes step succeeded."""

    def __init__(self, configuration: ReleaseNotesConfiguration) -> None:
        """Report the external step with the configured guidance."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> ReleaseNotesCheck:
        """The check configured from its inputs."""
        return cls(ReleaseNotesConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The step outcome is always part of the facts."""
        return NO_FACTS

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Pass when the external step succeeded."""
        if facts.release_notes_outcome == "success":
            return None
        if facts.release_notes_outcome == "failure":
            return Failure(
                "release notes are missing, not a bullet list, or a placeholder (see the release notes step log)"
            )
        return Failure("release notes result unavailable (the release notes step did not run)")

    def guidance(self) -> Guidance:
        """How to add release notes."""
        details: tuple[GuidanceText, ...] = ()
        skip_labels = self.configuration.skip_labels
        if skip_labels.items:
            details = (("If the change needs no release notes, add a label: ", Value(skip_labels.text), "."),)
        return Guidance(
            instruction=(
                "add a heading matching ",
                Value(self.configuration.tag),
                " followed directly by a bullet list, e.g. ",
                Value("- Added retry logic"),
                ".",
            ),
            details=details,
        )


DEFINITION = CheckDefinition(
    check_id="release-notes", name="Release Notes", inputs=INPUTS, configure=ReleaseNotesCheck.from_inputs
)
