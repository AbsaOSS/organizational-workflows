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

"""Tests for the release notes check."""

import pytest
from support import configure, guidance_lines, reason

from check_pr_requirements.checks import release_notes
from check_pr_requirements.models import Facts, PullRequest


@pytest.mark.unit
class TestReleaseNotesCheck:
    """Reporting of the external release notes step."""

    @pytest.mark.parametrize(
        ("outcome", "expected"),
        [
            ("success", None),
            (
                "failure",
                "release notes are missing, not a bullet list, or a placeholder (see the release notes step log)",
            ),
            ("", "release notes result unavailable (the release notes step did not run)"),
            ("skipped", "release notes result unavailable (the release notes step did not run)"),
            ("cancelled", "release notes result unavailable (the release notes step did not run)"),
        ],
    )
    def test_outcome_of_the_release_notes_step(self, outcome: str, expected: str | None) -> None:
        check = configure(release_notes.DEFINITION)

        assert expected == reason(check.evaluate(PullRequest(), Facts(release_notes_outcome=outcome)))


@pytest.mark.unit
class TestReleaseNotesGuidance:
    """The "How to fix" guidance of the release notes check."""

    def test_guidance_with_default_skip_labels(self) -> None:
        assert [
            "- **Release Notes** — add a heading matching `## [Rr]elease [Nn]otes` followed directly by a bullet list, "
            "e.g. `- Added retry logic`.",
            "  - If the change needs no release notes, add a label: `no RN`.",
        ] == guidance_lines(release_notes.DEFINITION, {})

    def test_explicitly_empty_skip_labels_drop_the_skip_tip(self) -> None:
        values = {"release-notes-skip-labels": "", "release-notes-tag": "## Notes"}

        assert [
            "- **Release Notes** — add a heading matching `## Notes` followed directly by a bullet list, "
            "e.g. `- Added retry logic`."
        ] == guidance_lines(release_notes.DEFINITION, values)
