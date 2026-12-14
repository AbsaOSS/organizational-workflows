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

"""Tests for the PR description check."""

import pytest
from support import configure, reason

from check_pr_requirements.checks import description
from check_pr_requirements.errors import ConfigError
from check_pr_requirements.models import Facts, PullRequest
from check_pr_requirements.reporting.summary import render_guidance

TEMPLATE = "## Overview\n<!-- Describe your change here please -->\n\n## Release Notes\n<!-- - Added X -->\n"
LARGE_FILLER = "x" * 130_000
FULLWIDTH_DIGIT_FIVE = chr(0xFF15)


def evaluate(body: str, **configuration: str) -> str | None:
    """The failure reason of the description check for a body, or None when it passes."""
    check = configure(description.DEFINITION, **configuration)
    return reason(check.evaluate(PullRequest(body=body), Facts()))


@pytest.mark.unit
class TestDescriptionConfiguration:
    """Validation of the description inputs."""

    @pytest.mark.parametrize("min_length", ["abc", "-1", "1.5", " 5", FULLWIDTH_DIGIT_FIVE])
    def test_invalid_min_length_is_a_config_error(self, min_length: str) -> None:
        with pytest.raises(
            ConfigError, match=f"^input 'description-min-length' must be a whole number, got '{min_length}'$"
        ):
            configure(description.DEFINITION, description_min_length=min_length)

    @pytest.mark.parametrize(
        "values",
        [
            {"description-ignore-comments": "maybe"},
            {"description-require-section-content": "maybe"},
            {"description-require-section-content": "maybe", "description-required-sections": "## Missing"},
        ],
    )
    def test_invalid_boolean_is_a_config_error(self, values: dict[str, str]) -> None:
        with pytest.raises(ConfigError, match="must be true or false, got 'maybe'"):
            configure(description.DEFINITION, values)

    def test_required_sections_may_be_listed_on_separate_lines(self) -> None:
        expected = "PR description missing required sections: ## Release Notes"

        assert expected == evaluate(
            "## Overview\nlong enough body text", description_required_sections="## Overview\n## Release Notes\n"
        )


@pytest.mark.unit
class TestDescriptionLength:
    """Presence and minimum length of the description."""

    @pytest.mark.parametrize(
        ("body", "min_length"),
        [
            ("This is a valid PR description with enough content.", ""),
            ("Short but enough text here", "10"),
            ("-" * 100, ""),
            ("\n\n\nActual content here that is long enough\n\n", ""),
            ("This has pipes | in | it and that is fine for description", ""),
            ("x", "1"),
            ("-n", "1"),
            ("\n\n", "0"),
            ("žluťoučký kůň úpěl ďábelské ódy", "31"),
        ],
    )
    def test_long_enough_description_passes(self, body: str, min_length: str) -> None:
        assert evaluate(body, description_min_length=min_length) is None

    @pytest.mark.parametrize(
        ("body", "min_length", "expected"),
        [
            ("", "", "PR description is empty"),
            ("Too short", "", "PR description too short (9 chars, minimum 20)"),
            ("abc", "10", "PR description too short (3 chars, minimum 10)"),
            ("   ", "", "PR description too short (0 chars, minimum 20)"),
            ("\n\n\n\n", "", "PR description too short (0 chars, minimum 20)"),
            ("\n\n\nshort\n\n", "6", "PR description too short (5 chars, minimum 6)"),
            ("žluťoučký kůň úpěl ďábelské ódy", "32", "PR description too short (31 chars, minimum 32)"),
        ],
    )
    def test_empty_or_short_description_fails(self, body: str, min_length: str, expected: str) -> None:
        assert expected == evaluate(body, description_min_length=min_length)

    def test_inner_whitespace_counts_toward_length(self) -> None:
        assert evaluate("  a   b  ", description_min_length="5") is None

    def test_template_comments_count_toward_length_by_default(self) -> None:
        assert evaluate(TEMPLATE, description_min_length="40") is None

    def test_ignored_comments_do_not_count_toward_length(self) -> None:
        expected = "PR description too short (30 chars, minimum 40)"

        assert expected == evaluate(TEMPLATE, description_min_length="40", description_ignore_comments="true")

    @pytest.mark.parametrize("body", ["<!-- only a comment -->\n\n", "<!-- a -->\n<!-- b -->"])
    def test_comment_only_body_is_empty_when_comments_are_ignored(self, body: str) -> None:
        expected = "PR description is empty"

        assert expected == evaluate(body, description_ignore_comments="TRUE", description_min_length="0")

    def test_unclosed_comment_hides_only_what_follows_it(self) -> None:
        body = "Real text before <!-- unclosed comment hides the rest"

        assert evaluate(body, description_ignore_comments="true", description_min_length="10") is None

    def test_unclosed_comment_hides_the_rest_of_the_body(self) -> None:
        body = "Short <!-- the rest is hidden from the length check"

        assert "PR description too short (5 chars, minimum 20)" == evaluate(body, description_ignore_comments="true")


@pytest.mark.unit
class TestDescriptionSections:
    """Presence of the required sections."""

    def test_all_required_sections_present_passes(self) -> None:
        body = "## Overview\nSome change description here\n## Release Notes\n- Fixed a thing"

        assert evaluate(body, description_required_sections="## Overview,## Release Notes") is None

    def test_missing_sections_are_listed(self) -> None:
        body = "Some change description, without any section at all"
        expected = "PR description missing required sections: ## Overview ## Release Notes"

        assert expected == evaluate(body, description_required_sections="## Overview, ## Release Notes")

    def test_untouched_template_passes_by_default(self) -> None:
        assert evaluate(TEMPLATE, description_required_sections="## Overview,## Release Notes") is None

    def test_heading_inside_a_comment_counts_as_present_by_default(self) -> None:
        body = "<!-- ## Overview -->\nlong enough body text"

        assert evaluate(body, description_required_sections="## Overview") is None

    def test_heading_inside_a_comment_is_missing_when_comments_are_ignored(self) -> None:
        body = "<!-- ## Overview -->\nlong enough body text"
        expected = "PR description missing required sections: ## Overview"

        assert expected == evaluate(
            body, description_required_sections="## Overview", description_ignore_comments="true"
        )

    def test_large_body_with_required_section_near_the_top_passes(self) -> None:
        assert evaluate("## Overview\n" + LARGE_FILLER, description_required_sections="## Overview") is None


@pytest.mark.unit
class TestDescriptionSectionContent:
    """The rule that every required section has text under it."""

    def test_empty_template_sections_are_reported(self) -> None:
        expected = "PR description sections without content: ## Overview ## Release Notes"

        assert expected == evaluate(
            TEMPLATE,
            description_required_sections="## Overview,## Release Notes",
            description_require_section_content="true",
        )

    @pytest.mark.parametrize(
        ("body", "sections"),
        [
            (
                "## Overview\nAdds the login flow.\n\n## Release Notes\n### Added\n- Login\n",
                "## Overview,## Release Notes",
            ),
            ("## Overview\r\nAdds the login flow for users.\r\n", "## Overview"),
            ("## Overview, see below\n  ## OVERVIEW  \nAdds the login flow for users.", "## Overview"),
            ("Overview\nsome text under it, long enough", "Overview"),
        ],
    )
    def test_filled_sections_pass_the_content_rule(self, body: str, sections: str) -> None:
        assert (
            evaluate(
                body,
                description_required_sections=sections,
                description_require_section_content="true",
                description_min_length="1",
            )
            is None
        )

    @pytest.mark.parametrize(
        ("body", "sections", "expected_empty"),
        [
            ("See ## Release Notes below\n## Release Notes\n", "## Release Notes", "## Release Notes"),
            ("### Release Notes\nSome text that is long enough\n", "## Release Notes", "## Release Notes"),
            ("Overview\n# Next\ntext long enough here", "Overview", "Overview"),
            ("## A\n<!-- hint -->\n## B\nmore text long enough", "## A,## B", "## A"),
            ("## A\n\n   \n## B\nmore text long enough", "## A,## B", "## A"),
            ("## A\n\n## A\ncontent under the second heading", "## A", "## A"),
            ("# A\n## Sub\n# B\nmore text long enough", "# B,## Sub", "## Sub"),
        ],
    )
    def test_sections_without_content_are_reported(self, body: str, sections: str, expected_empty: str) -> None:
        assert f"PR description sections without content: {expected_empty}" == evaluate(
            body,
            description_required_sections=sections,
            description_require_section_content="true",
            description_min_length="1",
        )

    def test_section_presence_stays_case_sensitive(self) -> None:
        expected = "PR description missing required sections: ## Overview"

        assert expected == evaluate(
            "## overview\r\nAdds the login flow for users.\r\n",
            description_required_sections="## Overview",
            description_require_section_content="true",
        )

    def test_missing_sections_are_reported_before_empty_ones(self) -> None:
        expected = "PR description missing required sections: ## C"

        assert expected == evaluate(
            "## A\n## B is not here, but this is long enough",
            description_required_sections="## A,## C",
            description_require_section_content="true",
        )

    def test_deeper_sub_heading_counts_as_content(self) -> None:
        assert (
            evaluate(
                "## Release Notes\n### Added\n## Next",
                description_required_sections="## Release Notes",
                description_require_section_content="true",
                description_min_length="1",
            )
            is None
        )


@pytest.mark.unit
class TestDescriptionGuidance:
    """The "How to fix" guidance of the description check."""

    def test_guidance_reflects_configuration(self) -> None:
        check = configure(
            description.DEFINITION,
            description_min_length="40",
            description_required_sections="## Overview",
            description_ignore_comments="true",
            description_require_section_content="TRUE",
        )

        assert [
            "- **PR Description** — write a description of at least `40` characters.",
            "  - Required sections: `## Overview`.",
            "  - Template comments (`<!-- ... -->`) do not count; replace them with your own text.",
            "  - Write some text under each required section heading.",
        ] == render_guidance("PR Description", check.guidance())

    def test_default_guidance(self) -> None:
        expected = ["- **PR Description** — write a description of at least `20` characters."]

        assert expected == render_guidance("PR Description", configure(description.DEFINITION).guidance())
