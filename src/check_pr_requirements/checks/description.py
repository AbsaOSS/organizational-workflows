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

"""PR description check: presence, minimum length, required sections and their content."""

import re
from dataclasses import dataclass

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition
from check_pr_requirements.configuration import InputSpec, InputValues, ListInput
from check_pr_requirements.constants import POSIX_WHITESPACE
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, GuidanceText, PullRequest, Value


INPUTS = (
    InputSpec("description-min-length", constants.DEFAULT_DESCRIPTION_MIN_LENGTH),
    InputSpec("description-required-sections"),
    InputSpec("description-ignore-comments", "false"),
    InputSpec("description-require-section-content", "false"),
)

_HEADING = re.compile(r"(#{1,6})[ \t\n\r\f\v]")


@dataclass(frozen=True)
class DescriptionConfiguration:
    """Validated description configuration."""

    min_length: int
    required_sections: ListInput
    ignore_comments: bool
    require_section_content: bool

    @classmethod
    def from_inputs(cls, values: InputValues) -> DescriptionConfiguration:
        """Validate the description inputs; raises ConfigError when one is invalid."""
        return cls(
            min_length=values.whole_number("description-min-length"),
            required_sections=values.items("description-required-sections"),
            ignore_comments=values.boolean("description-ignore-comments"),
            require_section_content=values.boolean("description-require-section-content"),
        )


def strip_html_comments(text: str) -> str:
    """Remove <!-- ... --> comments; an unclosed comment hides the rest, as it does when rendered."""
    kept: list[str] = []
    remaining = text
    while "<!--" in remaining:
        before, _, remaining = remaining.partition("<!--")
        kept.append(before)
        _, closed, after = remaining.partition("-->")
        remaining = after if closed else ""
    kept.append(remaining)
    return "".join(kept)


def _heading_level(line: str) -> int:
    heading = _HEADING.match(line)
    return len(heading.group(1)) if heading else 0


def section_has_content(body: str, heading: str) -> bool:
    """Whether a line equal to the heading (ignoring case and surrounding whitespace) has text under it.

    The section ends at the next heading of the same or a higher level; a deeper sub-heading counts as
    content. When the heading itself is not a markdown heading, any heading ends the section.
    """
    wanted = heading.strip(POSIX_WHITESPACE).lower()
    section_level = _heading_level(wanted)
    in_section = False
    for raw_line in strip_html_comments(body).split("\n"):
        line = raw_line.removesuffix("\r")
        if not in_section:
            in_section = line.strip(POSIX_WHITESPACE).lower() == wanted
            continue
        line_level = _heading_level(line)
        if line_level and (not section_level or line_level <= section_level):
            return False
        if line.strip(POSIX_WHITESPACE):
            return True
    return False


class DescriptionCheck:
    """The description is present, long enough and has the required sections."""

    def __init__(self, configuration: DescriptionConfiguration) -> None:
        """Check descriptions against a validated configuration."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> DescriptionCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(DescriptionConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The description check needs no external information."""
        return NO_FACTS

    def _sections_failure(self, body: str) -> Failure | None:
        sections = self.configuration.required_sections.items
        missing = [section for section in sections if section not in body]
        if missing:
            return Failure(f"PR description missing required sections: {' '.join(missing)}")
        if not self.configuration.require_section_content:
            return None
        empty = [section for section in sections if not section_has_content(body, section)]
        if empty:
            return Failure(f"PR description sections without content: {' '.join(empty)}")
        return None

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail when the description is empty, too short or lacks a required section."""
        body = pull_request.body
        if self.configuration.ignore_comments:
            # Trailing newlines left behind by removed comments do not count as content.
            body = strip_html_comments(body).rstrip("\n")
        if not body:
            return Failure("PR description is empty")
        length = len(body.strip(POSIX_WHITESPACE))
        if length < self.configuration.min_length:
            return Failure(f"PR description too short ({length} chars, minimum {self.configuration.min_length})")
        return self._sections_failure(body)

    def guidance(self) -> Guidance:
        """How to write an acceptable description."""
        configuration = self.configuration
        details: list[GuidanceText] = []
        if configuration.required_sections.items:
            details.append(("Required sections: ", Value(configuration.required_sections.text), "."))
        if configuration.ignore_comments:
            details.append(
                ("Template comments (", Value("<!-- ... -->"), ") do not count; replace them with your own text.")
            )
        if configuration.require_section_content:
            details.append(("Write some text under each required section heading.",))
        return Guidance(
            instruction=(
                "write a description of at least ",
                Value(str(configuration.min_length), "20"),
                " characters.",
            ),
            details=tuple(details),
        )


DEFINITION = CheckDefinition(
    check_id="description",
    name="PR Description",
    inputs=INPUTS,
    configure=DescriptionCheck.from_inputs,
    enabled_by_default=True,
)
