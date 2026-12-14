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

"""PR title check: conventional commits, issue-number prefix or a custom pattern."""

import re
from dataclasses import dataclass

from check_pr_requirements import constants
from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition, missing_pr_data
from check_pr_requirements.configuration import InputSpec, InputValues, ListInput
from check_pr_requirements.errors import ConfigError
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, GuidanceText, PullRequest, Value


KNOWN_FORMATS = ("conventional", "issue-number", "custom")

INPUTS = (
    InputSpec("title-formats", constants.DEFAULT_TITLE_FORMATS),
    InputSpec("title-types", constants.DEFAULT_TITLE_TYPES),
    InputSpec("title-scopes"),
    InputSpec("title-pattern"),
    InputSpec("title-require-scope", "false"),
    InputSpec("title-max-length"),
)

# Fixed shape; the captured type and scope are compared as plain strings, so user input never
# becomes part of a regular expression.
_CONVENTIONAL_SHAPE = re.compile(r"([^()!: \t\n\r\f\v]+)(?:\(([^)]+)\))?!?: .+", re.DOTALL)
_ISSUE_NUMBER_SHAPES = (
    re.compile(r"#[0-9]+: .+", re.DOTALL),
    re.compile(r"[0-9]+ - .+", re.DOTALL),
)


@dataclass(frozen=True)
class TitleConfiguration:
    """Validated title configuration."""

    formats: ListInput
    types: ListInput
    scopes: ListInput
    custom_pattern: re.Pattern[str] | None
    require_scope: bool
    max_length: int | None

    @classmethod
    def from_inputs(cls, values: InputValues) -> TitleConfiguration:
        """Validate every title input, so a format that matches early cannot mask a broken one.

        Raises:
            ConfigError: Any title input is invalid.
        """
        formats = values.items("title-formats")
        if not formats.items:
            raise ConfigError("input 'title-formats' is empty")
        max_length = values.optional_whole_number("title-max-length")
        custom_pattern = None
        for title_format in formats.items:
            if title_format not in KNOWN_FORMATS:
                raise ConfigError(
                    f"unknown title format '{title_format}' in input 'title-formats' "
                    "(allowed: conventional, issue-number, custom)"
                )
            if title_format == "custom":
                custom_pattern = _custom_pattern(values)
        return cls(
            formats=formats,
            types=values.items("title-types"),
            scopes=values.items("title-scopes"),
            custom_pattern=custom_pattern,
            require_scope=values.boolean("title-require-scope"),
            max_length=max_length,
        )


def _custom_pattern(values: InputValues) -> re.Pattern[str]:
    if not values.text("title-pattern"):
        raise ConfigError("title format 'custom' requires input 'title-pattern' to be set")
    return values.pattern("title-pattern")


class TitleCheck:
    """The title matches at least one allowed format."""

    def __init__(self, configuration: TitleConfiguration) -> None:
        """Check titles against a validated configuration."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> TitleCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(TitleConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The title check needs no external information."""
        return NO_FACTS

    def conventional_mismatch(self, title: str) -> str | None:
        """Why the title is not an allowed conventional commit title, or None when it is."""
        configuration = self.configuration
        shape = _CONVENTIONAL_SHAPE.match(title)
        if not shape:
            return "expected 'type(scope): description'"
        title_type, title_scope = shape.group(1), shape.group(2) or ""
        if title_type not in configuration.types.items:
            return f"type '{title_type}' is not allowed (allowed: {configuration.types.text})"
        if not title_scope and configuration.require_scope:
            return f"a scope is required, e.g. '{title_type}(api): ...'"
        if configuration.scopes.items and title_scope and title_scope not in configuration.scopes.items:
            return f"scope '{title_scope}' is not allowed (allowed: {configuration.scopes.text})"
        return None

    def _matches_pattern_format(self, title_format: str, title: str) -> bool:
        if title_format == "issue-number":
            return any(shape.match(title) for shape in _ISSUE_NUMBER_SHAPES)
        pattern = self.configuration.custom_pattern
        return bool(pattern and pattern.search(title))

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail unless the title matches at least one allowed format."""
        title = pull_request.title
        if not title:
            return missing_pr_data("pr-title")
        configuration = self.configuration
        if configuration.max_length is not None and len(title) > configuration.max_length:
            return Failure(f"title is {len(title)} characters (maximum {configuration.max_length})")

        conventional_reason = None
        for title_format in configuration.formats.items:
            if title_format == "conventional":
                conventional_reason = self.conventional_mismatch(title)
                if conventional_reason is None:
                    return None
            elif self._matches_pattern_format(title_format, title):
                return None

        message = f"title '{title}' does not match any allowed format: {' '.join(configuration.formats.items)}"
        if conventional_reason:
            message += f" (conventional: {conventional_reason})"
        return Failure(message)

    def guidance(self) -> Guidance:
        """How to write an allowed title."""
        configuration = self.configuration
        details: list[GuidanceText] = []
        if "conventional" in configuration.formats.items:
            details.append(("Allowed conventional types: ", Value(configuration.types.text, "feat, fix, ..."), "."))
            if configuration.require_scope:
                details.append(("A scope is required, e.g. ", Value("feat(api): add retry logic"), "."))
            details.append(("✅ ", Value("feat: add retry logic")))
            details.append(("❌ ", Value("added retry logic")))
        if configuration.max_length is not None:
            details.append(("Keep the title at or below ", Value(str(configuration.max_length)), " characters."))
        return Guidance(
            instruction=(
                "the title must match one of these formats: ",
                Value(configuration.formats.text, "conventional"),
                ".",
            ),
            details=tuple(details),
        )


DEFINITION = CheckDefinition(
    check_id="title", name="PR Title", inputs=INPUTS, configure=TitleCheck.from_inputs, enabled_by_default=True
)
