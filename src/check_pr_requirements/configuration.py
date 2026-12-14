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

"""Ingestion boundary: the inputs the action reads and their parsing into typed values.

Raw input text is read once, with defaults applied, into `InputValues`. Its typed readers raise
`ConfigError` naming the input, and are only used while the pull request, the action settings and the
configuration of each enabled check are built; nothing reads raw inputs after that.
"""

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from check_pr_requirements import constants
from check_pr_requirements.errors import ConfigError
from check_pr_requirements.models import PullRequest


_WHOLE_NUMBER = re.compile(r"[0-9]+")
_ITEM_SEPARATOR = re.compile(r"[,\n]")
_POSIX_CLASS = re.compile(r"\[:([a-z]*):\]")
_POSIX_CLASS_REPLACEMENTS = {
    "alnum": "[a-zA-Z0-9]",
    "alpha": "[a-zA-Z]",
    "blank": r"[ \t]",
    "digit": "[0-9]",
    "lower": "[a-z]",
    "space": r"\s",
    "upper": "[A-Z]",
    "xdigit": "[0-9A-Fa-f]",
}


@dataclass(frozen=True)
class InputSpec:
    """One value the action reads from its environment.

    `action_input` is False for values the composite step passes from the workflow context rather than
    from an input of the same name.
    """

    name: str
    default: str = ""
    env_var: str = ""
    keep_explicit_empty: bool = False
    action_input: bool = True

    @property
    def environment_variable(self) -> str:
        """Environment variable carrying the value, e.g. INPUT_PR_TITLE for pr-title."""
        return self.env_var or "INPUT_" + self.name.upper().replace("-", "_")


PULL_REQUEST_INPUTS: tuple[InputSpec, ...] = (
    InputSpec("pr-title"),
    InputSpec("pr-body"),
    InputSpec("pr-branch"),
    InputSpec("pr-number"),
    InputSpec("target-branch"),
    InputSpec("files-changed"),
    InputSpec("additions"),
    InputSpec("deletions"),
    InputSpec("labels"),
    InputSpec("pr-author"),
)

SETTINGS_INPUTS: tuple[InputSpec, ...] = (
    InputSpec("annotations", constants.DEFAULT_ANNOTATIONS),
    InputSpec("comment-on-failure", constants.DEFAULT_COMMENT_ON_FAILURE),
    InputSpec("skip-actors"),
    InputSpec("skip-labels"),
    InputSpec("warn-checks"),
)

CONTEXT_INPUTS: tuple[InputSpec, ...] = (
    InputSpec("release-notes-outcome", action_input=False),
    InputSpec("repository", env_var="GITHUB_REPOSITORY", action_input=False),
)


@dataclass(frozen=True)
class ListInput:
    """A list input: its entries and its text as written, for messages and guidance."""

    items: tuple[str, ...]
    text: str


def split_items(value: str) -> tuple[str, ...]:
    """Split a list input on commas and line breaks into trimmed, non-empty entries."""
    entries = (entry.strip(constants.POSIX_WHITESPACE) for entry in _ITEM_SEPARATOR.split(value))
    return tuple(entry for entry in entries if entry)


def normalize_boolean(value: str) -> str:
    """Lower-case a boolean input; trailing newlines (e.g. from a YAML block scalar) are ignored."""
    return value.rstrip("\n").lower()


def parse_boolean(name: str, value: str) -> bool:
    """Parse a true/false input in any letter case.

    Raises:
        ConfigError: The value is neither true nor false.
    """
    normalized = normalize_boolean(value)
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ConfigError(f"input '{name}' must be true or false, got '{value}'")


def is_whole_number(value: str) -> bool:
    """Whether the value consists of ASCII digits only."""
    return _WHOLE_NUMBER.fullmatch(value) is not None


def parse_whole_number(name: str, value: str) -> int:
    """Parse a non-negative decimal integer input.

    Raises:
        ConfigError: The value is not made of ASCII digits only.
    """
    if not is_whole_number(value):
        raise ConfigError(f"input '{name}' must be a whole number, got '{value}'")
    return int(value)


def compile_pattern(name: str, pattern: str) -> re.Pattern[str]:
    """Compile a Python regular expression from a workflow input.

    Raises:
        ConfigError: The pattern is invalid or uses a POSIX bracket class, which Python reads differently.
    """
    posix_class = _find_posix_class(pattern)
    if posix_class is not None:
        replacement = _POSIX_CLASS_REPLACEMENTS.get(posix_class, "an explicit set, e.g. [a-zA-Z0-9] for [:alnum:]")
        raise ConfigError(
            f"input '{name}' uses the POSIX class '[:{posix_class}:]', which Python regular expressions "
            f"do not support; use {replacement} instead"
        )
    try:
        return re.compile(pattern)
    except re.error as error:
        raise ConfigError(f"input '{name}' is not a valid regular expression: '{pattern}'") from error


def _find_posix_class(pattern: str) -> str | None:
    """The name of the first `[:name:]` inside a bracket expression, or None."""
    position = 0
    while position < len(pattern):
        character = pattern[position]
        if character == "\\":
            position += 2
        elif character == "[":
            name, position = _posix_class_in_bracket(pattern, position + 1)
            if name is not None:
                return name
        else:
            position += 1
    return None


def _posix_class_in_bracket(pattern: str, position: int) -> tuple[str | None, int]:
    """Scan the bracket expression whose content starts at `position`; returns a class name and the end."""
    for leading in ("^", "]"):
        if pattern.startswith(leading, position):
            position += 1
    while position < len(pattern):
        posix_class = _POSIX_CLASS.match(pattern, position)
        if posix_class:
            return posix_class.group(1), position
        character = pattern[position]
        position += 2 if character == "\\" else 1
        if character == "]":
            break
    return None, position


def _resolve(spec: InputSpec, raw: str | None) -> str:
    if raw is None:
        return spec.default
    if raw == "" and not spec.keep_explicit_empty:
        return spec.default
    return raw


@dataclass(frozen=True)
class InputValues:
    """The raw text of every known input, with defaults applied, and its typed readers."""

    values: Mapping[str, str]

    @classmethod
    def read(cls, specs: Iterable[InputSpec], lookup: Callable[[InputSpec], str | None]) -> InputValues:
        """Resolve each spec through `lookup`; unset or empty means the default."""
        return cls(MappingProxyType({spec.name: _resolve(spec, lookup(spec)) for spec in specs}))

    @classmethod
    def from_environ(cls, specs: Iterable[InputSpec], environ: Mapping[str, str]) -> InputValues:
        """Read the specs from the environment variables the composite step sets."""
        return cls.read(specs, lambda spec: environ.get(spec.environment_variable))

    @classmethod
    def from_names(cls, specs: Iterable[InputSpec], given: Mapping[str, str]) -> InputValues:
        """Read the specs from a mapping keyed by input name, e.g. {"title-formats": "custom"}."""
        return cls.read(specs, lambda spec: given.get(spec.name))

    def text(self, name: str) -> str:
        """The value as written, with its default applied."""
        return self.values[name]

    def items(self, name: str) -> ListInput:
        """The value as a list input."""
        text = self.text(name)
        items = split_items(text)
        return ListInput(items=items, text=",".join(items) if "\n" in text else text)

    def boolean(self, name: str) -> bool:
        """The value as a boolean; raises ConfigError when invalid."""
        return parse_boolean(name, self.text(name))

    def is_exactly(self, name: str, expected: str) -> bool:
        """Whether a boolean-like value equals the expected one in any letter case, without validating it."""
        return normalize_boolean(self.text(name)) == expected

    def whole_number(self, name: str) -> int:
        """The value as a whole number; raises ConfigError when invalid."""
        return parse_whole_number(name, self.text(name))

    def optional_whole_number(self, name: str) -> int | None:
        """The value as a whole number, or None when empty; raises ConfigError when invalid."""
        return self.whole_number(name) if self.text(name) else None

    def pattern(self, name: str) -> re.Pattern[str]:
        """The value as a compiled regular expression; raises ConfigError when invalid."""
        return compile_pattern(name, self.text(name))


def read_pull_request(values: InputValues) -> PullRequest:
    """The pull request facts from the PR data inputs."""
    return PullRequest(
        title=values.text("pr-title"),
        body=values.text("pr-body"),
        branch=values.text("pr-branch"),
        number=values.text("pr-number"),
        target_branch=values.text("target-branch"),
        files_changed=values.text("files-changed"),
        additions=values.text("additions"),
        deletions=values.text("deletions"),
        labels=values.items("labels").items,
        author=values.text("pr-author"),
    )


@dataclass(frozen=True)
class SettingError:
    """An invalid action-level setting: e.g. display name `Annotations` for input `annotations`."""

    display_name: str
    input_name: str
    message: str


@dataclass(frozen=True)
class ActionSettings:
    """Action-level settings: reporting, the warning policy and the bypass lists.

    An invalid annotations or comment-on-failure value is recorded in `errors` and treated as the
    safer reading: annotations stay on (only an explicit false silences them) and no comment is posted
    (only an explicit true enables it).
    """

    annotations: bool
    comment_on_failure: bool
    warn_check_ids: tuple[str, ...]
    skip_actors: tuple[str, ...]
    skip_labels: tuple[str, ...]
    errors: tuple[SettingError, ...] = ()


_BOOLEAN_SETTINGS = (("annotations", "Annotations"), ("comment-on-failure", "Comment On Failure"))


def read_settings(values: InputValues) -> ActionSettings:
    """The action-level settings; invalid booleans are recorded, never raised."""
    errors = []
    for input_name, display_name in _BOOLEAN_SETTINGS:
        try:
            values.boolean(input_name)
        except ConfigError as error:
            errors.append(SettingError(display_name, input_name, str(error)))
    return ActionSettings(
        annotations=not values.is_exactly("annotations", "false"),
        comment_on_failure=values.is_exactly("comment-on-failure", "true"),
        warn_check_ids=tuple(check_id.lower() for check_id in values.items("warn-checks").items),
        skip_actors=values.items("skip-actors").items,
        skip_labels=values.items("skip-labels").items,
        errors=tuple(errors),
    )
