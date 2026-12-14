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

"""Tests for the ingestion boundary: input resolution, list/boolean/number/pattern parsing and settings."""

import re

import pytest

from check_pr_requirements.application import input_specs
from check_pr_requirements.configuration import (
    InputValues,
    ListInput,
    SettingError,
    compile_pattern,
    parse_boolean,
    parse_whole_number,
    read_pull_request,
    read_settings,
    split_items,
)
from check_pr_requirements.errors import ConfigError
from check_pr_requirements.models import PullRequest


def from_environ(environ: dict[str, str]) -> InputValues:
    """Every input the action reads, from the given environment."""
    return InputValues.from_environ(input_specs(), environ)


@pytest.mark.unit
class TestInputResolution:
    """Defaults, explicit values and the environment variables they come from."""

    def test_unset_input_uses_the_default(self) -> None:
        assert "conventional" == from_environ({}).text("title-formats")

    def test_empty_input_uses_the_default(self) -> None:
        assert "50" == from_environ({"INPUT_MAX_FILES_CHANGED": ""}).text("max-files-changed")

    def test_set_input_overrides_the_default(self) -> None:
        assert "7" == from_environ({"INPUT_MAX_FILES_CHANGED": "7"}).text("max-files-changed")

    def test_release_notes_skip_labels_unset_uses_the_default(self) -> None:
        assert "no RN" == from_environ({}).text("release-notes-skip-labels")

    def test_release_notes_skip_labels_explicitly_empty_stays_empty(self) -> None:
        assert "" == from_environ({"INPUT_RELEASE_NOTES_SKIP_LABELS": ""}).text("release-notes-skip-labels")

    def test_repository_comes_from_github_repository(self) -> None:
        assert "org/repo" == from_environ({"GITHUB_REPOSITORY": "org/repo"}).text("repository")

    def test_check_toggles_are_read(self) -> None:
        assert "false" == from_environ({"INPUT_CHECK_TITLE": "false"}).text("check-title")

    def test_unknown_input_name_is_a_programming_error(self) -> None:
        with pytest.raises(KeyError):
            from_environ({}).text("no-such-input")


@pytest.mark.unit
class TestListInputs:
    """List inputs split on commas and line breaks."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("a,b", ("a", "b")),
            (" a , b ", ("a", "b")),
            ("a,,b,", ("a", "b")),
            (" , ", ()),
            ("", ()),
            ("\ta\r,b\x0b", ("a", "b")),
            ('say "when",don\'t', ('say "when"', "don't")),
            ("a,b\nc,d", ("a", "b", "c", "d")),
            ("a\nb\n", ("a", "b")),
            ("  a\r\n\n  b  \n", ("a", "b")),
        ],
    )
    def test_split_items(self, value: str, expected: tuple[str, ...]) -> None:
        assert expected == split_items(value)

    def test_single_line_list_keeps_its_text(self) -> None:
        values = InputValues.from_names(input_specs(), {"labels": " a , b "})

        assert ListInput(items=("a", "b"), text=" a , b ") == values.items("labels")

    def test_multi_line_list_text_is_joined_on_one_line(self) -> None:
        values = InputValues.from_names(input_specs(), {"labels": "a\nb\n"})

        assert ListInput(items=("a", "b"), text="a,b") == values.items("labels")


@pytest.mark.unit
class TestBooleanInputs:
    """true/false in any letter case."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [("true", True), ("TRUE", True), ("True", True), ("false", False), ("FaLsE", False), ("true\n", True)],
    )
    def test_parse_boolean(self, value: str, expected: bool) -> None:
        assert expected == parse_boolean("check-title", value)

    @pytest.mark.parametrize("value", ["yes", "1", "", " true", "tru"])
    def test_parse_boolean_rejects_other_values(self, value: str) -> None:
        with pytest.raises(ConfigError) as error:
            parse_boolean("check-title", value)

        assert f"input 'check-title' must be true or false, got '{value}'" == str(error.value)


@pytest.mark.unit
class TestWholeNumberInputs:
    """Non-negative decimal integers made of ASCII digits."""

    @pytest.mark.parametrize(("value", "expected"), [("0", 0), ("42", 42), ("007", 7), ("9" * 30, int("9" * 30))])
    def test_parse_whole_number(self, value: str, expected: int) -> None:
        assert expected == parse_whole_number("max-files-changed", value)

    @pytest.mark.parametrize("value", ["", "-1", "+1", "1.0", " 1", "1 ", "1\n", "١٢", "²", "ten"])
    def test_parse_whole_number_accepts_ascii_digits_only(self, value: str) -> None:
        with pytest.raises(ConfigError) as error:
            parse_whole_number("max-files-changed", value)

        assert f"input 'max-files-changed' must be a whole number, got '{value}'" == str(error.value)

    def test_empty_optional_number_is_none(self) -> None:
        assert InputValues.from_names(input_specs(), {}).optional_whole_number("max-lines-changed") is None


@pytest.mark.unit
class TestPatternInputs:
    """Python regular expressions; POSIX bracket classes are rejected."""

    def test_pattern_is_searched_unanchored(self) -> None:
        assert compile_pattern("title-pattern", "JIRA-[0-9]+").search("fix JIRA-42 now")

    @pytest.mark.parametrize("pattern", ["([", "(", "a{2,1}", "*a"])
    def test_invalid_pattern_is_a_config_error_naming_the_input(self, pattern: str) -> None:
        with pytest.raises(ConfigError) as error:
            compile_pattern("branch-pattern", pattern)

        assert f"input 'branch-pattern' is not a valid regular expression: '{pattern}'" == str(error.value)

    @pytest.mark.parametrize(
        ("pattern", "posix_class"),
        [
            ("^[[:alpha:]_-]+$", "alpha"),
            ("^[^[:digit:]]+$", "digit"),
            ("^[][:digit:]]+$", "digit"),
            (r"^[\][:digit:]]+$", "digit"),
            ("^[[:upper:][:digit:]]+-", "upper"),
            (r"^\[[[:upper:]]+\]", "upper"),
            ("[[:nope:]]", "nope"),
            ("[[::]]", ""),
        ],
    )
    def test_posix_class_inside_a_bracket_expression_is_rejected(self, pattern: str, posix_class: str) -> None:
        with pytest.raises(ConfigError, match=re.escape(f"uses the POSIX class '[:{posix_class}:]'")):
            compile_pattern("branch-pattern", pattern)

    @pytest.mark.parametrize(
        ("posix_class", "replacement"),
        [
            ("alnum", "[a-zA-Z0-9]"),
            ("alpha", "[a-zA-Z]"),
            ("blank", r"[ \t]"),
            ("digit", "[0-9]"),
            ("lower", "[a-z]"),
            ("space", r"\s"),
            ("upper", "[A-Z]"),
            ("xdigit", "[0-9A-Fa-f]"),
            ("graph", "an explicit set, e.g. [a-zA-Z0-9] for [:alnum:]"),
        ],
    )
    def test_rejection_names_the_python_replacement(self, posix_class: str, replacement: str) -> None:
        with pytest.raises(ConfigError, match=re.escape(f"use {replacement} instead") + "$"):
            compile_pattern("title-pattern", f"^[[:{posix_class}:]]$")

    @pytest.mark.parametrize(
        ("pattern", "text"),
        [(r"\[:digit:\]", "[:digit:]"), ("^feature/[0-9]+-", "feature/12-x"), (r"^\[[A-Z]+\]", "[ABC] x")],
    )
    def test_patterns_without_a_posix_class_compile(self, pattern: str, text: str) -> None:
        assert compile_pattern("title-pattern", pattern).search(text)


@pytest.mark.unit
class TestReadPullRequest:
    """The pull request facts from the PR data inputs."""

    def test_pull_request_fields_come_from_their_inputs(self) -> None:
        values = from_environ(
            {
                "INPUT_PR_TITLE": "feat: x",
                "INPUT_PR_BODY": "body",
                "INPUT_PR_BRANCH": "feature/x",
                "INPUT_PR_NUMBER": "7",
                "INPUT_TARGET_BRANCH": "main",
                "INPUT_FILES_CHANGED": "3",
                "INPUT_ADDITIONS": "10",
                "INPUT_DELETIONS": "2",
                "INPUT_LABELS": "bug, ui\nneeds review",
                "INPUT_PR_AUTHOR": "alice",
            }
        )

        assert PullRequest(
            title="feat: x",
            body="body",
            branch="feature/x",
            number="7",
            target_branch="main",
            files_changed="3",
            additions="10",
            deletions="2",
            labels=("bug", "ui", "needs review"),
            author="alice",
        ) == read_pull_request(values)


@pytest.mark.unit
class TestReadSettings:
    """Action-level settings and their recorded errors."""

    def test_defaults(self) -> None:
        settings = read_settings(from_environ({}))

        assert (True, True, (), (), (), ()) == (
            settings.annotations,
            settings.comment_on_failure,
            settings.warn_check_ids,
            settings.skip_actors,
            settings.skip_labels,
            settings.errors,
        )

    def test_warn_check_ids_are_lower_cased(self) -> None:
        settings = read_settings(from_environ({"INPUT_WARN_CHECKS": "Title,\nPR-Size"}))

        assert ("title", "pr-size") == settings.warn_check_ids

    @pytest.mark.parametrize(("value", "expected"), [("false", False), ("FALSE", False), ("true", True), ("x", True)])
    def test_only_an_explicit_false_silences_annotations(self, value: str, expected: bool) -> None:
        assert expected == read_settings(from_environ({"INPUT_ANNOTATIONS": value})).annotations

    @pytest.mark.parametrize(("value", "expected"), [("true", True), ("TRUE", True), ("false", False), ("x", False)])
    def test_only_an_explicit_true_enables_the_comment(self, value: str, expected: bool) -> None:
        assert expected == read_settings(from_environ({"INPUT_COMMENT_ON_FAILURE": value})).comment_on_failure

    def test_invalid_booleans_are_recorded(self) -> None:
        settings = read_settings(from_environ({"INPUT_ANNOTATIONS": "nah", "INPUT_COMMENT_ON_FAILURE": "treu"}))

        assert (
            SettingError("Annotations", "annotations", "input 'annotations' must be true or false, got 'nah'"),
            SettingError(
                "Comment On Failure",
                "comment-on-failure",
                "input 'comment-on-failure' must be true or false, got 'treu'",
            ),
        ) == settings.errors
