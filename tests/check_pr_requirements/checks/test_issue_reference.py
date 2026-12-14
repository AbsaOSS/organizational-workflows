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

"""Tests for the issue reference check."""

import time

import pytest
from support import guidance_lines, inputs, run_check

from check_pr_requirements.checks import issue_reference
from check_pr_requirements.errors import ConfigError

NO_REFERENCE = "no issue reference found (expected #123, AB#12345, Fixes #123, or GitHub issue URL)"
NO_KEYWORD_REFERENCE = (
    "no keyword issue reference found in the description (expected e.g. 'Fixes #123', 'Closes AB#12345')"
)
LARGE_FILLER = "x" * 130_000
KEYWORDS = ["close", "closes", "closed", "fix", "fixes", "fixed", "resolve", "resolves", "resolved"]


@pytest.mark.unit
class TestIssueReferenceCheck:
    """Issue reference detection, keyword requirement and guidance."""

    @pytest.mark.parametrize(
        ("pr_title", "body"),
        [
            ("feat: add feature #123", ""),
            ("", "Fixes #42"),
            ("", "closes #99"),
            ("", "Resolves #100"),
            ("", "See https://github.com/org/repo/issues/55"),
            ("", "Related to #1 and #2"),
            ("", "First line\nFixes #42\nLast line"),
            ("feat: add feature", "Ref #0"),
            ("", "fixed #42"),
            ("", "closed #42"),
            ("", "Close AB#12345"),
            ("", "Related to AB#12345"),
            ("", "related to ab#1"),
            ("", "Part of org/repo#42"),
            ("", "Part of my.org/my-repo#42"),
            ("", "(#42)"),
            ("", "Fixes #42\r\nmore text"),
            ("", "HTTPS://GITHUB.COM/org/repo/issues/1"),
            ("", "Bumps #42\n" + LARGE_FILLER),
            ("", "Fixes #42\n" + LARGE_FILLER),
            ("", "https://github.com/org/repo/issues/55\n" + LARGE_FILLER),
        ],
    )
    def test_reference_passes(self, pr_title: str, body: str) -> None:
        assert run_check(issue_reference.DEFINITION, inputs(pr_title=pr_title, pr_body=body)) is None

    @pytest.mark.parametrize(
        ("pr_title", "body"),
        [
            ("feat: add login", "No issue here"),
            ("", ""),
            ("add feature", "This is about numbers like 42"),
            ("", "See https://example.com/page#42"),
            ("", "Written in C#10 and F#7"),
            ("", "Escaped &#123; entity"),
            ("", "Colour #12ab34 changed"),
            ("", "foo-#12 and x/#13 and a.#14"),
            ("", "See https://github.com/org/repo/pull/1"),
            ("", LARGE_FILLER),
        ],
    )
    def test_text_without_reference_fails(self, pr_title: str, body: str) -> None:
        assert NO_REFERENCE == run_check(issue_reference.DEFINITION, inputs(pr_title=pr_title, pr_body=body))

    @pytest.mark.parametrize("keyword", KEYWORDS + [keyword.upper() for keyword in KEYWORDS])
    def test_every_closing_keyword_form_counts_when_required(self, keyword: str) -> None:
        values = inputs(pr_body=f"{keyword} #42", issue_reference_require_keyword="true")

        assert run_check(issue_reference.DEFINITION, values) is None

    @pytest.mark.parametrize(
        "body",
        [
            "Fixes #42",
            "Closes AB#12345",
            "Resolves https://github.com/org/repo/issues/55",
            "Fixes org/repo#42",
            "Fixes \t #42",
            "text before. Fixes #1, and more",
        ],
    )
    def test_keyword_reference_passes_when_required(self, body: str) -> None:
        assert (
            run_check(issue_reference.DEFINITION, inputs(pr_body=body, issue_reference_require_keyword="TRUE")) is None
        )

    @pytest.mark.parametrize(
        "body",
        [
            "Related to #42",
            "See https://github.com/org/repo/issues/55",
            "Add a prefix #12 to ids",
            "unfixes #1",
            "Fixes\n#42",
            "Fixes #1abc",
        ],
    )
    def test_bare_or_broken_keyword_reference_fails_when_keyword_required(self, body: str) -> None:
        values = inputs(pr_body=body, issue_reference_require_keyword="true")

        assert NO_KEYWORD_REFERENCE == run_check(issue_reference.DEFINITION, values)

    def test_keyword_in_title_does_not_count_when_required(self) -> None:
        values = inputs(pr_title="Fixes #42", pr_body="No keyword in body", issue_reference_require_keyword="true")

        assert NO_KEYWORD_REFERENCE == run_check(issue_reference.DEFINITION, values)

    def test_invalid_require_keyword_is_a_config_error_even_with_a_keyword_reference(self) -> None:
        values = inputs(pr_body="Fixes #1", issue_reference_require_keyword="sure")

        with pytest.raises(
            ConfigError, match=r"^input 'issue-reference-require-keyword' must be true or false, got 'sure'$"
        ):
            run_check(issue_reference.DEFINITION, values)

    @pytest.mark.parametrize(
        "body",
        [
            " a" * 65_000,
            "a/" * 65_000,
            "fix" + " " * 130_000,
            "https://github.com/" * 7_000,
            "-" + "a." * 65_000,
        ],
    )
    def test_adversarial_large_body_is_evaluated_quickly(self, body: str) -> None:
        started = time.perf_counter()

        run_check(issue_reference.DEFINITION, inputs(pr_body=body))

        assert time.perf_counter() - started < 2

    def test_remediation_depends_on_keyword_requirement(self) -> None:
        assert ["- **Issue Reference** — reference an issue in the description, e.g. `#123`."] == guidance_lines(
            issue_reference.DEFINITION, inputs()
        )
        assert [
            "- **Issue Reference** — reference an issue with a keyword, e.g. `Closes #123` or `Fixes AB#123`."
        ] == guidance_lines(issue_reference.DEFINITION, inputs(issue_reference_require_keyword="true"))
