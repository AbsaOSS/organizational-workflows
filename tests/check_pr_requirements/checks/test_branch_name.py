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

"""Tests for the branch name check."""

import pytest
from support import guidance_lines, inputs, run_check

from check_pr_requirements.checks import branch_name
from check_pr_requirements.errors import ConfigError

DEFAULT_PATTERN = "^(feature|bugfix|hotfix|release|support|chore|docs|ci|dependabot)/[a-zA-Z0-9._/-]+$"


@pytest.mark.unit
class TestBranchNameCheck:
    """Branch pattern, ticket requirement, their validation and guidance."""

    @pytest.mark.parametrize(
        "branch",
        [
            "feature/add-login",
            "bugfix/fix-auth",
            "hotfix/critical-fix",
            "release/v1.2.0",
            "chore/update-deps",
            "dependabot/npm-updates",
            "support/1.0.4",
            "dependabot/github_actions/actions/checkout-7.0.0",
            "feature/auth/oauth2-login",
        ],
    )
    def test_conventional_branch_passes(self, branch: str) -> None:
        assert run_check(branch_name.DEFINITION, inputs(pr_branch=branch, branch_pattern="")) is None

    @pytest.mark.parametrize("branch", ["my-branch", "FEATURE/something", "feature/"])
    def test_unconventional_branch_fails(self, branch: str) -> None:
        expected = f"branch name '{branch}' does not match pattern '{DEFAULT_PATTERN}'"

        assert expected == run_check(branch_name.DEFINITION, inputs(pr_branch=branch))

    def test_empty_branch_names_the_missing_input(self) -> None:
        expected = "input 'pr-branch' is empty (run on a pull_request event or pass it explicitly)"

        assert expected == run_check(branch_name.DEFINITION, inputs(pr_branch=""))

    @pytest.mark.parametrize(
        ("branch", "pattern", "passes"),
        [
            ("PROJ-123-add-thing", "^[A-Z]+-[0-9]+-.*$", True),
            ("feature/add-thing", "^[A-Z]+-[0-9]+-.*$", False),
            ("feature/x", "^[a-zA-Z]+/[a-zA-Z0-9_-]+$", True),
            ("feature/x.y", "^[a-zA-Z]+/[a-zA-Z0-9_-]+$", False),
            ("team/feature/x", "feature/", True),
        ],
    )
    def test_custom_pattern_is_searched_in_the_branch(self, branch: str, pattern: str, passes: bool) -> None:
        result = run_check(branch_name.DEFINITION, inputs(pr_branch=branch, branch_pattern=pattern))

        assert passes == (result is None)

    @pytest.mark.parametrize(
        ("branch", "require_ticket", "ticket_pattern", "passes"),
        [
            ("feature/123-user-login", "true", "", True),
            ("feature/user-login", "true", "", False),
            ("bugfix/124-login-error", "true", "", True),
            ("feature/user-login", "false", "", True),
            ("feature/user-login", "TRUE", "", False),
            ("feature/PROJ-123-user-login", "true", "^[^/]+/[A-Z]+-[0-9]+-", True),
            ("feature/123-user-login", "true", "^[^/]+/[A-Z]+-[0-9]+-", False),
        ],
    )
    def test_ticket_requirement(self, branch: str, require_ticket: str, ticket_pattern: str, passes: bool) -> None:
        values = inputs(pr_branch=branch, branch_require_ticket=require_ticket, branch_ticket_pattern=ticket_pattern)

        assert passes == (run_check(branch_name.DEFINITION, values) is None)

    def test_missing_ticket_message_names_the_pattern(self) -> None:
        expected = (
            "branch name 'feature/user-login' must include a ticket after the prefix "
            "(expected pattern '^[^/]+/[0-9]+-', e.g. feature/123-user-login)"
        )

        assert expected == run_check(
            branch_name.DEFINITION, inputs(pr_branch="feature/user-login", branch_require_ticket="true")
        )

    @pytest.mark.parametrize(
        ("values", "expected_error"),
        [
            ({"branch-pattern": "(["}, "input 'branch-pattern' is not a valid regular expression: '(['"),
            ({"branch-ticket-pattern": "(["}, "input 'branch-ticket-pattern' is not a valid regular expression: '(['"),
            ({"branch-require-ticket": "yes"}, "input 'branch-require-ticket' must be true or false, got 'yes'"),
        ],
    )
    def test_configuration_errors(self, values: dict[str, str], expected_error: str) -> None:
        for branch in ("feature/add-login", "my-branch"):
            with pytest.raises(ConfigError) as error:
                run_check(branch_name.DEFINITION, inputs({"pr-branch": branch, **values}))

            assert expected_error == str(error.value)

    def test_remediation_mentions_pattern_and_ticket_rule(self) -> None:
        values = inputs(branch_require_ticket="true", branch_ticket_pattern="^[^/]+/[A-Z]+-")

        assert [
            f"- **Branch Name** — the branch name must match `{DEFAULT_PATTERN}`, e.g. `feature/add-login`.",
            "  - Must include a ticket after the prefix, matching `^[^/]+/[A-Z]+-`, e.g. `feature/123-add-login`.",
        ] == guidance_lines(branch_name.DEFINITION, values)
