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

"""Tests for the target branch check."""

import pytest
from support import configure, guidance_lines, inputs, run_check

from check_pr_requirements.checks import target_branch
from check_pr_requirements.errors import ConfigError
from check_pr_requirements.models import Fact, Facts, PullRequest, StackedPullRequest, StackLookup

STACKED_PR = PullRequest(target_branch="feature/layer-1", number="11")
STACK_WITH_LAYER_BELOW = StackLookup(
    available=True,
    pull_request_number=11,
    members=(
        StackedPullRequest(number=10, state="open", head_ref="feature/layer-1"),
        StackedPullRequest(number=11, state="open", head_ref="feature/layer-2"),
    ),
)
NOT_ALLOWED = "target branch 'feature/layer-1' not in allowed list: main,master"


def stacked_reason(stack: StackLookup | None, **configuration: str) -> str | None:
    """The failure reason for the stacked PR given the stack facts."""
    check = configure(target_branch.DEFINITION, **configuration)
    failure = check.evaluate(STACKED_PR, Facts(stack=stack))
    return None if failure is None else failure.reason


@pytest.mark.unit
class TestTargetBranchConfiguration:
    """Validation and resolution of the allowed list."""

    @pytest.mark.parametrize("target", ["main", "develop"])
    def test_invalid_allow_stacked_prs_is_a_config_error(self, target: str) -> None:
        values = inputs(target_branch=target, allowed_target_branches="main", allow_stacked_prs="maybe")

        with pytest.raises(ConfigError, match=r"^input 'allow-stacked-prs' must be true or false, got 'maybe'$"):
            run_check(target_branch.DEFINITION, values)

    @pytest.mark.parametrize("allowed", ["main\nsupport/*", "main,\nsupport/*\n", "  main\n\n support/* "])
    def test_allowed_branches_may_be_listed_on_separate_lines(self, allowed: str) -> None:
        values = inputs(target_branch="support/1.0", allowed_target_branches=allowed, allow_stacked_prs="false")

        assert run_check(target_branch.DEFINITION, values) is None


@pytest.mark.unit
class TestTargetBranchCheck:
    """Allowed targets, globs and the default branch fallback."""

    @pytest.mark.parametrize(
        ("values", "passes"),
        [
            ({"target-branch": "main"}, True),
            ({"target-branch": "master"}, True),
            ({"target-branch": "develop", "allowed-target-branches": "main,develop"}, True),
            ({"target-branch": "develop", "allowed-target-branches": " main , develop "}, True),
            ({"target-branch": "develop", "repo-default-branch": "develop"}, True),
            ({"target-branch": "develop", "allowed-target-branches": "main", "repo-default-branch": "develop"}, False),
            ({"target-branch": "main", "repo-default-branch": "develop"}, False),
            ({"target-branch": "develop"}, False),
            ({"target-branch": "feature/something"}, False),
            ({"target-branch": "main", "allowed-target-branches": "develop,staging"}, False),
            ({"target-branch": "support/1.0.4", "allowed-target-branches": "main,support/*"}, True),
            ({"target-branch": "release/v2.0", "allowed-target-branches": "main,release/*"}, True),
            ({"target-branch": "develop", "allowed-target-branches": "main,support/*"}, False),
            ({"target-branch": "support", "allowed-target-branches": "support/*"}, False),
            ({"target-branch": "a/b/c", "allowed-target-branches": "a*c"}, True),
            ({"target-branch": "Main", "allowed-target-branches": "main"}, False),
            ({"target-branch": "anything/at/all", "allowed-target-branches": "*"}, True),
        ],
    )
    def test_allowed_target_branches(self, values: dict[str, str], passes: bool) -> None:
        assert passes == (run_check(target_branch.DEFINITION, {"allow-stacked-prs": "false", **values}) is None)

    def test_failure_lists_the_resolved_allowed_branches(self) -> None:
        expected = "target branch 'develop' not in allowed list: main"
        values = inputs(target_branch="develop", allowed_target_branches="main\n", allow_stacked_prs="false")

        assert expected == run_check(target_branch.DEFINITION, values)

    def test_empty_target_names_the_missing_input(self) -> None:
        expected = "input 'target-branch' is empty (run on a pull_request event or pass it explicitly)"

        assert expected == run_check(target_branch.DEFINITION, inputs(target_branch=""))


@pytest.mark.unit
class TestTargetBranchStack:
    """Stacked PRs: the facts the check asks for and how it reads them."""

    def test_pr_targeting_the_head_of_the_open_pr_below_it_passes(self) -> None:
        assert stacked_reason(STACK_WITH_LAYER_BELOW) is None

    @pytest.mark.parametrize(
        "members",
        [
            (),
            (StackedPullRequest(number=10, state="closed", head_ref="feature/layer-1"),),
            (StackedPullRequest(number=11, state="open", head_ref="feature/layer-1"),),
            (StackedPullRequest(number=10, state="open", head_ref="feature/other"),),
        ],
    )
    def test_stack_without_a_matching_open_pr_below_is_rejected(self, members: tuple[StackedPullRequest, ...]) -> None:
        stack = StackLookup(available=True, pull_request_number=11, members=members)

        assert NOT_ALLOWED == stacked_reason(stack)

    @pytest.mark.parametrize("stack", [StackLookup.unavailable(), None])
    def test_unavailable_stack_is_rejected_and_says_so(self, stack: StackLookup | None) -> None:
        expected = NOT_ALLOWED + " (the stack of this PR could not be looked up)"

        assert expected == stacked_reason(stack)

    def test_stacked_prs_disabled_ignores_the_stack(self) -> None:
        assert NOT_ALLOWED == stacked_reason(STACK_WITH_LAYER_BELOW, allow_stacked_prs="FALSE")

    def test_stack_is_required_when_the_list_does_not_match(self) -> None:
        check = configure(target_branch.DEFINITION)

        assert frozenset({Fact.STACK}) == check.required_facts(STACKED_PR)

    @pytest.mark.parametrize(
        ("configuration", "target"),
        [
            ({"allowed-target-branches": "feature/*"}, "feature/layer-1"),
            ({"allow-stacked-prs": "false"}, "feature/layer-1"),
            ({}, ""),
        ],
    )
    def test_stack_is_not_required_when_it_cannot_change_the_result(
        self, configuration: dict[str, str], target: str
    ) -> None:
        check = configure(target_branch.DEFINITION, configuration)

        assert frozenset() == check.required_facts(PullRequest(target_branch=target, number="11"))


@pytest.mark.unit
class TestTargetBranchGuidance:
    """The "How to fix" guidance of the target branch check."""

    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            ({}, "`main,master`"),
            ({"repo-default-branch": "develop"}, "`develop`"),
            ({"allowed-target-branches": "main,support/*", "repo-default-branch": "develop"}, "`main,support/*`"),
        ],
    )
    def test_guidance_lists_the_resolved_allowed_branches(self, values: dict[str, str], expected: str) -> None:
        assert [f"- **Target Branch** — retarget the PR to an allowed branch: {expected}."] == guidance_lines(
            target_branch.DEFINITION, values
        )
