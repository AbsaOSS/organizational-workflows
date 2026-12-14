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

"""Tests for the stacks API request and the parsing of its response."""

import json
import subprocess

import pytest
from support import completed

from check_pr_requirements.adapters.stacks import lookup_stack, parse_stacks, stacks_request
from check_pr_requirements.models import StackedPullRequest, StackLookup

LAYER_BELOW = {"number": 10, "state": "open", "head": {"ref": "feature/layer-1"}}


class FakeGh:
    """Returns one response and records the arguments it was called with."""

    def __init__(self, response: subprocess.CompletedProcess[str]) -> None:
        """Answer every call with `response`."""
        self.response = response
        self.calls: list[list[str]] = []

    def run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        """Record the call and answer it."""
        self.calls.append(args)
        return self.response


@pytest.mark.unit
class TestStacksRequest:
    """The gh arguments of the stacks lookup."""

    def test_request_carries_the_pr_number_and_api_version(self) -> None:
        assert [
            "api",
            "-X",
            "GET",
            "repos/org/repo/stacks",
            "-f",
            "pull_request=11",
            "-H",
            "X-GitHub-Api-Version: 2026-03-10",
        ] == stacks_request("org/repo", "11")


@pytest.mark.unit
class TestParseStacks:
    """Lenient on unknown fields, strict on expected ones."""

    def test_members_of_every_stack_are_read(self) -> None:
        response = [{"pull_requests": [LAYER_BELOW, {"number": 11, "state": "open", "head": {"ref": "x"}}]}]

        assert StackLookup(
            available=True,
            pull_request_number=11,
            members=(
                StackedPullRequest(number=10, state="open", head_ref="feature/layer-1"),
                StackedPullRequest(number=11, state="open", head_ref="x"),
            ),
        ) == parse_stacks(json.dumps(response), 11)

    def test_stacks_and_members_given_as_objects_are_read(self) -> None:
        response = {"stack": {"pull_requests": {"a": LAYER_BELOW}}}

        expected = (StackedPullRequest(number=10, state="open", head_ref="feature/layer-1"),)

        assert expected == parse_stacks(json.dumps(response), 11).members

    def test_unknown_fields_are_ignored(self) -> None:
        response = [{"id": 1, "pull_requests": [{**LAYER_BELOW, "title": "x", "head": {"ref": "y", "sha": "z"}}]}]

        assert parse_stacks(json.dumps(response), 11).available

    def test_empty_response_is_an_available_empty_stack(self) -> None:
        assert StackLookup(available=True, pull_request_number=11) == parse_stacks("[]", 11)

    @pytest.mark.parametrize(
        "text",
        [
            "not json",
            json.dumps(None),
            json.dumps("stacks"),
            json.dumps({"message": "Not Found"}),
            json.dumps([{"pull_requests": "unexpected"}]),
            json.dumps([5]),
            json.dumps([{"pull_requests": [7]}]),
            json.dumps([{"pull_requests": [{"head": "x"}]}]),
            json.dumps([{"pull_requests": [{**LAYER_BELOW, "number": "10"}]}]),
            json.dumps([{"pull_requests": [{**LAYER_BELOW, "number": True}]}]),
            json.dumps([{"pull_requests": [{**LAYER_BELOW, "state": None}]}]),
            json.dumps([{"pull_requests": [{**LAYER_BELOW, "head": {"ref": 1}}]}]),
            "[" * 100_000,
        ],
    )
    def test_malformed_response_is_unavailable(self, text: str) -> None:
        assert StackLookup.unavailable() == parse_stacks(text, 11)


@pytest.mark.unit
class TestLookupStack:
    """The lookup through gh."""

    def test_successful_lookup_is_parsed(self) -> None:
        gh = FakeGh(completed(json.dumps([{"pull_requests": [LAYER_BELOW]}])))

        assert lookup_stack(gh, repository="org/repo", pr_number="11").available

    @pytest.mark.parametrize("returncode", [1, 124, 126, 127])
    def test_failed_gh_call_is_unavailable(self, returncode: int) -> None:
        gh = FakeGh(completed("[]", returncode=returncode))

        assert StackLookup.unavailable() == lookup_stack(gh, repository="org/repo", pr_number="11")

    @pytest.mark.parametrize(("repository", "pr_number"), [("org/repo", ""), ("", "11"), ("org/repo", "11a")])
    def test_lookup_needs_repository_and_numeric_pr_number(self, repository: str, pr_number: str) -> None:
        gh = FakeGh(completed("[]"))

        assert StackLookup.unavailable() == lookup_stack(gh, repository=repository, pr_number=pr_number)
        assert [] == gh.calls
