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

"""Tests for the failure comment lifecycle."""

import json
import subprocess

import pytest
from support import completed

from check_pr_requirements.adapters.comments import list_comments_request, parse_comment_ids, sync_failure_comment

MARKER = "<!-- check-pr-requirements -->"
LIST_CALL = [
    "api",
    "--paginate",
    "repos/org/repo/issues/7/comments",
    "--jq",
    f'.[] | select(.body | startswith("{MARKER}")) | .id',
]
POST_CALL = ["api", "-X", "POST", "repos/org/repo/issues/7/comments", "--input", "-"]


class FakeGh:
    """Answers comment lookups from a queue of id lists and records every call."""

    def __init__(self, *listings: list[int], fail_on: str = "", raw_listing: str | None = None) -> None:
        """Queue the id lists returned by successive lookups; calls containing `fail_on` fail."""
        self._listings = list(listings)
        self._fail_on = fail_on
        self._raw_listing = raw_listing
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []

    def run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        """Record the call and answer it."""
        self.calls.append(args)
        self.inputs.append(input_text)
        if self._fail_on and self._fail_on in args:
            return completed("", returncode=1, stderr="HTTP 403: Resource not accessible\n::error::x")
        if "--paginate" in args:
            if self._raw_listing is not None:
                return completed(self._raw_listing)
            ids = self._listings.pop(0) if self._listings else []
            return completed("".join(f"{comment_id}\n" for comment_id in ids))
        return completed("{}")

    @property
    def writes(self) -> list[list[str]]:
        """Calls other than the comment lookup."""
        return [call for call in self.calls if "--paginate" not in call]


def sync(gh: FakeGh, result: str, summary: str = "## PR Requirements Check") -> None:
    """Sync the comment of PR 7 in org/repo."""
    sync_failure_comment(gh, repository="org/repo", pr_number="7", result=result, summary=summary)


@pytest.mark.unit
class TestCommentRequests:
    """Construction of the gh requests and parsing of their output."""

    def test_list_request_selects_the_marker_comments(self) -> None:
        assert LIST_CALL == list_comments_request("org/repo", "7")

    def test_lookup_output_that_is_not_an_id_is_ignored(self) -> None:
        assert ["42", "43"] == parse_comment_ids("42\nnull\n\n 43 \nabc\n")


@pytest.mark.unit
class TestFailingRun:
    """A failing run keeps exactly one comment with the summary."""

    def test_failure_without_comment_creates_one(self) -> None:
        gh = FakeGh([], [42])

        sync(gh, "fail")

        assert [LIST_CALL, POST_CALL, LIST_CALL] == gh.calls

    def test_comment_body_goes_on_stdin(self) -> None:
        gh = FakeGh([], [42])

        sync(gh, "fail", "## PR Requirements Check\n| `x` |")

        assert {"body": f"{MARKER}\n## PR Requirements Check\n| `x` |"} == json.loads(gh.inputs[1] or "")

    def test_failure_with_comment_updates_it(self) -> None:
        gh = FakeGh([42])

        sync(gh, "fail")

        assert [["api", "-X", "PATCH", "repos/org/repo/issues/comments/42", "--input", "-"]] == gh.writes

    def test_failure_with_duplicates_updates_the_oldest_and_deletes_the_rest(self) -> None:
        gh = FakeGh([42, 43, 44])

        sync(gh, "fail")

        assert [
            ["api", "-X", "PATCH", "repos/org/repo/issues/comments/42", "--input", "-"],
            ["api", "-X", "DELETE", "repos/org/repo/issues/comments/43"],
            ["api", "-X", "DELETE", "repos/org/repo/issues/comments/44"],
        ] == gh.writes

    def test_concurrent_create_converges_on_the_oldest_comment(self) -> None:
        gh = FakeGh([], [41, 42])

        sync(gh, "fail")

        assert [POST_CALL, ["api", "-X", "DELETE", "repos/org/repo/issues/comments/42"]] == gh.writes

    def test_failed_create_does_not_look_up_again(self) -> None:
        gh = FakeGh([], fail_on="POST")

        sync(gh, "fail")

        assert [LIST_CALL, POST_CALL] == gh.calls


@pytest.mark.unit
class TestPassingRun:
    """A passing run removes the comment."""

    def test_pass_deletes_every_marker_comment(self) -> None:
        gh = FakeGh([42, 43])

        sync(gh, "pass")

        assert [
            ["api", "-X", "DELETE", "repos/org/repo/issues/comments/42"],
            ["api", "-X", "DELETE", "repos/org/repo/issues/comments/43"],
        ] == gh.writes

    def test_pass_without_comment_only_looks_it_up(self) -> None:
        gh = FakeGh([])

        sync(gh, "pass")

        assert [LIST_CALL] == gh.calls

    def test_failed_delete_is_ignored(self) -> None:
        gh = FakeGh([42, 43], fail_on="DELETE")

        sync(gh, "pass")

        assert 2 == len(gh.writes)

    def test_non_id_lookup_lines_are_not_deleted(self) -> None:
        gh = FakeGh(raw_listing="42\nnull\n\n")

        sync(gh, "pass")

        assert [["api", "-X", "DELETE", "repos/org/repo/issues/comments/42"]] == gh.writes


@pytest.mark.unit
class TestCommentFailures:
    """Problems are logged, escaped, and never raised."""

    @pytest.mark.parametrize(("fail_on", "expected_writes"), [("--paginate", 0), ("PATCH", 1)])
    def test_api_errors_stop_quietly(self, fail_on: str, expected_writes: int) -> None:
        gh = FakeGh([42, 43], fail_on=fail_on)

        sync(gh, "fail")

        assert expected_writes == len(gh.writes)

    def test_gh_stderr_is_logged_escaped(self, caplog: pytest.LogCaptureFixture) -> None:
        sync(FakeGh([42], fail_on="--paginate"), "fail")

        assert "HTTP 403: Resource not accessible%0A::error::x" in caplog.text
        assert "\n::error::x" not in caplog.text

    @pytest.mark.parametrize(("repository", "pr_number"), [("", "7"), ("org/repo", ""), ("org/repo", "7/../8")])
    def test_missing_repository_or_pr_number_skips_commenting(
        self, caplog: pytest.LogCaptureFixture, repository: str, pr_number: str
    ) -> None:
        gh = FakeGh([42])

        sync_failure_comment(gh, repository=repository, pr_number=pr_number, result="fail", summary="x")

        assert [] == gh.calls
        assert "PR comment skipped" in caplog.text
