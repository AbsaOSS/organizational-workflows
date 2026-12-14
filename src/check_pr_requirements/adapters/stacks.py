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

"""The stack of a pull request, from the GitHub stacks API."""

import json
import logging
from collections.abc import Iterable

from check_pr_requirements.adapters.gh import GhRunner
from check_pr_requirements.configuration import is_whole_number
from check_pr_requirements.constants import LOGGING_PREFIX, STACKS_API_VERSION
from check_pr_requirements.models import StackedPullRequest, StackLookup


logger = logging.getLogger(__name__)


class MalformedResponseError(ValueError):
    """An expected field of the stacks response is missing or has an unexpected type."""


def stacks_request(repository: str, pr_number: str) -> list[str]:
    """The gh arguments that list the stacks containing the pull request."""
    return [
        "api",
        "-X",
        "GET",
        f"repos/{repository}/stacks",
        "-f",
        f"pull_request={pr_number}",
        "-H",
        f"X-GitHub-Api-Version: {STACKS_API_VERSION}",
    ]


def _members(container: object, what: str) -> Iterable[object]:
    # Stacks and their pull requests are read from a JSON array or from the values of an object.
    if isinstance(container, list):
        return container
    if isinstance(container, dict):
        return container.values()
    raise MalformedResponseError(f"{what} is not an array or object")


def _field(record: object, name: str) -> object:
    if not isinstance(record, dict) or name not in record:
        raise MalformedResponseError(f"missing field '{name}'")
    return record[name]


def _int_field(record: object, name: str) -> int:
    value = _field(record, name)
    # bool is an int subclass; a boolean is not a PR number.
    if not isinstance(value, int) or isinstance(value, bool):
        raise MalformedResponseError(f"field '{name}' is not an integer")
    return value


def _str_field(record: object, name: str) -> str:
    value = _field(record, name)
    if not isinstance(value, str):
        raise MalformedResponseError(f"field '{name}' is not a string")
    return value


def _stacked_pull_request(record: object) -> StackedPullRequest:
    return StackedPullRequest(
        number=_int_field(record, "number"),
        state=_str_field(record, "state"),
        head_ref=_str_field(_field(record, "head"), "ref"),
    )


def parse_stacks(text: str, pull_request_number: int) -> StackLookup:
    """The stack members listed in a stacks API response.

    Unknown fields are ignored; a missing or mistyped expected field makes the response unusable.
    """
    try:
        stacks = json.loads(text)
        members = tuple(
            _stacked_pull_request(record)
            for stack in _members(stacks, "the response")
            for record in _members(_field(stack, "pull_requests"), "pull_requests")
        )
    except (ValueError, RecursionError) as error:
        logger.debug("%sstack lookup response unusable: %s", LOGGING_PREFIX, type(error).__name__)
        return StackLookup.unavailable()
    return StackLookup(available=True, pull_request_number=pull_request_number, members=members)


def lookup_stack(gh: GhRunner, *, repository: str, pr_number: str) -> StackLookup:
    """The stack of the pull request, or an unavailable lookup when it cannot be obtained."""
    if not repository or not is_whole_number(pr_number):
        logger.debug("%sstack lookup skipped: repository or PR number unavailable", LOGGING_PREFIX)
        return StackLookup.unavailable()
    response = gh.run(stacks_request(repository, pr_number))
    if response.returncode != 0:
        logger.debug("%sstack lookup failed with exit code %s", LOGGING_PREFIX, response.returncode)
        return StackLookup.unavailable()
    return parse_stacks(response.stdout, int(pr_number))
