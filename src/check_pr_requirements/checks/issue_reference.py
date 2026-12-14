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

"""Issue reference check: GitHub issues (#123, owner/repo#123, issue URLs) and Azure Boards items (AB#123)."""

import re
from dataclasses import dataclass

from check_pr_requirements.checks.contract import NO_FACTS, CheckDefinition
from check_pr_requirements.configuration import InputSpec, InputValues
from check_pr_requirements.models import Fact, Facts, Failure, Guidance, PullRequest, Value


INPUTS = (InputSpec("issue-reference-require-keyword", "false"),)

# Every construct stays on one line: `^`/`$` are line anchors and no class may match a newline.
_REFERENCE = r"(?:AB#|[\w.-]+/[\w.-]+#|#)[0-9]+"
_ISSUE_URL = r"https?://github\.com/[^/\n]+/[^/\n]+/issues/[0-9]+"
_REFERENCE_END = r"(?:\W|$)"
_FLAGS = re.IGNORECASE | re.MULTILINE

_KEYWORD_REFERENCE = re.compile(
    rf"(?:^|\W)(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)[^\S\n]+(?:{_REFERENCE}|{_ISSUE_URL}){_REFERENCE_END}",
    _FLAGS,
)
# Not preceded by a word character or . / # & - so URL fragments, C#10, &#123; and the like do not count.
_BARE_REFERENCE = re.compile(rf"(?:^|[^\w./#&-]){_REFERENCE}{_REFERENCE_END}", _FLAGS)
_BARE_ISSUE_URL = re.compile(_ISSUE_URL, _FLAGS)


@dataclass(frozen=True)
class IssueReferenceConfiguration:
    """Validated issue reference configuration."""

    require_keyword: bool

    @classmethod
    def from_inputs(cls, values: InputValues) -> IssueReferenceConfiguration:
        """Validate the issue reference inputs; raises ConfigError when one is invalid."""
        return cls(require_keyword=values.boolean("issue-reference-require-keyword"))


class IssueReferenceCheck:
    """The PR references an issue (only keyword references in the body when required)."""

    def __init__(self, configuration: IssueReferenceConfiguration) -> None:
        """Look for references as the configuration requires."""
        self.configuration = configuration

    @classmethod
    def from_inputs(cls, values: InputValues) -> IssueReferenceCheck:
        """The check configured from its inputs; raises ConfigError when they are invalid."""
        return cls(IssueReferenceConfiguration.from_inputs(values))

    def required_facts(self, pull_request: PullRequest) -> frozenset[Fact]:
        """The issue reference check needs no external information."""
        return NO_FACTS

    def evaluate(self, pull_request: PullRequest, facts: Facts) -> Failure | None:
        """Fail unless the PR references an issue."""
        body = pull_request.body
        if _KEYWORD_REFERENCE.search(body):
            return None
        if self.configuration.require_keyword:
            return Failure(
                "no keyword issue reference found in the description (expected e.g. 'Fixes #123', 'Closes AB#12345')"
            )
        title_and_body = f"{pull_request.title}\n{body}"
        if _BARE_REFERENCE.search(title_and_body) or _BARE_ISSUE_URL.search(title_and_body):
            return None
        return Failure("no issue reference found (expected #123, AB#12345, Fixes #123, or GitHub issue URL)")

    def guidance(self) -> Guidance:
        """How to reference an issue."""
        if self.configuration.require_keyword:
            return Guidance(
                ("reference an issue with a keyword, e.g. ", Value("Closes #123"), " or ", Value("Fixes AB#123"), ".")
            )
        return Guidance(("reference an issue in the description, e.g. ", Value("#123"), "."))


DEFINITION = CheckDefinition(
    check_id="issue-reference",
    name="Issue Reference",
    inputs=INPUTS,
    configure=IssueReferenceCheck.from_inputs,
    enabled_by_default=True,
)
