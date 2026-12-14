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

"""The registered checks; the order defines the summary row order and the failed-checks order."""

from check_pr_requirements.checks import (
    branch_name,
    description,
    issue_reference,
    label,
    pr_size,
    release_notes,
    target_branch,
    title,
)
from check_pr_requirements.checks.contract import CheckDefinition


REGISTRY: tuple[CheckDefinition, ...] = (
    title.DEFINITION,
    description.DEFINITION,
    issue_reference.DEFINITION,
    branch_name.DEFINITION,
    pr_size.DEFINITION,
    label.DEFINITION,
    target_branch.DEFINITION,
    release_notes.DEFINITION,
)

KNOWN_CHECK_IDS: tuple[str, ...] = tuple(definition.check_id for definition in REGISTRY)
