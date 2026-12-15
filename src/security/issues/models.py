#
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

"""Issue-related and sync-orchestration data models."""

from dataclasses import dataclass, field

from core.models import Issue
from security.alerts.models import Alert
from security.trackers.base import PrioritySink, Tracker


IssueBodySnapshot = tuple[str, str]  # (repo_full, original_body) snapshot captured before parent body writes
ParentOriginalBodies = dict[int, IssueBodySnapshot]  # Maps issue number → body snapshot for parent body updates


@dataclass
class IssueIndex:
    """Lookup maps over the repository's security issues, split by issue kind.

    `children` lists every child issue exactly once, including those created during the run. It's the
    only collection allowed to be looped over, counted, or used to decide what to close.

    `child_by_identity_key` and `child_by_alert_hash` are **lookup-only** maps, keyed by each issue's
    stored **Finding Identity** and **Result Hash**. Several issues can share a key (a reused AquaSec
    Fingerprint ordinal, distinct platform rows, or plain duplicates), so each map keeps one preferred
    issue per key - open before closed, then the lowest number - and is never enumerated.
    The Result Hash map also catches `sast` issues created before the Finding Identity was adopted,
    when only the Result Hash was stored.
    Matching derives all shared-key candidates from `children`, not only these preferred winners.

    `unkeyed_children` lists child issues whose Secmeta stores neither key. They cannot be matched,
    closed or counted; they are kept only so an open one still keeps its parent issue open.
    """

    parent_by_rule_id: dict[str, Issue]
    child_by_identity_key: dict[str, Issue]
    child_by_alert_hash: dict[str, Issue] = field(default_factory=dict)
    children: list[Issue] = field(default_factory=list)
    unkeyed_children: list[Issue] = field(default_factory=list)


@dataclass
class IssueChange:
    """Tracks a child issue whose state changed during a sync, for Teams notification."""

    repo: str
    issue_number: int
    severity: str
    rule_id: str
    state: str  # "new", "reopen" or "closed"


@dataclass
class ChildMatchResult:
    """Proven matches and unresolved ownership that must not cause replacement churn."""

    matches: dict[int, Issue] = field(default_factory=dict)
    unresolved_keys: set[int] = field(default_factory=set)
    protected_children: list[Issue] = field(default_factory=list)


# Ordered from lowest to highest so severities can be ranked and filtered.
SEVERITY_ORDER: dict[str, int] = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class SyncStats:
    """Counters for actions taken (or would be taken) during a sync run."""

    parents_created: int = 0
    parents_title_updated: int = 0
    parents_body_updated: int = 0
    parents_reopened: int = 0
    parents_closed: int = 0
    children_created: int = 0
    children_reopened: int = 0
    children_title_updated: int = 0
    children_body_updated: int = 0
    children_relinked: int = 0
    children_closed: int = 0

    parents_created_by_severity: dict[str, int] = field(default_factory=dict)
    parents_title_updated_by_severity: dict[str, int] = field(default_factory=dict)
    parents_body_updated_by_severity: dict[str, int] = field(default_factory=dict)
    parents_reopened_by_severity: dict[str, int] = field(default_factory=dict)
    parents_closed_by_severity: dict[str, int] = field(default_factory=dict)
    children_created_by_severity: dict[str, int] = field(default_factory=dict)
    children_reopened_by_severity: dict[str, int] = field(default_factory=dict)
    children_title_updated_by_severity: dict[str, int] = field(default_factory=dict)
    children_body_updated_by_severity: dict[str, int] = field(default_factory=dict)
    children_closed_by_severity: dict[str, int] = field(default_factory=dict)


def bump_severity(counter: dict[str, int], severity: str | None) -> None:
    """Increment *counter* for the given *severity*, normalizing blanks to ``unknown``."""
    key = (severity or "").strip().lower() or "unknown"
    counter[key] = counter.get(key, 0) + 1


@dataclass
class SyncResult:
    """Aggregated output of a full sync run."""

    issue_changes: list[IssueChange]
    open_child_issues_by_severity: dict[str, int] = field(default_factory=dict)


@dataclass
class AlertContext:
    """Per-alert data extracted in ``ensure_issue`` and passed to child handlers."""

    alert: Alert
    alert_number: int
    identity_key: str
    alert_hash: str
    repo: str
    tool: str
    rule_id: str
    rule_name: str
    rule_description: str
    severity: str
    path: str
    start_line: int | None
    end_line: int | None
    commit_sha: str


@dataclass
class SyncContext:
    """Shared orchestration state for the sync run."""

    tracker: Tracker
    issues: dict[int, Issue]
    issue_index: IssueIndex
    dry_run: bool
    issue_changes: list[IssueChange] | None
    severity_priority_map: dict[str, str]
    priority_sync: PrioritySink | None
    stats: SyncStats = field(default_factory=SyncStats)
    parent_sub_issues_cache: dict[int, set[int]] = field(default_factory=dict)
    parent_original_bodies: ParentOriginalBodies = field(default_factory=dict)
