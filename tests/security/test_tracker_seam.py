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

"""Guards the tracker seam: the sync, its service and the notifications reach GitHub only through a tracker.

``InMemoryTracker`` is a second tracker that keeps its items in memory. Running the sync over it shows
the lifecycle lives in the sync, not in the GitHub tracker, and that dry-run never writes.
"""

import ast
from itertools import count
from pathlib import Path
from typing import Any

import pytest

from core.models import Issue
from security.alerts.models import Alert
from security.issues.sync import sync_alerts_and_issues

SECURITY_SRC = Path(__file__).resolve().parents[2] / "src" / "security"
REPO = "test-org/test-repo"

SEAM_FILES = [
    SECURITY_SRC / "main.py",
    SECURITY_SRC / "issues" / "sync.py",
    SECURITY_SRC / "issues" / "models.py",
    SECURITY_SRC / "services" / "issue_syncer.py",
    SECURITY_SRC / "services" / "notification_sender.py",
    *sorted((SECURITY_SRC / "notifications").glob("*.py")),
]


def _core_github_imports(path: Path) -> list[str]:
    """Return every import in *path* that reaches ``core.github``."""
    found: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names if alias.name.startswith("core.github")]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.startswith("core.github") or (node.module == "core" and "github" in (a.name for a in node.names)):
                found.append(node.module)
    return found


@pytest.mark.parametrize("path", SEAM_FILES, ids=lambda path: str(path.relative_to(SECURITY_SRC)))
def test_seam_module_does_not_import_core_github(path: Path) -> None:
    assert [] == _core_github_imports(path)


class InMemoryTracker:
    """Stateful tracker that records every write. Ids start at 100, as in a fresh repository."""

    display_name = "memory"

    def __init__(self) -> None:
        self.items: dict[int, Issue] = {}
        self.children: dict[int, set[int]] = {}
        self.writes: list[tuple[Any, ...]] = []
        self._ids = count(100)

    def ensure_ready(self, repo: str, *, dry_run: bool) -> list[str]:
        return []

    def list_managed(self, repo: str) -> dict[int, Issue]:
        return {
            number: Issue(number=number, state=item.state, title=item.title, body=item.body)
            for number, item in self.items.items()
        }

    def create(self, repo: str, title: str, body: str, labels: list[str], *, kind: str) -> int:
        number = next(self._ids)
        self.items[number] = Issue(number=number, state="open", title=title, body=body, labels=list(labels))
        self.writes.append(("create", kind, number))
        return number

    def set_state(self, repo: str, number: int, state: str) -> bool:
        self.items[number].state = state
        self.writes.append(("state", number, state))
        return True

    def set_title(self, repo: str, number: int, title: str) -> bool:
        self.items[number].title = title
        self.writes.append(("title", number))
        return True

    def set_body(self, repo: str, number: int, body: str) -> bool:
        self.items[number].body = body
        self.writes.append(("body", number))
        return True

    def get_children(self, repo: str, parent: int) -> set[int]:
        return set(self.children.get(parent, set()))

    def link_child(self, repo: str, parent: int, child: int) -> bool:
        self.children.setdefault(parent, set()).add(child)
        self.writes.append(("link", parent, child))
        return True

    def comparable_title(self, title: str) -> str:
        return title

    def comparable_body(self, body: str) -> str:
        return body

    def make_priority_sink(self, alerts: dict[int, Alert], *, severity_priority_map: dict, dry_run: bool) -> None:
        return None

    def issue_url(self, repo: str, number: int) -> str:
        return ""

    def open_items_url(self, repo: str) -> str:
        return ""


def _sync(tracker: InMemoryTracker, alerts: dict[int, Alert], *, dry_run: bool = False) -> None:
    """Run one sync the way the pipeline does: read the managed items, then sync, keeping only this run's writes."""
    tracker.writes.clear()
    sync_alerts_and_issues(tracker, alerts, tracker.list_managed(REPO), dry_run=dry_run)


def test_first_run_creates_a_parent_and_its_linked_child(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()

    _sync(tracker, {303: sast_alert})

    assert [("create", "parent", 100), ("create", "child", 101), ("link", 100, 101)] == tracker.writes


def test_repeated_scan_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})

    _sync(tracker, {303: sast_alert})

    assert [] == tracker.writes


def test_resolved_finding_closes_its_child_then_its_parent(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})

    _sync(tracker, {})

    assert [("state", 101, "closed"), ("state", 100, "closed")] == tracker.writes


def test_returning_finding_reopens_its_child_and_parent(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})
    _sync(tracker, {})

    _sync(tracker, {303: sast_alert})

    assert [("state", 101, "open"), ("state", 100, "open")] == tracker.writes


def test_dry_run_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()

    _sync(tracker, {303: sast_alert}, dry_run=True)

    assert [] == tracker.writes
    assert {} == tracker.items


def test_dry_run_closure_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})

    _sync(tracker, {}, dry_run=True)

    assert [] == tracker.writes
    assert all(item.state == "open" for item in tracker.items.values())


def test_dry_run_reopen_of_closed_finding_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})
    _sync(tracker, {})

    _sync(tracker, {303: sast_alert}, dry_run=True)

    assert [] == tracker.writes
    assert all(item.state == "closed" for item in tracker.items.values())


def test_dry_run_title_drift_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})
    for item in tracker.items.values():
        item.title = "stale title"

    _sync(tracker, {303: sast_alert}, dry_run=True)

    assert [] == tracker.writes
    assert all(item.title == "stale title" for item in tracker.items.values())


def test_dry_run_body_drift_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})
    for item in tracker.items.values():
        item.body += "\nstale edit"

    _sync(tracker, {303: sast_alert}, dry_run=True)

    assert [] == tracker.writes
    assert all(item.body.endswith("\nstale edit") for item in tracker.items.values())


def test_dry_run_missing_parent_link_writes_nothing(sast_alert: Alert) -> None:
    tracker = InMemoryTracker()
    _sync(tracker, {303: sast_alert})
    tracker.children.clear()

    _sync(tracker, {303: sast_alert}, dry_run=True)

    assert [] == tracker.writes
    assert {} == tracker.children
