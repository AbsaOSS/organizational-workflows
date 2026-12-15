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

"""The tracker contract the security sync talks to.

A tracker stores one Rule as a parent work item and each Finding as a child work item, and
records the bookkeeping that Matching and the lifecycle rules need. Writes are only called in a
real run: dry-run branches stay in the sync, so a tracker never receives a write in dry-run.
"""

from typing import Literal, Protocol

from core.models import Issue
from security.alerts.models import Alert


ItemKind = Literal["parent", "child"]
State = Literal["open", "closed"]


class PrioritySink(Protocol):
    """Queues a priority update per item and writes the pending ones on flush."""

    def enqueue(self, repo: str, issue_number: int, severity: str, severity_priority_map: dict[str, str]) -> None:
        """Resolve the priority for *severity* and queue an update when it changed."""

    def flush(self) -> None:
        """Write the queued priority updates."""


class Tracker(Protocol):
    """Work-item operations the security sync needs. Item numbers are integer ids."""

    display_name: str

    def ensure_ready(self, repo: str, *, dry_run: bool) -> list[str]:
        """Prepare the repository's tracker for a run and return the problems that stop it."""

    def list_managed(self, repo: str) -> dict[int, Issue]:
        """Return every managed item, open and closed. Raises RuntimeError when the listing fails."""

    def create(self, repo: str, title: str, body: str, labels: list[str], *, kind: ItemKind) -> int | None:
        """Create an item and return its id, or None on failure."""

    def set_state(self, repo: str, number: int, state: State) -> bool:
        """Set an item open or closed."""

    def set_title(self, repo: str, number: int, title: str) -> bool:
        """Replace an item's title."""

    def set_body(self, repo: str, number: int, body: str) -> bool:
        """Replace an item's body."""

    def get_children(self, repo: str, parent: int) -> set[int]:
        """Return the ids of the children linked to *parent*."""

    def link_child(self, repo: str, parent: int, child: int) -> bool:
        """Link *child* to *parent*."""

    def comparable_title(self, title: str) -> str:
        """Normalize a title so a freshly rendered one compares equal to a stored one."""

    def comparable_body(self, body: str) -> str:
        """Normalize a body so a freshly rendered one compares equal to a stored one."""

    def make_priority_sink(
        self, alerts: dict[int, Alert], *, severity_priority_map: dict[str, str], dry_run: bool
    ) -> PrioritySink | None:
        """Return a priority sink, or None when priorities are not configured."""

    def issue_url(self, repo: str, number: int) -> str:
        """Return the web link of an item, or an empty string when it has no number yet."""

    def open_items_url(self, repo: str) -> str:
        """Return the web link to the repository's open managed items."""
