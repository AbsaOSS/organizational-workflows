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

A tracker is the system that stores the Parent and Child Issues of a scanned repository: one
Parent Issue per Rule and one Child Issue per Finding, plus the bookkeeping that Matching and the
lifecycle rules need. Today that is the repository's GitHub Issues (``GitHubTracker``).

Every method takes ``repo``, the scanned repository (``owner/name``); the tracker decides where
that repository's issues live. Issues are addressed by their item number: the integer the tracker
assigns on creation (on GitHub, the issue number). It is not a Finding's fingerprint or result
hash. In dry-run, an issue that would be created has item number 0.

Writes are only called in a real run: dry-run branches stay in the sync, so a tracker never
receives a write in dry-run.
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
    """Operations on a tracker's issues that the security sync needs, addressed by item number."""

    display_name: str

    def ensure_ready(self, repo: str, *, dry_run: bool) -> list[str]:
        """Prepare the repository's tracker for a run and return the problems that stop it."""

    def list_managed(self, repo: str) -> dict[int, Issue]:
        """Return every managed issue, open and closed, keyed by item number. Raises RuntimeError on failure."""

    def create(self, repo: str, title: str, body: str, labels: list[str], *, kind: ItemKind) -> int | None:
        """Create an issue and return its item number, or None on failure."""

    def set_state(self, repo: str, number: int, state: State) -> bool:
        """Set an item open or closed."""

    def set_title(self, repo: str, number: int, title: str) -> bool:
        """Replace an item's title."""

    def set_body(self, repo: str, number: int, body: str) -> bool:
        """Replace an item's body."""

    def get_children(self, repo: str, parent: int) -> set[int]:
        """Return the item numbers of the children linked to *parent*."""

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
        """Return an issue's web link for the notification card, or "" when the repo or item number is missing."""

    def open_items_url(self, repo: str) -> str:
        """Return the link to the repository's open managed issues, a button on the notification card."""
