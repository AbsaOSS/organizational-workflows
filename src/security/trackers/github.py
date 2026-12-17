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

"""GitHub Issues implementation of the tracker contract.

Each method wraps the same `gh` helper, with the same arguments, that the sync called before
the tracker seam existed.
"""

import logging
from urllib.parse import quote

from core.github.client import run_gh
from core.github.issues import (
    gh_issue_add_sub_issue_by_number,
    gh_issue_create,
    gh_issue_edit_body,
    gh_issue_edit_state,
    gh_issue_edit_title,
    gh_issue_get_sub_issue_numbers,
    gh_issue_list_by_label,
    gh_label_create,
)
from core.github.projects import ProjectPrioritySync, gh_project_get_priority_field
from core.models import Issue
from security.alerts.models import Alert
from security.constants import (
    DRY_RUN_PREFIX,
    GITHUB_BASE_URL,
    LABEL_SCOPE_SECURITY,
    LABEL_TYPE_AQUASEC,
    LOGGING_PREFIX,
    REQUIRED_LABEL_SPECS,
)
from security.trackers.base import ItemKind, PrioritySink, State


logger = logging.getLogger(__name__)


class GitHubTracker:
    """Stores Rules as parent issues and Findings as their sub-issues, in the scanned repository's GitHub Issues."""

    display_name = "GitHub issues"

    def __init__(self, *, project_number: int | None, project_org: str, server_url: str = "") -> None:
        self._project_number = project_number
        self._project_org = project_org
        self._server_url = server_url

    def ensure_ready(self, repo: str, *, dry_run: bool) -> list[str]:
        """Create the required labels that are missing and return the ones that still are."""
        existing_labels = set(self._fetch_labels(repo))
        missing_labels = [label for label in REQUIRED_LABEL_SPECS if label.name not in existing_labels]
        if not missing_labels:
            if dry_run:
                logger.info("%sWould check all required labels are present", DRY_RUN_PREFIX)
            else:
                logger.info("%sAll required labels are present", LOGGING_PREFIX)
            return []

        if dry_run:
            for missing_label in missing_labels:
                logger.info("%sWould create label '%s' (missing)", DRY_RUN_PREFIX, missing_label.name)
            return []

        still_missing: list[str] = []
        for missing_label in missing_labels:
            if gh_label_create(
                repo, missing_label.name, color=missing_label.color, description=missing_label.description
            ):
                logger.info("%sCreated label '%s' (missing)", LOGGING_PREFIX, missing_label.name)
            else:
                still_missing.append(missing_label.name)

        return still_missing

    def list_managed(self, repo: str) -> dict[int, Issue]:
        """Load every open and closed issue carrying the AquaSec label."""
        return gh_issue_list_by_label(repo, LABEL_TYPE_AQUASEC)

    def create(self, repo: str, title: str, body: str, labels: list[str], *, kind: ItemKind) -> int | None:
        """Create an issue; *kind* does not change the GitHub call."""
        del kind  # GitHub has no item types: parent and child are both plain issues.
        return gh_issue_create(repo, title, body, labels)

    def set_state(self, repo: str, number: int, state: State) -> bool:
        """Open or close an issue."""
        return gh_issue_edit_state(repo, number, state)

    def set_title(self, repo: str, number: int, title: str) -> bool:
        """Replace an issue's title."""
        return gh_issue_edit_title(repo, number, title)

    def set_body(self, repo: str, number: int, body: str) -> bool:
        """Replace an issue's body."""
        return gh_issue_edit_body(repo, number, body)

    def get_children(self, repo: str, parent: int) -> set[int]:
        """Return the numbers of the sub-issues of *parent*."""
        return gh_issue_get_sub_issue_numbers(repo, parent)

    def link_child(self, repo: str, parent: int, child: int) -> bool:
        """Attach *child* as a sub-issue of *parent*."""
        return gh_issue_add_sub_issue_by_number(repo, parent, child)

    def comparable_title(self, title: str) -> str:
        """GitHub stores titles and bodies as written, so they compare unchanged."""
        return title

    def comparable_body(self, body: str) -> str:
        """GitHub stores bodies as written, so they compare unchanged."""
        return body

    def make_priority_sink(
        self, alerts: dict[int, Alert], *, severity_priority_map: dict[str, str], dry_run: bool
    ) -> PrioritySink | None:
        """Return a project Priority sink, or None when it cannot be set up."""
        project_number = self._project_number
        if not severity_priority_map or not project_number:
            return None

        org = self._project_org or ""
        if not org:
            first_alert = next(iter(alerts.values()), None)
            if first_alert:
                repo_full = first_alert.repo
                org = repo_full.split("/", 1)[0] if "/" in repo_full else ""

        if not org:
            logger.warning("Cannot determine org for project priority – priority sync disabled")
            return None

        pf = gh_project_get_priority_field(org, project_number)
        if pf is None:
            logger.warning("Could not load project #%d metadata – priority sync disabled", project_number)
            return None

        return ProjectPrioritySync(org, project_number, pf, dry_run=dry_run)

    def issue_url(self, repo: str, number: int) -> str:
        """Return the issue's web link, or an empty string without a repo or number."""
        if not repo or not number:
            return ""
        return f"{GITHUB_BASE_URL}/{repo}/issues/{number}"

    def open_items_url(self, repo: str) -> str:
        """Return the link to the repository's open AquaSec issues."""
        if not repo:
            return ""
        server = self._server_url or GITHUB_BASE_URL
        query = quote(f"is:issue is:open label:{LABEL_SCOPE_SECURITY} label:{LABEL_TYPE_AQUASEC}")
        return f"{server}/{repo}/issues?q={query}"

    def _fetch_labels(self, repo: str) -> list[str]:
        """Return all label names in the repository via the paginated GitHub API."""
        result = run_gh(["api", "--paginate", f"repos/{repo}/labels", "--jq", ".[].name"])
        if result.returncode != 0:
            logger.error("%sgh api repos/{repo}/labels failed:\n%s", LOGGING_PREFIX, result.stderr)
            raise SystemExit(1)
        return [label for label in result.stdout.splitlines() if label]
