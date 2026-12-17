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

"""Links displayed on the Teams notification card."""

from dataclasses import dataclass

from security.constants import AQUA_PLATFORM_URL, GITHUB_BASE_URL


@dataclass
class NotificationLinks:
    """The repository name and the links rendered on the notification card.

    Attributes:
        repo: Full ``owner/name`` of the scanned repository, shown in the card header.
        open_items_url: Link to the repository's open managed issues, supplied by the tracker.
        run_url: Link to the workflow run, empty when not running in GitHub Actions.
        aqua_url: Link to the AquaSec GUI.
    """

    repo: str
    open_items_url: str
    run_url: str
    aqua_url: str = AQUA_PLATFORM_URL

    @classmethod
    def build(cls, *, repo: str, server_url: str, run_id: str, open_items_url: str) -> NotificationLinks:
        """Build the card links from already-resolved configuration values.

        Args:
            repo: Full ``owner/name`` of the scanned repository.
            server_url: GitHub server URL. Falls back to ``github.com`` when empty.
            run_id: Workflow run identifier. When empty the run link is omitted.
            open_items_url: Link to the repository's open managed issues, supplied by the tracker.

        Returns:
            The links to render on the card.
        """
        # The run link points at GitHub Actions, which runs this workflow whatever the tracker is.
        server = server_url or GITHUB_BASE_URL
        run_url = f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else ""

        return cls(repo=repo, open_items_url=open_items_url, run_url=run_url)
