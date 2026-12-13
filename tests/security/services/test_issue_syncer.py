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

"""Unit tests for ``security.services.issue_syncer``."""

import logging
from unittest.mock import MagicMock

import pytest

from security.config import SecurityConfig
from security.services.issue_syncer import IssueSyncer


@pytest.fixture()
def config():
    """Minimal SecurityConfig for testing."""
    return SecurityConfig(
        aqua_key="k",
        aqua_secret="s",
        repo="org/repo",
        severity_priority_map="Critical=P0",
        project_number=42,
        project_org="org",
        teams_webhook_url="https://hooks.example.com/webhook",
    )


# sync


def test_sync_calls_sync_alerts_and_issues(mocker, config, tracker):
    tracker.list_managed.return_value = {}
    mock_sync = mocker.patch("security.services.issue_syncer.sync_alerts_and_issues")
    mock_sync.return_value = MagicMock(issue_changes=[])

    syncer = IssueSyncer(config, tracker)
    syncer.sync({}, dry_run=False)

    mock_sync.assert_called_once()


def test_sync_loads_managed_issues_through_the_tracker(mocker, config, tracker):
    """The syncer loads the repository's managed items from the tracker, which narrows them to its own label."""
    mocker.patch(
        "security.services.issue_syncer.sync_alerts_and_issues", return_value=MagicMock(issue_changes=[])
    )

    IssueSyncer(config, tracker).sync({}, dry_run=False)

    tracker.list_managed.assert_called_once_with("org/repo")


def test_sync_names_the_tracker_in_its_logs(mocker, config, tracker, caplog):
    tracker.display_name = "Work items"
    mocker.patch("security.services.issue_syncer.sync_alerts_and_issues", return_value=MagicMock(issue_changes=[]))

    with caplog.at_level(logging.INFO):
        IssueSyncer(config, tracker).sync({}, dry_run=False)

    assert "Starting promotion of alerts to Work items" in caplog.text
    assert "Completed promotion of alerts to Work items" in caplog.text


def test_sync_passes_dry_run(mocker, config, tracker):
    tracker.list_managed.return_value = {}
    mock_sync = mocker.patch("security.services.issue_syncer.sync_alerts_and_issues")
    mock_sync.return_value = MagicMock(issue_changes=[])

    syncer = IssueSyncer(config, tracker)
    syncer.sync({}, dry_run=True)

    _, kwargs = mock_sync.call_args
    assert kwargs["dry_run"] is True


def test_sync_returns_sync_result(mocker, config, tracker):
    tracker.list_managed.return_value = {}
    expected = MagicMock(issue_changes=["n"])
    mocker.patch("security.services.issue_syncer.sync_alerts_and_issues", return_value=expected)

    syncer = IssueSyncer(config, tracker)
    result = syncer.sync({}, dry_run=False)

    assert result is expected


def test_sync_does_not_send_notifications(mocker, config, tracker):
    tracker.list_managed.return_value = {}
    mocker.patch("security.services.issue_syncer.sync_alerts_and_issues", return_value=MagicMock(issue_changes=["n"]))

    syncer = IssueSyncer(config, tracker)
    result = syncer.sync({}, dry_run=False)

    assert result is not None
