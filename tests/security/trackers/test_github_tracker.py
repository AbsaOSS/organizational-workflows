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

"""Unit tests for ``security.trackers.github.GitHubTracker``.

Each tracker method must call the same ``gh`` wrapper with the same arguments the sync used
before the tracker seam existed. Label setup, priority sink and URL behavior are carried over
from the tests of the modules they moved out of.
"""

import logging
import subprocess

import pytest
from pytest_mock import MockerFixture

from security.alerts.models import Alert
from security.constants import LABEL_TYPE_AQUASEC, REQUIRED_LABEL_SPECS
from security.trackers.github import GitHubTracker


REPO = "my-org/my-repo"
SERVER = "https://github.com"


def _tracker(**overrides) -> GitHubTracker:
    params = {"project_number": None, "project_org": "", "server_url": ""}
    params.update(overrides)
    return GitHubTracker(**params)


def _all_label_names() -> list[str]:
    """Every label the pipeline requires, as ``gh api .../labels`` would report them."""
    return [spec.name for spec in REQUIRED_LABEL_SPECS]


def _completed(*, returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    """Build a fake ``subprocess.CompletedProcess`` result."""
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _label_list(*names: str) -> subprocess.CompletedProcess:
    """A successful ``gh api --paginate .../labels --jq '.[].name'`` response for *names*."""
    stdout = "".join(f"{name}\n" for name in names)
    return _completed(stdout=stdout)


# list_managed


def test_list_managed_loads_issues_by_the_aquasec_label(mocker: MockerFixture) -> None:
    listed = {7: object()}
    mock_list = mocker.patch("security.trackers.github.gh_issue_list_by_label", return_value=listed)

    assert listed == _tracker().list_managed(REPO)
    mock_list.assert_called_once_with(REPO, LABEL_TYPE_AQUASEC)


# writes


def test_create_forwards_title_body_and_labels(mocker: MockerFixture) -> None:
    mock_create = mocker.patch("security.trackers.github.gh_issue_create", return_value=12)

    assert 12 == _tracker().create(REPO, "title", "body", ["a", "b"], kind="child")
    mock_create.assert_called_once_with(REPO, "title", "body", ["a", "b"])


def test_set_state_forwards_to_gh(mocker: MockerFixture) -> None:
    mock_state = mocker.patch("security.trackers.github.gh_issue_edit_state", return_value=True)

    assert _tracker().set_state(REPO, 3, "closed") is True
    mock_state.assert_called_once_with(REPO, 3, "closed")


def test_set_title_and_set_body_forward_to_gh(mocker: MockerFixture) -> None:
    mock_title = mocker.patch("security.trackers.github.gh_issue_edit_title", return_value=True)
    mock_body = mocker.patch("security.trackers.github.gh_issue_edit_body", return_value=False)

    assert _tracker().set_title(REPO, 3, "new") is True
    assert _tracker().set_body(REPO, 3, "text") is False
    mock_title.assert_called_once_with(REPO, 3, "new")
    mock_body.assert_called_once_with(REPO, 3, "text")


def test_get_children_and_link_child_forward_to_gh(mocker: MockerFixture) -> None:
    mock_children = mocker.patch("security.trackers.github.gh_issue_get_sub_issue_numbers", return_value={4, 5})
    mock_link = mocker.patch("security.trackers.github.gh_issue_add_sub_issue_by_number", return_value=True)

    assert {4, 5} == _tracker().get_children(REPO, 1)
    assert _tracker().link_child(REPO, 1, 4) is True
    mock_children.assert_called_once_with(REPO, 1)
    mock_link.assert_called_once_with(REPO, 1, 4)


# comparison and URLs


def test_comparable_text_is_unchanged() -> None:
    assert "Title\n  body " == _tracker().comparable_title("Title\n  body ")
    assert "line\r\nend\n" == _tracker().comparable_body("line\r\nend\n")


def test_issue_url_points_at_the_issue() -> None:
    assert "https://github.com/my-org/my-repo/issues/5" == _tracker().issue_url(REPO, 5)


@pytest.mark.parametrize("repo,number", [("", 5), (REPO, 0)])
def test_issue_url_is_empty_without_repo_or_number(repo: str, number: int) -> None:
    """A dry-run placeholder has no number yet, so the card shows it as pending instead of a link."""
    assert "" == _tracker().issue_url(repo, number)


def test_open_items_url_lists_open_aquasec_issues() -> None:
    """The query ANDs both labels and contains spaces and colons, which must survive as a query value."""
    url = _tracker().open_items_url(REPO)

    assert url.startswith(f"{SERVER}/{REPO}/issues?q=")
    assert " " not in url
    assert "is%3Aissue%20is%3Aopen%20label%3Ascope%3Asecurity%20label%3Atype%3Aaquasec" in url


def test_open_items_url_honours_enterprise_server_url() -> None:
    url = _tracker(server_url="https://github.absa.co.za").open_items_url(REPO)

    assert url.startswith(f"https://github.absa.co.za/{REPO}/issues?q=")


def test_open_items_url_without_repo_is_empty() -> None:
    assert "" == _tracker().open_items_url("")


# ensure_ready - labels, moved from the former label creator's tests


def test_fetch_labels_returns_names(mocker: MockerFixture) -> None:
    mock_gh = mocker.patch(
        "security.trackers.github.run_gh",
        return_value=_label_list("scope:security", "epic"),
    )

    assert _tracker()._fetch_labels(REPO) == ["scope:security", "epic"]
    mock_gh.assert_called_once_with(
        ["api", "--paginate", f"repos/{REPO}/labels", "--jq", ".[].name"],
    )


def test_fetch_labels_skips_empty_names(mocker: MockerFixture) -> None:
    mocker.patch("security.trackers.github.run_gh", return_value=_completed(stdout="good\n\n"))

    assert _tracker()._fetch_labels(REPO) == ["good"]


def test_fetch_labels_raises_on_gh_failure(mocker: MockerFixture) -> None:
    mocker.patch(
        "security.trackers.github.run_gh",
        return_value=_completed(returncode=1, stderr="boom"),
    )

    with pytest.raises(SystemExit):
        _tracker()._fetch_labels(REPO)


def test_ensure_ready_all_present_creates_nothing(mocker: MockerFixture, caplog) -> None:
    mocker.patch.object(GitHubTracker, "_fetch_labels", return_value=_all_label_names())
    create = mocker.patch("security.trackers.github.gh_label_create")

    with caplog.at_level(logging.INFO, logger="root"):
        still_missing = _tracker().ensure_ready(REPO, dry_run=False)

    assert still_missing == []
    create.assert_not_called()
    assert any("All required labels are present" in record.message for record in caplog.records)


def test_ensure_ready_creates_only_the_missing_ones(mocker: MockerFixture, caplog) -> None:
    mocker.patch.object(
        GitHubTracker, "_fetch_labels", return_value=["scope:security", "type:aquasec", "sec:suppression"]
    )
    create = mocker.patch("security.trackers.github.gh_label_create", return_value=True)

    with caplog.at_level(logging.INFO, logger="root"):
        still_missing = _tracker().ensure_ready(REPO, dry_run=False)

    assert still_missing == []
    assert [call.args[1] for call in create.call_args_list] == ["epic", "sec:false-positive"]
    assert any("Created label 'epic' (missing)" in record.message for record in caplog.records)


def test_ensure_ready_creates_with_approved_colour_and_description(mocker: MockerFixture) -> None:
    mocker.patch.object(GitHubTracker, "_fetch_labels", return_value=[])
    create = mocker.patch("security.trackers.github.gh_label_create", return_value=True)

    _tracker().ensure_ready(REPO, dry_run=False)

    epic = next(call for call in create.call_args_list if call.args[1] == "epic")
    assert epic.args[0] == REPO
    assert epic.kwargs["color"] == "3e4b9e"
    assert epic.kwargs["description"] == "A bigger feature that needs more deliverable subtasks to finish"


def test_ensure_ready_reports_the_ones_it_could_not_create(mocker: MockerFixture) -> None:
    mocker.patch.object(GitHubTracker, "_fetch_labels", return_value=["scope:security", "type:aquasec"])
    create = mocker.patch("security.trackers.github.gh_label_create", return_value=False)

    still_missing = _tracker().ensure_ready(REPO, dry_run=False)

    assert still_missing == ["epic", "sec:suppression", "sec:false-positive"]
    assert [call.args[1] for call in create.call_args_list] == ["epic", "sec:suppression", "sec:false-positive"]


def test_ensure_ready_dry_run_creates_nothing_but_reports_missing(mocker: MockerFixture, caplog) -> None:
    mocker.patch.object(
        GitHubTracker, "_fetch_labels", return_value=["scope:security", "type:aquasec", "sec:suppression"]
    )
    create = mocker.patch("security.trackers.github.gh_label_create")

    with caplog.at_level(logging.INFO, logger="root"):
        still_missing = _tracker().ensure_ready(REPO, dry_run=True)

    assert still_missing == []
    create.assert_not_called()
    assert any("Would create label 'epic' (missing)" in record.message for record in caplog.records)


def test_ensure_ready_dry_run_all_present(mocker: MockerFixture, caplog) -> None:
    mocker.patch.object(GitHubTracker, "_fetch_labels", return_value=_all_label_names())
    create = mocker.patch("security.trackers.github.gh_label_create")

    with caplog.at_level(logging.INFO, logger="root"):
        still_missing = _tracker().ensure_ready(REPO, dry_run=True)

    assert still_missing == []
    create.assert_not_called()
    assert any("Would check all required labels are present" in record.message for record in caplog.records)


# make_priority_sink - moved from the _init_priority_sync tests in test_sync.py


def test_make_priority_sink_no_map() -> None:
    """Returns None when severity_priority_map is empty."""
    result = _tracker(project_number=42, project_org="org").make_priority_sink(
        {}, severity_priority_map={}, dry_run=False
    )
    assert result is None


def test_make_priority_sink_no_project_number() -> None:
    """Returns None when project_number is falsy (0 or None)."""
    result = _tracker(project_number=None, project_org="org").make_priority_sink(
        {}, severity_priority_map={"high": "Urgent"}, dry_run=False
    )
    assert result is None


def test_make_priority_sink_no_org_returns_none() -> None:
    """Returns None with warning when org cannot be determined."""
    alerts = {1: Alert.from_dict({"_repo": ""})}
    result = _tracker(project_number=7, project_org="").make_priority_sink(
        alerts, severity_priority_map={"high": "Urgent"}, dry_run=False
    )
    assert result is None


def test_make_priority_sink_field_lookup_fails(mocker: MockerFixture) -> None:
    """Returns None when gh_project_get_priority_field fails."""
    mocker.patch("security.trackers.github.gh_project_get_priority_field", return_value=None)
    result = _tracker(project_number=7, project_org="org").make_priority_sink(
        {}, severity_priority_map={"high": "Urgent"}, dry_run=False
    )
    assert result is None


def test_make_priority_sink_builds_a_github_sink(mocker: MockerFixture) -> None:
    field = object()
    mocker.patch("security.trackers.github.gh_project_get_priority_field", return_value=field)
    sink_cls = mocker.patch("security.trackers.github.ProjectPrioritySync")

    result = _tracker(project_number=7, project_org="org").make_priority_sink(
        {}, severity_priority_map={"high": "Urgent"}, dry_run=True
    )

    assert sink_cls.return_value is result
    sink_cls.assert_called_once_with("org", 7, field, dry_run=True)
