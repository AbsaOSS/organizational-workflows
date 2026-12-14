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

"""Tests for locating and running the gh CLI."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from pytest_mock import MockerFixture

from check_pr_requirements.adapters import gh
from check_pr_requirements.adapters.gh import GhCli, find_gh

GH_NAME = "gh.exe" if sys.platform == "win32" else "gh"


def install_gh(directory: Path, name: str = GH_NAME) -> Path:
    """An executable file called gh in the directory."""
    directory.mkdir(parents=True, exist_ok=True)
    executable = directory / name
    executable.write_text("", encoding="utf-8")
    executable.chmod(0o755)
    return executable


def path_of(*entries: Path | str) -> str:
    """A PATH value made of the entries."""
    return os.pathsep.join(str(entry) for entry in entries)


@pytest.mark.unit
class TestFindGh:
    """Only trusted PATH entries are searched for gh."""

    def test_gh_on_path_is_found_by_absolute_path(self, tmp_path: Path) -> None:
        executable = install_gh(tmp_path / "bin")

        assert str(executable.resolve()) == find_gh({"PATH": path_of(tmp_path / "bin")}, tmp_path / "work")

    def test_first_trusted_entry_wins(self, tmp_path: Path) -> None:
        first = install_gh(tmp_path / "first")
        install_gh(tmp_path / "second")

        environ = {"PATH": path_of(tmp_path / "first", tmp_path / "second")}

        assert str(first.resolve()) == find_gh(environ, tmp_path / "work")

    def test_gh_in_the_workspace_is_skipped(self, tmp_path: Path) -> None:
        workspace = tmp_path / "workspace"
        install_gh(workspace / "tools")
        trusted = install_gh(tmp_path / "bin")
        environ = {"PATH": path_of(workspace / "tools", tmp_path / "bin"), "GITHUB_WORKSPACE": str(workspace)}

        assert str(trusted.resolve()) == find_gh(environ, tmp_path / "action")

    def test_gh_in_the_working_directory_is_skipped(self, tmp_path: Path) -> None:
        working_directory = tmp_path / "checkout"
        install_gh(working_directory)

        assert find_gh({"PATH": path_of(working_directory)}, working_directory) is None

    @pytest.mark.parametrize("entry", ["", ".", "bin", os.path.join(".", "bin")])
    def test_relative_and_empty_entries_are_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str
    ) -> None:
        monkeypatch.chdir(tmp_path)
        install_gh(tmp_path)
        install_gh(tmp_path / "bin")

        assert find_gh({"PATH": entry}, tmp_path / "elsewhere") is None

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows runs batch files through cmd.exe")
    @pytest.mark.parametrize("name", ["gh.cmd", "gh.bat", "gh.com", "gh"])
    def test_only_an_exe_is_accepted_on_windows(self, tmp_path: Path, name: str) -> None:
        install_gh(tmp_path / "bin", name)

        assert find_gh({"PATH": path_of(tmp_path / "bin")}, tmp_path / "work") is None

    def test_no_gh_anywhere_is_none(self, tmp_path: Path) -> None:
        assert find_gh({"PATH": path_of(tmp_path)}, tmp_path / "work") is None

    def test_unset_path_is_none(self, tmp_path: Path) -> None:
        assert find_gh({}, tmp_path) is None


@pytest.mark.unit
class TestGhCli:
    """Running gh never raises."""

    def test_gh_runs_by_absolute_path_with_stdin(self, mocker: MockerFixture) -> None:
        run = mocker.patch.object(gh.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "ok", ""))

        result = GhCli("/opt/gh/bin/gh").run(["api", "x"], input_text='{"body": "b"}')

        assert ("ok", ["/opt/gh/bin/gh", "api", "x"]) == (result.stdout, run.call_args.args[0])

    def test_gh_runs_without_a_shell_and_with_a_timeout(self, mocker: MockerFixture) -> None:
        run = mocker.patch.object(gh.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", ""))

        GhCli("/opt/gh/bin/gh").run(["api"], input_text="x")

        assert {
            "check": False,
            "capture_output": True,
            "input": "x",
            "text": True,
            "encoding": "utf-8",
            "timeout": 60,
        } == run.call_args.kwargs

    def test_missing_gh_is_reported_as_not_found(self) -> None:
        assert 127 == GhCli(None).run(["api"]).returncode

    @pytest.mark.parametrize(
        ("error", "returncode"),
        [
            (subprocess.TimeoutExpired(["gh"], 60), 124),
            (PermissionError("denied"), 126),
            (FileNotFoundError("gh"), 126),
        ],
    )
    def test_failures_to_run_become_return_codes(
        self, mocker: MockerFixture, error: Exception, returncode: int
    ) -> None:
        mocker.patch.object(gh.subprocess, "run", side_effect=error)

        result = GhCli("/opt/gh/bin/gh").run(["api"])

        assert (returncode, "") == (result.returncode, result.stdout)

    def test_discover_uses_the_trusted_path(self, tmp_path: Path) -> None:
        executable = install_gh(tmp_path / "bin")

        assert (
            str(executable.resolve())
            == GhCli.discover({"PATH": path_of(tmp_path / "bin")}, tmp_path / "work").executable
        )
