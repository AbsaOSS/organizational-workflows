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

"""Shared fixtures: environment isolation, a guard against real subprocess calls and the main() runner."""

import os
import subprocess
from pathlib import Path

import pytest
from support import ActionRun

from check_pr_requirements.adapters import gh


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's shell (or CI) from leaking inputs into the tests."""
    for name in list(os.environ):
        if name.startswith(("INPUT_", "GITHUB_", "RUNNER_")) or name in ("GH_TOKEN", "GITHUB_TOKEN"):
            monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that would really run gh (or any other command)."""

    def refuse(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        pytest.fail(f"unexpected real subprocess call: {args} {kwargs}")

    monkeypatch.setattr(gh.subprocess, "run", refuse)


@pytest.fixture
def action_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> ActionRun:
    """Run the action through main() with inputs given by name."""
    return ActionRun(tmp_path, monkeypatch, capsys)
