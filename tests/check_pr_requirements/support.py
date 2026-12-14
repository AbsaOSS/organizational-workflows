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

"""Test helpers: check configuration from input names, a GITHUB_OUTPUT parser and a main() runner."""

import re
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest

from check_pr_requirements.application import input_specs, main
from check_pr_requirements.checks.contract import Check, CheckDefinition
from check_pr_requirements.configuration import InputValues, split_items
from check_pr_requirements.models import Facts, Failure, PullRequest
from check_pr_requirements.reporting.summary import render_guidance

ALL_CHECKS_DISABLED = {
    "check-title": "false",
    "check-description": "false",
    "check-issue-reference": "false",
    "check-branch-name": "false",
    "check-pr-size": "false",
    "check-label": "false",
    "check-target-branch": "false",
    "check-release-notes": "false",
}


def _by_name(values: Mapping[str, str] | None, named: Mapping[str, str]) -> dict[str, str]:
    return {**(values or {}), **{name.replace("_", "-"): value for name, value in named.items()}}


def configure(definition: CheckDefinition, values: Mapping[str, str] | None = None, /, **named: str) -> Check:
    """Configure a check from inputs given by name; keyword names use underscores for dashes."""
    return definition.configure(InputValues.from_names(definition.inputs, _by_name(values, named)))


def reason(failure: Failure | None) -> str | None:
    """The failure reason, or None for a pass."""
    return None if failure is None else failure.reason


_PULL_REQUEST_FIELDS = {
    "pr-title": "title",
    "pr-body": "body",
    "pr-branch": "branch",
    "pr-number": "number",
    "target-branch": "target_branch",
    "files-changed": "files_changed",
    "additions": "additions",
    "deletions": "deletions",
    "pr-author": "author",
}


def inputs(values: Mapping[str, str] | None = None, /, **named: str) -> dict[str, str]:
    """Collect input values by name; keyword names use underscores for dashes."""
    return _by_name(values, named)


def pull_request(values: Mapping[str, str]) -> PullRequest:
    """The pull request described by the PR data among the inputs."""
    fields = {field: values[name] for name, field in _PULL_REQUEST_FIELDS.items() if name in values}
    return PullRequest(**fields, labels=split_items(values.get("labels", "")))


def run_check(definition: CheckDefinition, values: Mapping[str, str], facts: Facts | None = None) -> str | None:
    """Configure the check from the configuration inputs and evaluate it on the PR data among them."""
    configuration = {name: value for name, value in values.items() if name not in _PULL_REQUEST_FIELDS}
    check = configure(definition, configuration)
    return reason(check.evaluate(pull_request(values), facts or Facts()))


def guidance_lines(definition: CheckDefinition, values: Mapping[str, str]) -> list[str]:
    """The rendered "How to fix" lines of the configured check."""
    return render_guidance(definition.name, configure(definition, values).guidance())


def env_var_for(name: str) -> str:
    """Environment variable of a value the action reads."""
    for spec in input_specs():
        if spec.name == name:
            return spec.environment_variable
    raise KeyError(name)


def parse_outputs(text: str) -> dict[str, str]:
    """Parse GITHUB_OUTPUT `name<<DELIMITER` entries."""
    outputs = {}
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        entry = re.fullmatch(r"([a-z-]+)<<(\S+)", lines[index])
        if not entry:
            index += 1
            continue
        name, delimiter = entry.groups()
        end = lines.index(delimiter, index + 1)
        outputs[name] = "\n".join(lines[index + 1 : end])
        index = end + 1
    return outputs


class ActionRun:
    """Sets inputs as environment variables, runs main() and reads back the runner files."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        """Point GITHUB_OUTPUT and GITHUB_STEP_SUMMARY at empty files under tmp_path."""
        self.output_file = tmp_path / "github_output"
        self.summary_file = tmp_path / "step_summary"
        self.output_file.touch()
        self.summary_file.touch()
        self._monkeypatch = monkeypatch
        self._capsys = capsys
        monkeypatch.setenv("GITHUB_OUTPUT", str(self.output_file))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(self.summary_file))

    def __call__(self, values: dict[str, str] | None = None, *, argv: list[str] | None = None, **named: str) -> int:
        """Set the inputs (by input name) and run main(); returns its exit code."""
        for name, value in _by_name(values, named).items():
            self._monkeypatch.setenv(env_var_for(name), value)
        return main(argv or [])

    @property
    def outputs(self) -> dict[str, str]:
        """Parsed GITHUB_OUTPUT."""
        return parse_outputs(self.output_file.read_text(encoding="utf-8"))

    @property
    def summary(self) -> str:
        """Contents of GITHUB_STEP_SUMMARY."""
        return self.summary_file.read_text(encoding="utf-8")

    def stdout(self) -> str:
        """Everything printed so far."""
        return self._capsys.readouterr().out


def completed(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess[str]:
    """A finished gh call."""
    return subprocess.CompletedProcess(["gh"], returncode, stdout, stderr)
