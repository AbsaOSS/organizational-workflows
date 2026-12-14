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

"""Contract between the reusable workflow and the Python implementation."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from pytest_mock import MockerFixture
from support import ActionRun

from check_pr_requirements.application import input_specs
from check_pr_requirements.checks.registry import REGISTRY


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "check-pr-requirements.yml"
WORKFLOW = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
# PyYAML reads the bare key `on` as the boolean True.
WORKFLOW_CALL = WORKFLOW[True]["workflow_call"]
INPUTS: dict[str, dict[str, Any]] = WORKFLOW_CALL["inputs"]
JOB = WORKFLOW["jobs"]["check-pr-requirements"]
STEPS: list[dict[str, Any]] = JOB["steps"]
RUN_STEP = next(step for step in STEPS if step.get("id") == "checks")
PYTHON_STEPS = [step for step in STEPS if "check_pr_requirements" in step.get("run", "")]
# Pull request data comes from the event of the calling workflow, not from inputs.
EVENT_DATA_INPUTS = {
    "pr-title",
    "pr-body",
    "pr-branch",
    "pr-number",
    "target-branch",
    "files-changed",
    "additions",
    "deletions",
    "labels",
    "pr-author",
}
WORKFLOW_INPUT_SPECS = [spec for spec in input_specs() if spec.action_input and spec.name not in EVENT_DATA_INPUTS]
EVENT_INPUT_SPECS = [spec for spec in input_specs() if spec.name in EVENT_DATA_INPUTS]
FULL_SHA = re.compile(r"^[^@]+@[0-9a-f]{40}$")
LOCAL_ACTION = "./"


def python_default(workflow_default: object) -> str:
    """Boolean inputs reach Python as the strings the expression syntax renders."""
    return str(workflow_default).lower() if isinstance(workflow_default, bool) else str(workflow_default)


@pytest.mark.unit
class TestInputsAndOutputs:
    """Inputs, their defaults and the outputs match the implementation."""

    def test_python_defaults_match_workflow_inputs(self) -> None:
        python_defaults = {spec.name: spec.default for spec in WORKFLOW_INPUT_SPECS}
        workflow_defaults = {
            name: python_default(definition["default"])
            for name, definition in INPUTS.items()
            if name not in {"release-notes-skip-placeholders"}
        }

        assert workflow_defaults == python_defaults

    def test_every_input_is_mapped_into_the_run_step(self) -> None:
        env = RUN_STEP["env"]

        assert {spec.environment_variable: f"${{{{ inputs.{spec.name} }}}}" for spec in WORKFLOW_INPUT_SPECS} == {
            spec.environment_variable: env[spec.environment_variable] for spec in WORKFLOW_INPUT_SPECS
        }

    def test_pull_request_data_is_read_from_the_event(self) -> None:
        env = RUN_STEP["env"]

        assert all("github.event.pull_request." in env[spec.environment_variable] for spec in EVENT_INPUT_SPECS)

    def test_token_reaches_gh_as_gh_token(self) -> None:
        assert "${{ github.token }}" == RUN_STEP["env"]["GH_TOKEN"]

    def test_every_input_variable_of_the_run_step_is_known(self) -> None:
        known = {spec.environment_variable for spec in input_specs()}

        assert {name for name in RUN_STEP["env"] if name.startswith("INPUT_")} <= known

    def test_every_check_has_a_toggle_input(self) -> None:
        assert {definition.toggle.name for definition in REGISTRY} <= set(INPUTS)

    def test_outputs_come_from_the_run_step(self) -> None:
        for name, output in JOB["outputs"].items():
            assert f"${{{{ steps.checks.outputs.{name} }}}}" == output

    def test_workflow_outputs_come_from_the_job(self) -> None:
        for name, definition in WORKFLOW_CALL["outputs"].items():
            assert f"${{{{ jobs.check-pr-requirements.outputs.{name} }}}}" == definition["value"]

    @pytest.mark.parametrize(
        "values",
        [
            {"pr-title": "feat: add login #1", "pr-body": "A long enough description that mentions #42"},
            {"pr-author": "bot", "skip-actors": "bot"},
        ],
    )
    def test_every_declared_output_is_written(
        self, action_run: ActionRun, mocker: MockerFixture, values: dict[str, str]
    ) -> None:
        mocker.patch("check_pr_requirements.application.sync_failure_comment")

        action_run(values)

        assert set(WORKFLOW_CALL["outputs"]) == set(action_run.outputs)


@pytest.mark.unit
class TestRuntime:
    """The Python steps run from the pinned checkout of this repository."""

    def test_both_python_steps_are_found(self) -> None:
        assert ["bypass", "checks"] == [step.get("id") for step in PYTHON_STEPS]

    @pytest.mark.parametrize("step", PYTHON_STEPS, ids=lambda step: step["id"])
    def test_python_step_runs_from_the_workflow_checkout(self, step: dict[str, Any]) -> None:
        assert "org-workflows" == step.get("working-directory")

    @pytest.mark.parametrize("step", PYTHON_STEPS, ids=lambda step: step["id"])
    def test_python_step_imports_only_the_workflow_sources(self, step: dict[str, Any]) -> None:
        assert "src" == step["env"]["PYTHONPATH"]

    def test_workflow_checkout_is_pinned_to_the_called_workflow_revision(self) -> None:
        checkout = next(step for step in STEPS if step.get("uses", "").startswith("actions/checkout@"))

        assert "${{ job.workflow_sha }}" == checkout["with"]["ref"]


@pytest.mark.unit
class TestSupplyChain:
    """No shell scripts, pinned actions, and the external release notes action."""

    def test_no_step_runs_a_shell_script(self) -> None:
        for step in STEPS:
            assert ".sh" not in step.get("run", "")

    def test_actions_are_pinned_to_a_full_sha(self) -> None:
        references = [step["uses"] for step in STEPS if "uses" in step]

        unpinned = [
            reference
            for reference in references
            if not reference.startswith(LOCAL_ACTION) and not FULL_SHA.match(reference)
        ]

        assert [] == unpinned

    def test_release_notes_step_still_uses_the_external_action(self) -> None:
        uses = [step.get("uses", "") for step in STEPS]

        assert "AbsaOSS/release-notes-presence-check@8e586b26a5e27f899ee8590a5d988fd4780a3dbf" in uses
