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

"""Workflow command text: escaping, annotations and GITHUB_OUTPUT entries."""

import uuid
from collections.abc import Mapping

from check_pr_requirements.constants import OUTPUT_DELIMITER_PREFIX
from check_pr_requirements.models import RunReport


def escape_data(value: str) -> str:
    """Escape a workflow command message so it cannot end the command or start a new one."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value: str) -> str:
    """Escape a workflow command property value."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def annotation_lines(report: RunReport) -> list[str]:
    """An ::error per blocking row and a ::warning per warning row."""
    lines = []
    for result in report.results:
        if result.is_blocking:
            command = "error"
        elif result.is_warning:
            command = "warning"
        else:
            continue
        lines.append(f"::{command} title={escape_property(result.name)}::{escape_data(result.message)}")
    return lines


def _delimiter_for(value: str) -> str:
    delimiter = f"{OUTPUT_DELIMITER_PREFIX}{uuid.uuid4()}"
    while delimiter in value:
        delimiter = f"{OUTPUT_DELIMITER_PREFIX}{uuid.uuid4()}"
    return delimiter


def format_outputs(outputs: Mapping[str, str]) -> str:
    """Multiline-safe `name<<DELIMITER` entries, one per output."""
    entries = []
    for name, value in outputs.items():
        delimiter = _delimiter_for(value)
        entries.append(f"{name}<<{delimiter}\n{value}\n{delimiter}\n")
    return "".join(entries)
