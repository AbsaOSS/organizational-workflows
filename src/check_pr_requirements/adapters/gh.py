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

"""The gh CLI, resolved to a trusted absolute path and run without raising."""

import logging
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from check_pr_requirements.constants import GH_TIMEOUT_SECONDS, LOGGING_PREFIX


logger = logging.getLogger(__name__)

COMMAND_NOT_FOUND = 127
COMMAND_NOT_EXECUTABLE = 126
COMMAND_TIMED_OUT = 124

# Only a real executable on Windows: a .bat or .cmd would be run through cmd.exe, which parses arguments.
_EXECUTABLE_NAMES = ("gh.exe",) if sys.platform == "win32" else ("gh",)


class GhRunner(Protocol):
    """Something that runs gh with arguments and returns the finished process."""

    def run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        """Run gh; failures are reported through the return code, never raised."""


def _is_within(path: Path, roots: Sequence[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def find_gh(environ: Mapping[str, str], working_directory: Path) -> str | None:
    """The absolute path of gh on PATH, ignoring locations a pull request could control.

    Relative and empty PATH entries are skipped, as are entries inside the working directory or the
    checked-out workspace (GITHUB_WORKSPACE). Windows would otherwise search the working directory first.
    """
    untrusted = [working_directory.resolve()]
    if workspace := environ.get("GITHUB_WORKSPACE"):
        untrusted.append(Path(workspace).resolve())
    for entry in environ.get("PATH", "").split(os.pathsep):
        if not entry or not Path(entry).is_absolute():
            continue
        directory = Path(entry).resolve()
        if _is_within(directory, untrusted):
            continue
        for name in _EXECUTABLE_NAMES:
            candidate = directory / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


@dataclass(frozen=True)
class GhCli:
    """Runs gh by absolute path; `executable` is None when no trusted gh was found."""

    executable: str | None

    @classmethod
    def discover(cls, environ: Mapping[str, str], working_directory: Path) -> GhCli:
        """The gh CLI found on the trusted part of PATH."""
        executable = find_gh(environ, working_directory)
        if executable is None:
            logger.debug("%sgh not found on a trusted PATH entry", LOGGING_PREFIX)
        return cls(executable)

    def run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        """Run gh; a missing binary, a start failure or a timeout becomes a non-zero return code."""
        if self.executable is None:
            return subprocess.CompletedProcess(["gh", *args], COMMAND_NOT_FOUND, "", "gh not found")
        command = [self.executable, *args]
        try:
            return subprocess.run(
                command,
                check=False,
                capture_output=True,
                input=input_text,
                text=True,
                encoding="utf-8",
                timeout=GH_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            logger.debug("%sgh timed out after %ss", LOGGING_PREFIX, GH_TIMEOUT_SECONDS)
            return subprocess.CompletedProcess(command, COMMAND_TIMED_OUT, "", f"timed out after {GH_TIMEOUT_SECONDS}s")
        except OSError as error:
            logger.debug("%sgh could not start (%s)", LOGGING_PREFIX, type(error).__name__)
            return subprocess.CompletedProcess(command, COMMAND_NOT_EXECUTABLE, "", "gh could not start")
