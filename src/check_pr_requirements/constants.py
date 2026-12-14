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

"""Constants shared across the action: defaults, markers, API settings and log formatting."""

LOGGING_PREFIX = "PR Requirements - "
LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

DEFAULT_TITLE_FORMATS = "conventional"
DEFAULT_TITLE_TYPES = "feat,fix,docs,style,refactor,perf,test,build,ci,chore,revert"
DEFAULT_DESCRIPTION_MIN_LENGTH = "20"
DEFAULT_BRANCH_PATTERN = "^(feature|bugfix|hotfix|release|support|chore|docs|ci|dependabot)/[a-zA-Z0-9._/-]+$"
DEFAULT_BRANCH_TICKET_PATTERN = "^[^/]+/[0-9]+-"
DEFAULT_MAX_FILES_CHANGED = "50"
DEFAULT_ALLOWED_TARGET_BRANCHES = "main,master"
DEFAULT_ALLOW_STACKED_PRS = "true"
DEFAULT_RELEASE_NOTES_TAG = "## [Rr]elease [Nn]otes"
DEFAULT_RELEASE_NOTES_SKIP_LABELS = "no RN"
DEFAULT_RELEASE_NOTES_SKIP_PLACEHOLDERS = "TBD"
DEFAULT_ANNOTATIONS = "true"
DEFAULT_COMMENT_ON_FAILURE = "true"

# The POSIX [:space:] class; str.strip() without arguments would also strip Unicode spaces.
POSIX_WHITESPACE = " \t\n\r\f\v"

COMMENT_MARKER = "<!-- check-pr-requirements -->"
STACKS_API_VERSION = "2026-03-10"
GH_TIMEOUT_SECONDS = 60

OUTPUT_DELIMITER_PREFIX = "ghadelimiter_"
STOP_COMMANDS_PREFIX = "check-pr-requirements-"
