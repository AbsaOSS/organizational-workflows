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

"""Error types and the error families the action recovers from."""


class ConfigError(Exception):
    """The workflow configuration of the action is invalid; the message names the offending input."""


# Errors turned into a reported failure instead of a crash, at the boundaries that isolate one check,
# the PR comment and the whole run. Concrete families rather than Exception, so a KeyboardInterrupt
# or SystemExit still ends the process.
RECOVERABLE_ERRORS: tuple[type[Exception], ...] = (
    ArithmeticError,
    AssertionError,
    AttributeError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
)
