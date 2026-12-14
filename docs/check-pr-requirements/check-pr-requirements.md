# Check PR Requirements

Reusable workflow that validates pull request properties against configurable requirements: title format, description, issue reference, release notes, branch name, PR size, labels and target branch. Failures are reported as annotations, a job summary and a single PR comment that is removed once the checks pass.

The pull request data is read from the `pull_request` event of the calling workflow, so only the check settings are passed as inputs. All inputs are optional; see [check-pr-requirements.yml](../../.github/workflows/check-pr-requirements.yml) for the full list with defaults.

## Usage

```yaml
name: Check PR Requirements

on:
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled, unlabeled]

permissions:
  contents: read
  pull-requests: write

jobs:
  check-pr:
    uses: AbsaOSS/organizational-workflows/.github/workflows/check-pr-requirements.yml@master
    with:
      check-release-notes: true
      check-branch-name: true
      check-pr-size: true
      allowed-target-branches: "master,support/*"
      skip-actors: "dependabot[bot]"
```

## Outputs

`result`, `pass-count`, `fail-count`, `warn-count`, `total-count`, `failed-checks`, `summary`, `skipped` and `skip-reason`.

## Notes

- `title-pattern`, `branch-pattern` and `branch-ticket-pattern` are Python regular expressions; POSIX bracket classes such as `[[:alnum:]]` are rejected, use `[a-zA-Z0-9]`.
- List inputs split on commas and line breaks. Globs in `allowed-target-branches` follow Python `fnmatch`.
- The workflow runs the Python package in `src/check_pr_requirements` from a checkout of this repository at the called workflow revision.
