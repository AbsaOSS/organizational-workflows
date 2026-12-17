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

"""Pure Adaptive Card rendering for Microsoft Teams security notifications."""

from collections.abc import Callable
from typing import Any

from security.constants import (
    SEVERITY_EMOJI,
    TEAMS_ISSUE_CAP_PER_STATE,
)
from security.issues.models import SEVERITY_ORDER, IssueChange
from security.notifications.links import NotificationLinks


# Returns the link of an issue, or an empty string when the repo or the issue number is missing.
IssueUrl = Callable[[str, int], str]

# Highest first, matching how humans triage.
_SEVERITY_DISPLAY_ORDER = sorted(SEVERITY_ORDER, key=lambda severity: SEVERITY_ORDER[severity], reverse=True)

# Maps the internal issue state onto its card section heading.
_STATE_SECTIONS: tuple[tuple[str, str], ...] = (
    ("new", "Opened"),
    ("reopen", "Reopened"),
    ("closed", "Solved"),
)

_LIST_SEPARATOR = "\r"


def _severity_emoji(severity: str) -> str:
    """Return the colored dot for *severity*, falling back to the unknown marker."""
    return SEVERITY_EMOJI.get((severity or "").strip().lower(), SEVERITY_EMOJI["unknown"])


def _text_block(text: str, **overrides: object) -> dict[str, Any]:
    """Build a wrapping ``TextBlock``, the only text primitive Teams renders reliably."""
    block: dict[str, Any] = {"type": "TextBlock", "text": text, "wrap": True}
    block.update(overrides)
    return block


def _issue_row(item: IssueChange, issue_url: IssueUrl) -> str:
    """Render a single issue as one plain line (no list bullet).

    Issues created during a dry run have no number yet, so they are marked as pending
    rather than rendered as a broken link.
    """
    url = issue_url(item.repo, item.issue_number)
    reference = f"[#{item.issue_number}]({url})" if url else "(pending)"
    descriptor = (item.rule_id or "").strip()
    row = f"{_severity_emoji(item.severity)} **{item.severity.capitalize()}:** {reference}"
    return f"{row} ({descriptor})" if descriptor else row


def _header(repo: str) -> dict[str, Any]:
    """Build the colored, edge-to-edge card header naming the repository."""
    return {
        "type": "Container",
        "style": "attention",
        "bleed": True,
        "items": [
            _text_block("AquaSec Security Scan", weight="Bolder", size="Large", color="dark"),
            _text_block(repo or "unknown repository", isSubtle=True, spacing="None", color="dark"),
        ],
    }


def _stat_column(label: str, value: int, rows: list[str] | None = None, hidden: int = 0) -> dict[str, Any]:
    r"""Build one centered, full-width stat column.

    The count and label precede its optional issue list (a `\r`-joined bullet list and overflow note).
    """
    items: list[dict[str, Any]] = [
        _text_block(str(value), size="ExtraLarge", weight="Bolder", horizontalAlignment="Center"),
        _text_block(label, isSubtle=True, spacing="None", horizontalAlignment="Center"),
    ]
    if rows:
        items.append(_text_block(_LIST_SEPARATOR.join(rows), spacing="Small"))
    if hidden > 0:
        items.append(_text_block(f"_...and {hidden} more_", isSubtle=True, spacing="Small"))
    return {
        "type": "Column",
        "width": "stretch",
        "items": items,
    }


def _run_summary(issue_changes: list[IssueChange], *, cap: int, issue_url: IssueUrl) -> list[dict[str, Any]]:
    """Build the "Vulnerabilities this run" heading plus one column per state.

    Each column shows that state's count, then -- space permitting -- its own bullet list of
    issues (highest severity first), each independently capped at *cap* (so up to ``3 * cap``
    rows total across the three columns), with its own "...and N more" note when truncated. A
    non-positive cap keeps every count visible but shows no rows.
    """
    counts = {state: 0 for state, _ in _STATE_SECTIONS}
    by_state: dict[str, list[IssueChange]] = {state: [] for state, _ in _STATE_SECTIONS}
    for item in issue_changes:
        if item.state in counts:
            counts[item.state] += 1
            by_state[item.state].append(item)

    for items in by_state.values():
        items.sort(key=lambda item: SEVERITY_ORDER.get((item.severity or "").strip().lower(), 0), reverse=True)

    columns = []
    for state, label in _STATE_SECTIONS:
        items = by_state[state]
        visible = items[: max(cap, 0)]
        rows = [_issue_row(item, issue_url) for item in visible]
        hidden = len(items) - len(visible)
        columns.append(_stat_column(label, counts[state], rows, hidden))

    return [
        _text_block(
            "Vulnerabilities This Run", weight="Bolder", size="Medium", spacing="Medium", horizontalAlignment="Center"
        ),
        {
            "type": "ColumnSet",
            "spacing": "Small",
            "columns": columns,
        },
    ]


def _posture_severities(min_severity: str) -> list[str]:
    """Return the severities worth reporting, mirroring issue-creation filtering."""
    threshold = SEVERITY_ORDER.get(min_severity, SEVERITY_ORDER["low"])
    return [
        severity
        for severity in _SEVERITY_DISPLAY_ORDER
        if severity != "unknown" and SEVERITY_ORDER[severity] >= threshold
    ]


def _posture_heading_text(min_severity: str) -> str:
    """Return the posture section's heading, qualified by threshold unless it's a no-op."""
    heading = "Repository Vulnerabilities"
    if min_severity != "low":
        heading += f" (severity >= {min_severity})"
    return heading


def _posture_section(posture: dict[str, int], min_severity: str) -> list[dict[str, Any]]:
    """Build the footer summarizing currently-open child issues by severity.

    This is secondary, at-a-glance context rather than the main content of the run, so it
    mirrors ``_run_summary``'s stat-column layout: one column per qualifying severity,
    with the count on top and the severity name below.

    Zero counts are kept so a clean severity reads as explicitly clear rather than missing.
    """
    severities = _posture_severities(min_severity)
    if not severities:
        return []

    return [
        _text_block(
            _posture_heading_text(min_severity),
            weight="Bolder",
            size="Medium",
            spacing="ExtraLarge",
            horizontalAlignment="Center",
        ),
        {
            "type": "ColumnSet",
            "spacing": "Small",
            "columns": [_stat_column(severity.capitalize(), posture.get(severity, 0)) for severity in severities],
        },
    ]


def _actions(links: NotificationLinks) -> list[dict[str, Any]]:
    """Build the card's footer buttons as one centered, side-by-side row.

    A single ``ActionSet`` keeps the buttons next to each other at their natural width (unlike
    the top-level card ``actions`` array, whose stretch/orientation is host-controlled, not
    card-controlled); only the row as a whole is centered via ``horizontalAlignment``.
    """
    candidates = (
        ("View workflow run", links.run_url),
        ("Repository issues", links.open_items_url),
        ("AquaSec console", links.aqua_url),
    )
    buttons = [{"type": "Action.OpenUrl", "title": title, "url": url} for title, url in candidates if url]
    if not buttons:
        return []

    return [{"type": "ActionSet", "horizontalAlignment": "Center", "spacing": "Medium", "actions": buttons}]


def build_security_card(
    *,
    links: NotificationLinks,
    issue_changes: list[IssueChange],
    posture: dict[str, int],
    min_severity: str,
    issue_cap: int = TEAMS_ISSUE_CAP_PER_STATE,
    issue_url: IssueUrl,
) -> dict[str, Any]:
    """Render a completed sync run as a Teams Adaptive Card.

    Args:
        links: Repository and workflow-run links for the card header and buttons.
        issue_changes: Child issues opened, reopened or closed during the run.
        posture: Count of currently-open child issues per severity.
        min_severity: Configured issue-creation threshold, used to scope the footer.
        issue_cap: Maximum number of issues listed individually per state (Opened/Reopened/
            Solved), applied independently to each.
        issue_url: Returns the link of an issue, or an empty string when the repo or the issue number is missing.

    Returns:
        The Adaptive Card object, ready to be wrapped in a Teams message payload.
    """
    body: list[dict[str, Any]] = [_header(links.repo)]
    body += _run_summary(issue_changes, cap=issue_cap, issue_url=issue_url)
    body += _posture_section(posture, min_severity)
    body += _actions(links)

    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.5",
        "msteams": {"width": "Full"},
        "body": body,
    }

    return card


def build_message_payload(card: dict[str, Any]) -> dict[str, Any]:
    """Wrap an Adaptive Card in the Teams incoming-webhook message envelope."""
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }
