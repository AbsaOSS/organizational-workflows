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

"""Parse AquaSec Night Scan JSON output into Alert dataclasses."""

import logging
import re
from typing import Any

from security.alerts.models import Alert, AlertDetails, AlertMetadata, LoadedAlerts, RuleDetails
from security.constants import DEFAULT_SCM_REF, LOGGING_PREFIX, SEVERITY_MAP


logger = logging.getLogger(__name__)

_COMMIT_BLOB_RE = re.compile(r"(/blob/)[0-9a-fA-F]{7,40}(/)")


def _stabilize_scm_url(url: str, branch: str) -> str:
    """Rewrite a commit-SHA-pinned ``/blob/<sha>/`` segment to a stable branch ref.

    AquaSec pins ``scm_file`` to the scanned HEAD commit, so the URL changes on
    every push even when the finding itself is unchanged.
    """
    if not url:
        return ""
    ref = branch.strip() or DEFAULT_SCM_REF
    return _COMMIT_BLOB_RE.sub(lambda m: f"{m.group(1)}{ref}{m.group(2)}", url)


def _map_severity(numeric_severity: int) -> str:
    """Map numeric AquaSec severity to lowercase string."""
    return SEVERITY_MAP.get(numeric_severity, "unknown")


def _format_bullet_list(items: list[str] | None) -> str:
    """Format a list of strings as a Markdown bullet list."""
    if not items:
        return ""
    return "\n".join(f"- {item}" for item in items)


def _parse_item(item: dict[str, Any], repo: str) -> Alert:
    """Map a single AquaSec JSON item to an Alert dataclass."""
    extra = item.get("extraData") or {}
    severity_str = _map_severity(item.get("severity", 0))
    references_raw = extra.get("references")
    references_list = references_raw if isinstance(references_raw, list) else []

    metadata = AlertMetadata(
        alert_number=0,
        state="open",
        created_at=item.get("first_seen", ""),
        updated_at=item.get("scan_date", ""),
        url="",
        alert_url="",
        rule_id=item.get("avd_id", ""),
        rule_name=item.get("category", ""),
        rule_description=item.get("title", ""),
        severity=severity_str,
        confidence="",
        tags=[],
        help_uri=references_list[0] if references_list else "",
        tool="AquaSec",
        tool_version="",
        ref="",
        commit_sha="",
        instance_url=None,
        classifications=[],
        file=item.get("target_file", ""),
        start_line=item.get("target_start_line") or None,
        end_line=item.get("target_end_line") or None,
    )

    alert_details = AlertDetails(
        alert_hash=item.get("result_hash", ""),
        identity_key=(item.get("fingerprint") or "").strip() or item.get("result_hash", ""),
        artifact=item.get("target_file", ""),
        type=item.get("category", ""),
        vulnerability=item.get("avd_id", ""),
        severity=severity_str.upper(),
        repository=item.get("repository_full_name", ""),
        reachable=str(item.get("reachable", False)),
        scan_date=item.get("scan_date", ""),
        first_seen=item.get("first_seen", ""),
        scm_file=_stabilize_scm_url(item.get("scm_file", ""), item.get("branch", "")),
        installed_version=item.get("installed_version", ""),
        start_line=str(item.get("target_start_line", "") or ""),
        end_line=str(item.get("target_end_line", "") or ""),
        message=item.get("message", ""),
    )

    owasp_list = extra.get("owasp")

    rule_details = RuleDetails(
        type=item.get("category", ""),
        severity=severity_str.upper(),
        cwe=extra.get("cwe", ""),
        fixed_version=item.get("fixed_version", ""),
        published_date=item.get("published_date", ""),
        package_name=item.get("package_name", ""),
        category=extra.get("category", ""),
        impact=extra.get("impact", ""),
        confidence=extra.get("confidence", ""),
        likelihood=extra.get("likelihood", ""),
        remediation=extra.get("remediation", ""),
        owasp=_format_bullet_list(owasp_list) if isinstance(owasp_list, list) else str(owasp_list or ""),
        references=(
            _format_bullet_list(references_list) if isinstance(references_list, list) else str(references_list or "")
        ),
    )

    return Alert(metadata=metadata, alert_details=alert_details, rule_details=rule_details, repo=repo)


class AquaSecParser:
    """Parses AquaSec scan results into typed Alert objects."""

    def __init__(self, repo: str) -> None:
        self.repo = repo

    def parse(self, data: dict[str, Any]) -> LoadedAlerts:
        """Parse AquaSec scan response dict and return LoadedAlerts.

        Args:
            data: AquaSec API response dict with 'total' and 'data' keys.

        Returns:
            LoadedAlerts with all parsed alerts indexed by position.
        """
        items = data.get("data", [])
        logger.info("%sLoaded %d findings from AquaSec response", LOGGING_PREFIX, len(items))

        unique_alerts: list[Alert] = []
        by_identifier: dict[tuple[str, str], list[Alert]] = {}
        for item in items:
            alert = _parse_item(item, self.repo)
            identifiers = [
                (name, value)
                for name, value in (
                    ("Finding Identity", alert.alert_details.identity_key),
                    ("Result Hash", alert.alert_details.alert_hash),
                )
                if value
            ]
            known_alerts = [known for identifier in identifiers for known in by_identifier.get(identifier, [])]
            if any(known == alert for known in known_alerts):
                continue
            if known_alerts:
                logger.debug(
                    "%sAquaSec response rows share %s (Category %s, Rule %s) but differ in %s; "
                    "keeping separate Alerts; Child Issue ownership will be checked during matching",
                    LOGGING_PREFIX,
                    ", ".join(f"{name} {value}" for name, value in identifiers),
                    alert.metadata.rule_name,
                    alert.metadata.rule_id,
                    ", ".join(known_alerts[0].differing_fields([*known_alerts[1:], alert])),
                )
            unique_alerts.append(alert)
            for identifier in identifiers:
                by_identifier.setdefault(identifier, []).append(alert)

        open_by_number: dict[int, Alert] = {}
        for idx, alert in enumerate(unique_alerts, start=1):
            alert.metadata.alert_number = idx
            open_by_number[idx] = alert

        logger.info("%sParsed %d alerts for repo %s", LOGGING_PREFIX, len(open_by_number), self.repo)
        return LoadedAlerts(repo_full=self.repo, open_by_number=open_by_number)
