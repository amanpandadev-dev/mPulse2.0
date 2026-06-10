"""
Report Writer

Generates human-readable Markdown threat analysis reports with:
- Executive summary
- Incidents grouped by source IP
- False-positive confidence indicators
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from core.config import get_settings
from core.logging import get_logger
from shared_models.incidents import Incident

logger = get_logger(__name__)

REPORTS_DIR = Path(get_settings().base_dir) / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

class ReportWriter:
    """Writes human-readable threat analysis reports to the reports/ folder."""

    def __init__(self, reports_dir: Optional[Path] = None):
        self.reports_dir = reports_dir or REPORTS_DIR
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def _severity_emoji(self, severity: str) -> str:
        return {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🟢",
            "info": "⚪",
        }.get(severity.lower(), "⚪")

    def _risk_label(self, severity: str, confidence: float) -> str:
        sev = severity.lower()
        if sev in ("critical", "high") and confidence < 0.70:
            return "⚠️ Review Recommended — high severity but lower confidence; verify before blocking"
        if sev in ("critical", "high") and confidence >= 0.85:
            return "✅ High Fidelity — strong confidence, action advised"
        if sev == "medium" and confidence < 0.65:
            return "🔍 Low Signal — possible false positive, correlate with other indicators"
        return "ℹ️ Standard — investigate in normal SOC workflow"

    def generate_report(
        self,
        *,
        file_id: str,
        filename: str,
        events_parsed: int,
        events_normalized: int,
        incidents: List[Incident],
    ) -> Path:
        """Generate and save a complete analysis report. Returns the file path."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_name = Path(filename).stem.replace(" ", "_")
        report_name = f"{ts}_{file_id}_{safe_name}_report.md"
        report_path = self.reports_dir / report_name

        lines: List[str] = []
        _a = lines.append

        _a("# 🛡️ Threat Analysis Report")
        _a("")
        _a("| Field | Value |")
        _a("|-------|-------|")
        _a(f"| **File** | `{filename}` |")
        _a(f"| **File ID** | `{file_id}` |")
        _a(f"| **Generated** | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} |")
        _a(f"| **Events Parsed** | {events_parsed:,} |")
        _a(f"| **Events Normalized** | {events_normalized:,} |")
        _a("")

        critical_count = sum(1 for i in incidents if i.priority.value == "critical")
        high_count = sum(1 for i in incidents if i.priority.value == "high")
        inc_ips = set()
        for inc in incidents:
            if getattr(inc, "primary_actor_ip", None):
                inc_ips.add(getattr(inc, "primary_actor_ip"))
            inc_ips.update(getattr(inc, "actor_ips", []) or [])

        _a("## 📊 Executive Summary")
        _a("")
        if critical_count > 0:
            _a(f"> ⚠️ **CRITICAL**: {critical_count} critical-severity incidents detected. Immediate action required.")
        elif high_count > 0:
            _a(f"> ⚡ **HIGH ALERT**: {high_count} high-severity incidents detected. Investigation recommended.")
        else:
            _a("> ✅ No critical or high-severity incidents detected in this batch.")
        _a("")
        _a("| Metric | Count |")
        _a("|--------|-------|")
        _a(f"| Total Incidents Created | **{len(incidents)}** |")
        _a(f"| Unique IPs Represented in Incidents | **{len(inc_ips)}** |")
        _a("")

        _a("---")
        _a("## 🚨 Detected Incidents")
        _a("")

        if not incidents:
            _a("No incidents detected.")
        else:
            # Sort by severity
            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            sorted_incidents = sorted(incidents, key=lambda i: sev_order.get(i.priority.value, 99))

            for idx, incident in enumerate(sorted_incidents, 1):
                sev_e = self._severity_emoji(incident.priority.value)
                conf = incident.overall_confidence or 0.0

                _a(f"### {sev_e} {idx}. {incident.title}")
                _a("")
                _a("| Property | Detail |")
                _a("|----------|--------|")
                _a(f"| **Priority** | {incident.priority.value.upper()} |")
                _a(f"| **Confidence** | {conf:.0%} |")
                _a(f"| **FP Risk Assessment** | {self._risk_label(incident.priority.value, conf)} |")
                _a(f"| **Category** | {incident.attack_name} |")
                _a(f"| **Source IP** | {incident.source_ip} |")
                
                if incident.source_username:
                    _a(f"| **User ID** | {incident.source_username} |")

                if incident.first_seen:
                    _a(f"| **First Seen** | {incident.first_seen} |")

                if incident.last_seen:
                    _a(f"| **Last Seen** | {incident.last_seen} |")

                if incident.mitre_technique:
                    _a(f"| **MITRE Mapping** | {incident.mitre_technique} |")

                if incident.campaign_id:
                    _a(f"| **Campaign ID** | `{incident.campaign_id}` |")

                _a("")
                _a(f"**Description:** {incident.description}")
                _a("")

                if incident.tags:
                    _a(f"**Tags:** {', '.join(incident.tags)}")
                    _a("")

                if incident.notes:
                    _a("**Campaign Context & Notes:**")
                    for note in incident.notes:
                        _a(f"- {note}")
                    _a("")

                if incident.raw_log:
                    _a("**Evidence & Raw Logs:**")
                    _a("```text")
                    _a(str(incident.raw_log)[:2000])
                    _a("```")
                    _a("")

                _a(f"**Recommendation:** {incident.recommended_action}")
                _a("")
                _a("---")
                _a("")

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        # Generate JSON Report
        json_report_name = f"{ts}_{file_id}_{safe_name}_incidents.json"
        json_report_path = self.reports_dir / json_report_name
        
        # Serialize the incidents using pydantic model_dump
        json_data = {
            "MI_ID": "GenAI_SOC",
            "file_id": file_id,
            "filename": filename,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "incident_count": len(incidents),
            "emp_id": None,
            "incidents": [
                json.loads(incident.model_dump_json(exclude_none=False)) 
                for incident in incidents
            ]
        }
        
        with open(json_report_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2)

        return report_path
