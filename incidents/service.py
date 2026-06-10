"""
Incident Service

Manages incidents by grouping and tracking agent outputs.
Now includes JSON file persistence to survive backend restarts.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.config import get_settings
from core.logging import get_logger
from shared_models.incidents import (
    Incident,
    IncidentPriority,
    IncidentReport,
    IncidentSource,
    IncidentStatus,
    IncidentSummary,
    IncidentTimeline,
    MitreReference,
)

logger = get_logger(__name__)

# Persistence file path
_INCIDENTS_FILE: Optional[Path] = None

def _get_incidents_file() -> Path:
    """Get the incidents JSON file path."""
    global _INCIDENTS_FILE
    if _INCIDENTS_FILE is None:
        settings = get_settings()
        _INCIDENTS_FILE = settings.processed_dir / "incidents_data.json"
        _INCIDENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    return _INCIDENTS_FILE


class IncidentService:
    """
    Service for incident management.

    Groups related agent outputs into incidents and manages their lifecycle.
    Uses JSON file persistence to survive backend restarts.
    """

    _incidents: Dict[str, Incident] = {}
    _loaded: bool = False

    def __init__(self):
        self.incidents_created = 0
        # Load incidents from file on first init
        if not IncidentService._loaded:
            self._load_from_file()
            IncidentService._loaded = True

    def _confidence_to_score(self, confidence: Optional[float]) -> int:
        """Convert float confidence to int score (1-10)."""
        if confidence is None:
            return 5
        return max(1, min(10, int(confidence * 10)))

    def _format_evidence(self, profile: Any) -> str:
        """Format the evidence selection for the report."""
        parts = []
        
        # Adding hit count details
        if getattr(profile, "traffic", None):
            parts.append(f"--- Traffic Overview ---")
            parts.append(f"Total Requests (Hit Count): {profile.traffic.request_count}")
            parts.append(f"Peak RPS: {profile.traffic.peak_rps}")
            parts.append("")
            
        # Adding top hits (target endpoints)
        if getattr(profile, "targets", None):
            parts.append("--- Top Hits (Targets) ---")
            for target in profile.targets[:10]:
                parts.append(f"{target.url} - {target.count} hits")
            parts.append("")

        evidence = getattr(profile, "evidence", None)
        if evidence:
            if evidence.signature_samples:
                parts.append("--- Signature Matches (Raw Logs) ---")
                parts.extend(evidence.signature_samples)
            if evidence.top_error_urls:
                parts.append("--- Top Error URLs ---")
                parts.extend(evidence.top_error_urls)
            # if evidence.rare_urls:
            #     parts.append("--- Rare URLs ---")
            #     parts.extend(evidence.rare_urls)
            if evidence.high_entropy_urls:
                parts.append("--- High Entropy URLs ---")
                parts.extend(evidence.high_entropy_urls)
        return "\n".join(parts) if parts else ""

    def _priority_value(self, priority: IncidentPriority) -> int:
        """Get integer value for priority sorting."""
        mapping = {
            IncidentPriority.CRITICAL: 50,
            IncidentPriority.HIGH: 40,
            IncidentPriority.MEDIUM: 30,
            IncidentPriority.LOW: 20,
            IncidentPriority.INFORMATIONAL: 10,
        }
        return mapping.get(priority, 0)

    def _derive_indicator_from_corpus(self, corpus: str) -> str:
        return "Anomaly detected"
        
    def _extract_raw_log(self, incident: Incident) -> Optional[str]:
        return None

    def _derive_suspicious_indicator(self, incident: Incident) -> str:
        return incident.suspicious_indicator or "Anomaly detected"

    def _reload_if_needed(self) -> None:
        """Reload from file to pick up incidents created by other instances."""
        self._load_from_file()

    def _load_from_file(self) -> None:
        """Load incidents from JSON file."""
        incidents_file = _get_incidents_file()
        if incidents_file.exists():
            try:
                data = json.loads(incidents_file.read_text())
                for incident_data in data.get("incidents", []):
                    try:
                        incident = Incident.model_validate(incident_data)
                        IncidentService._incidents[str(incident.incident_id)] = incident
                    except Exception as e:
                        logger.warning(f"Failed to load incident: {e}")
                logger.info(
                    f"Loaded {len(IncidentService._incidents)} incidents from file | file={incidents_file}"
                )
            except Exception as e:
                logger.error(f"Failed to load incidents file: {e}")

    def _save_to_file(self) -> None:
        """Save all incidents to JSON file."""
        incidents_file = _get_incidents_file()
        try:
            data = {
                "incidents": [
                    incident.model_dump(mode='json', by_alias=True)
                    for incident in IncidentService._incidents.values()
                ],
                "saved_at": datetime.utcnow().isoformat(),
            }
            incidents_file.write_text(json.dumps(data, default=str, indent=2))
            logger.debug(f"Saved {len(IncidentService._incidents)} incidents to file")
        except Exception as e:
            logger.error(f"Failed to save incidents file: {e}")

    def create_from_llm_analysis(
        self,
        profile: Any,
        analysis: Any,
        file_id: Optional[str] = None,
    ) -> Optional[Incident]:
        """Create an incident directly from a Llama 3.1 analysis result, merging duplicates."""
        from datetime import datetime
        import uuid
        
        # Do not publish incidents without a source actor (src_ip or user_id)
        # This prevents duplicate/repeated incidents from target profiling
        if not profile.src_ip and not (profile.user_context and profile.user_context.user):
            logger.info("Skipping incident creation: missing both src_ip and user_id")
            return None
        
        category_str = analysis.attack_category or "Unknown"
        
        # Deduplication fingerprint
        primary_category = analysis.attack_category or "Unknown"
        actor_id = profile.src_ip or "Unknown"
        fingerprint_str = f"{actor_id}_{primary_category}_{profile.window_start}"
        incident_uuid = uuid.uuid5(uuid.NAMESPACE_OID, fingerprint_str)
        
        existing = self._incidents.get(str(incident_uuid))
        if existing:
            # Merge!
            if profile.src_ip and profile.src_ip not in existing.actor_ips:
                existing.actor_ips.append(profile.src_ip)
                
            # Add profile type tag
            existing.tags.append(f"Profile: {profile.profile_type}")
            # make unique tags
            existing.tags = list(set(existing.tags))
            
            if file_id:
                try:
                    file_uuid = uuid.UUID(file_id)
                    if file_uuid not in existing.file_ids:
                        existing.file_ids.append(file_uuid)
                except ValueError:
                    pass
                
            self._save_to_file()
            logger.debug(f"Merged duplicate into incident_id={incident_uuid} (type={profile.profile_type})")
            return existing

        # If not existing, create a new one
        severity_map = {
            "critical": IncidentPriority.CRITICAL,
            "high": IncidentPriority.HIGH,
            "medium": IncidentPriority.MEDIUM,
            "low": IncidentPriority.LOW,
            "info": IncidentPriority.INFORMATIONAL,
        }
        priority = severity_map.get(analysis.severity.lower(), IncidentPriority.MEDIUM)
        
        # Build correlation info
        correlation_parts = []
        if profile.src_ip:
            correlation_parts.append(f"IP: {profile.src_ip}")
        if profile.user_context and profile.user_context.user:
            correlation_parts.append(f"User: {profile.user_context.user}")
        correlation_info = " | ".join(correlation_parts) if correlation_parts else None

        title = f"[{category_str.upper()}] Activity from {profile.src_ip or 'Multiple IPs (Target Summary)'}"
        
        description = (
            f"AI Detection: {analysis.threat_intent}\\n"
            f"Category: {category_str}\\n"
            f"Severity: {analysis.severity}\\n"
            f"Confidence: {analysis.confidence}\\n"
            f"MITRE: {', '.join(analysis.mitre_techniques)}\\n"
            f"Reasoning: {analysis.reasoning}"
        )

        file_ids = []
        if file_id:
            try:
                file_ids.append(uuid.UUID(file_id))
            except ValueError:
                pass
                
        incident = Incident(
            incident_id=incident_uuid,
            title=title,
            description=description,
            status=IncidentStatus.NEW,
            priority=priority,
            source=IncidentSource.AI_DETECTION,
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            file_ids=file_ids,
            primary_actor_ip=profile.src_ip,
            actor_ips=[profile.src_ip] if profile.src_ip else [],
            primary_actor_username=profile.user_context.user if profile.user_context else None,
            actor_usernames=[profile.user_context.user] if profile.user_context else [],
            overall_confidence=analysis.confidence,
            detection_tier="AI Analyzed",
            detection_rule=category_str,
            executive_summary=f"[{analysis.severity.upper()}] {analysis.threat_intent}",
            recommended_actions=analysis.recommended_actions,
            raw_log=self._format_evidence(profile),
            source_ip=profile.src_ip,
            source_username=profile.user_context.user if profile.user_context else None,
            destination_ip=None,
            suspicious=(analysis.severity.lower() not in ["info", "low"]),
            suspicious_indicator=category_str,
            attack_name=category_str,
            brief_description=analysis.threat_intent,
            recommended_action=analysis.recommended_actions[0] if analysis.recommended_actions else f"Investigate {category_str}",
            confidence_score=self._confidence_to_score(analysis.confidence),
            correlation_info=correlation_info,
            mitre_tactic=None,
            mitre_technique=", ".join(analysis.mitre_techniques) if analysis.mitre_techniques else None,
            tags=[f"Profile: {profile.profile_type}", f"Severity: {analysis.severity}"],
            timeline=[
                IncidentTimeline(
                    timestamp=datetime.utcnow(),
                    event_type="detection",
                    description=f"AI identified: {category_str}",
                ),
            ],
        )

        self._incidents[str(incident.incident_id)] = incident
        self.incidents_created += 1
        self._save_to_file()

        logger.info(
            f"AI incident created | incident_id={incident.incident_id}, categories={category_str}, priority={priority.value}"
        )
        return incident

    async def group_incidents_for_campaigns(self, incidents: List[Incident], campaign_agent: Any, rollup_result: Any = None) -> None:
        """Group incidents by shared IOCs and use CampaignAgent to create campaigns."""
        if not incidents:
            return

        # Simple clustering: Group by exact User Agent and common signature matches
        # A more advanced version would use graph clustering, but this handles the MVP requirement.
        clusters = defaultdict(list)
        for inc in incidents:
            # Cluster by attack type + broad IP subnet (/16) to avoid merging
            # globally unrelated incidents that share only a category name.
            ip = inc.source_ip or ""
            subnet = ".".join(ip.split(".")[:2]) if ip else "unknown"
            key = f"{inc.attack_name or 'Unknown'}::{subnet}"
            clusters[key].append(inc)

        for cluster_name, cluster_incs in clusters.items():
            if len(cluster_incs) < 2:
                continue # Only campaigns with >1 incident
                
            cluster_ips = {inc.source_ip for inc in cluster_incs if inc.source_ip}
            
            # Find historical context from Parquet rollups if any
            historical_context = []
            if rollup_result and rollup_result.actor_profiles:
                for profile in rollup_result.actor_profiles:
                    if profile.primary_ip in cluster_ips or any(ip in cluster_ips for ip in profile.all_ips):
                        historical_context.append({
                            "ip": profile.primary_ip or (profile.all_ips[0] if profile.all_ips else None),
                            "days_active": profile.active_days,
                            "historical_total_events": profile.total_events,
                            "unique_targets_scanned": profile.target_count,
                            "first_seen": str(profile.first_seen)
                        })

            payload = {
                "cluster_incidents": [],
                "historical_rollup_context": historical_context
            }

            for inc in cluster_incs:
                payload["cluster_incidents"].append({
                    "incident_id": str(inc.incident_id),
                    "title": inc.title,
                    "description": inc.description,
                    "source_ip": inc.source_ip,
                    "attack_name": inc.attack_name
                })
                
            try:
                # Use the Campaign Agent
                from uuid import uuid4
                result = await campaign_agent.analyze(payload, chunk_id=uuid4())
                if result and result.confidence > 0.5:
                    from uuid import uuid4
                    campaign_id = uuid4()
                    for inc in cluster_incs:
                        inc.campaign_id = campaign_id
                        inc.tags.append(f"Campaign: {result.campaign_name}")
                        inc.notes.append(f"Campaign Actor: {result.actor_profile}\\nObjectives: {result.objectives}")
                    self._save_to_file()
                    logger.info(f"Identified Campaign: {result.campaign_name} with {len(cluster_incs)} incidents.")
            except Exception as e:
                logger.error(f"Failed to analyze campaign: {e}")

    def get_incident(self, incident_id: str) -> Incident | None:
        """Get an incident by ID."""
        self._reload_if_needed()
        incident = self._incidents.get(incident_id)
        if not incident:
            return None
        return incident

    def list_incidents(
        self,
        status: Optional[IncidentStatus] = None,
        priority: Optional[IncidentPriority] = None,
        limit: int = 100,
    ) -> List[IncidentSummary]:
        """List incidents with optional filters."""
        self._reload_if_needed()
        incidents = list(self._incidents.values())

        if status:
            incidents = [i for i in incidents if i.status == status]
        if priority:
            incidents = [i for i in incidents if i.priority == priority]

        def _to_naive_utc(dt: datetime) -> datetime:
            if dt is None:
                return datetime(2000, 1, 1)
            if dt.tzinfo is not None:
                return dt.replace(tzinfo=None)
            return dt

        incidents.sort(
            key=lambda i: (-self._priority_value(i.priority), _to_naive_utc(i.first_seen)),
            reverse=True,
        )

        summaries = []
        for incident in incidents[:limit]:
            raw_log = incident.raw_log or self._extract_raw_log(incident)
            suspicious_indicator = incident.suspicious_indicator or self._derive_suspicious_indicator(incident)
            confidence_score = incident.confidence_score or self._confidence_to_score(incident.overall_confidence)
            mitre_technique = incident.mitre_technique or (
                incident.mitre_techniques[0].technique_id
                if incident.mitre_techniques
                else None
            )
            summaries.append(IncidentSummary(
                incident_id=incident.incident_id,
                title=incident.title,
                status=incident.status,
                priority=incident.priority,
                first_seen=incident.first_seen,
                last_seen=incident.last_seen,
                chunk_count=len(incident.chunk_ids),
                confidence=incident.overall_confidence,
                primary_tactic=incident.primary_tactic,
                file_ids=incident.file_ids,
                raw_log=raw_log,
                source_ip=incident.source_ip or incident.primary_actor_ip,
                destination_ip=incident.destination_ip or (incident.affected_hosts[0] if incident.affected_hosts else None),
                suspicious=incident.suspicious if incident.suspicious is not None else incident.priority != IncidentPriority.INFORMATIONAL,
                suspicious_indicator=suspicious_indicator,
                attack_name=incident.attack_name or incident.detection_rule or incident.title,
                brief_description=incident.brief_description or incident.executive_summary or incident.description[:220],
                recommended_action=incident.recommended_action or (incident.recommended_actions[0] if incident.recommended_actions else "Investigate context and validate indicators."),
                confidence_score=confidence_score,
                mitre_tactic=incident.mitre_tactic or incident.primary_tactic,
                mitre_technique=mitre_technique,
            ))

        return summaries
