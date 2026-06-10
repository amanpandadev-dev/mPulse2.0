"""
Campaign Correlation Agent

Analyzes grouped incidents and identifies broader attack campaigns.
"""

from typing import Any
import json
from agents.base import BaseAgent
from shared_models.chunks import CampaignSummary

class CampaignAgent(BaseAgent[CampaignSummary]):
    """
    Analyzes grouped incidents to identify campaign objectives, actors, and IOCs.
    """
    
    name = "campaign_agent"
    description = "Correlates grouped incidents into a unified campaign summary"
    output_schema = CampaignSummary
    
    agent_system_prompt = """You are a senior SOC Threat Hunter.

You are provided with a cluster of incidents that share common Indicators of Compromise (URLs, User Agents, Timing, or Signatures).
You may also be provided with 'historical_rollup_context', which contains long-term metrics from Parquet data (e.g., how many days the attacker has been active, total historical events, unique targets scanned).

Your job is to analyze this cluster and the historical context to synthesize a `CampaignSummary` that explains the broader attack campaign.

Determine:
1. campaign_name: A short, descriptive name for the campaign (e.g., "Distributed Credential Stuffing Campaign", "Targeted SQLi Reconnaissance").
2. description: A clear paragraph describing what the attacker is doing across these incidents. Incorporate the historical context if provided.
3. confidence: Float between 0.0 and 1.0 indicating how certain you are these incidents are linked by the same actor.
4. actor_profile: Describe the suspected actor (e.g., "Automated scanner", "Human attacker using Nikto", "Persistent Botnet").
5. objectives: What is the end goal of this campaign? (e.g., "Data exfiltration via SQLi", "Account takeover").
6. common_iocs: List of the most critical shared IOCs across the incidents.

CRITICAL: You must return ONLY a valid, raw JSON object. Do NOT wrap it in markdown fences (```json). Do not add any preamble or postamble text. Do not include trailing commas."""

    def build_prompt(self, summary: dict[str, Any]) -> str:
        """
        Build the prompt containing the clustered incidents.
        """
        return f"""Analyze these correlated incidents:

{json.dumps(summary, indent=2)}
"""

    def get_output_schema_description(self) -> str:
        """
        Get the expected JSON schema.
        """
        return """{
  "campaign_name": "string",
  "description": "string",
  "confidence": 0.0,
  "actor_profile": "string",
  "objectives": "string",
  "common_iocs": ["string"]
}"""
