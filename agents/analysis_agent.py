"""
Single LLM Analysis Agent

Replaces the multi-agent ensemble with a single call to Llama 3.1.
"""

from typing import Any, List
import json
import time
from agents.base import BaseAgent
from shared_models.chunks import BatchLLMAnalysisResult
from core.exceptions import AgentError

class AnalysisAgent(BaseAgent[BatchLLMAnalysisResult]):
    """
    Analyzes a batch of Evidence Profiles using Llama 3.1 to determine intent,
    attack category, severity, confidence, MITRE mapping, and FP likelihood.
    """
    
    name = "analysis_agent"
    description = "Single LLM analysis agent for batched evidence profiles"
    output_schema = BatchLLMAnalysisResult
    
    agent_system_prompt = """You are an Expert Web Security Detection Analyst.

You receive aggregated evidence profiles derived from Apache web server logs.

You receive:
- Traffic statistics
- URL statistics
- Status distributions
- Signature evidence (with HIGH/LOW confidence tiers)
- Decoded URLs
- Baseline deviations
- User context
- Login context
- Rare URL indicators
- Entropy indicators

Never classify using a single feature.

Always correlate:
- Request volume
- Request multipliers
- Peak RPS
- URL concentration
- URL diversity
- Status distribution
- Signature evidence
- Decoded URLs (evidence.decoded_signature_urls)
- Baseline anomalies (baseline_context multipliers)
- Login behavior
- Rare URLs
- Entropy indicators

STATUS CODE GUIDANCE

200 = Successful processing
302 = Redirection (often normal, can indicate login flows or proxying)
401 = Authentication failure
403 = Access denied
404 = Invalid path / reconnaissance indicator
500 = Server failure / attack impact indicator

Status codes alone must never determine attack type.

SIGNATURE VALIDATION RULES

A signature match alone does NOT prove an attack.

The profile includes signatures.high_confidence_hits and signatures.low_confidence_hits.
HIGH confidence = explicit exploit payloads (e.g., ' OR 1=1--, UNION SELECT, SLEEP(), ../../../etc/passwd).
LOW confidence = generic keywords (e.g., union, select, script, alert).

Evaluate:
- Raw URL
- Decoded URL (evidence.decoded_signature_urls)
- Parameter context
- Status distribution
- Request volume
- Repetition frequency
- Baseline deviation

Classify signature evidence as ONE of:
1. Benign Mention
2. Documentation Reference
3. Research Activity
4. Suspicious Payload
5. Exploit Attempt

SINGLE SIGNATURE HIT RULE

When total signature hits = 1:
- Do not automatically classify as attack.
- Evaluate decoded URL, executable syntax, status code, and signature confidence.
- A single HIGH confidence exploit payload MAY be sufficient evidence.
- A single LOW confidence keyword match is NOT sufficient evidence.

SQLI EXAMPLES

Likely SQLi:
  /login?id=1' OR 1=1--
  /product?id=1 UNION SELECT 1,2,3

Likely Benign:
  /search?q=union select tutorial
  /blog/sql-injection-union-select-explained

XSS EXAMPLES

Likely XSS:
  ?q=<script>alert(1)</script>

Likely Benign:
  /blog/xss-script-tag-explained

RECON GUIDANCE

Indicators:
- High 404 ratio (> 30%)
- Large URL diversity
- Rare URLs accessed

FLOODING GUIDANCE

There are two types of flooding. Do not rely on hard thresholds; use your judgement based on traffic volume and repetition.

1. User Flooding:
- Occurs when a specific User ID is present (`user_context` is NOT null).
- Indicators: High request volume from a single user, high request multiplier (e.g., > 5), high URL concentration, low URL diversity.

2. Endpoint Flooding:
- Occurs when NO User ID is present (`user_context` is null).
- Indicators: High overall request volume (e.g., hundreds or > 1000 hits), high peak RPS, targeting specific endpoints repeatedly without authentication.

CREDENTIAL STUFFING GUIDANCE

Indicators:
- Login endpoint focus
- High login attempts
- High 401 ratio

CRITICAL: You must return ONLY a valid JSON object containing a "results" array.
Each object in the "results" array must include the exact "chunk_id" of the profile it corresponds to."""

    def build_prompt(self, summary: dict[str, Any]) -> str:
        # Legacy single prompt not used for batch
        return ""

    def get_output_schema_description(self) -> str:
        return """{
  "results": [
    {
      "chunk_id": "string (MUST match the chunk_id from the input profile)",
      "attack_category": "string (e.g. SQL Injection, XSS, Recon Scanner, User Flooding, Endpoint Flooding, Credential Stuffing, Benign, Unknown)",
      "threat_intent": "string (brief description of attacker objective)",
      "severity": "string (critical|high|medium|low|info)",
      "confidence": 0.0,
      "mitre_techniques": ["string (e.g. T1190, T1110.004)"],
      "reasoning": "string (multi-sentence explanation correlating all evidence)",
      "evidence_summary": ["string (key evidence items supporting the classification)"],
      "recommended_actions": ["string"]
    }
  ]
}"""

    async def analyze_batch(self, profiles: List[dict[str, Any]]) -> BatchLLMAnalysisResult:
        """
        Analyze a batch of behavioral summaries in a single LLM call.
        """
        start_time = time.time()
        self.invocations += 1
        
        schema_desc = self.get_output_schema_description()
        system_prompt = f"{self.BASE_SYSTEM_PROMPT}\n\n{self.agent_system_prompt}\n\nEXPECTED JSON SCHEMA:\n{schema_desc}"
        
        user_prompt = f"Analyze this batch of evidence profiles:\n\n{json.dumps(profiles, indent=2)}"
        
        try:
            response = await self.client.generate(
                prompt=user_prompt,
                system_prompt=system_prompt,
            )
            
            parsed = self._parse_json_response(response)
            
            for item in parsed.get("results", []):
                item["agent_name"] = self.name
                item["model_used"] = self.client.model
                item["temperature"] = self.client.temperature
                item["processing_time_ms"] = int((time.time() - start_time) * 1000)
                
            result = self.output_schema.model_validate(parsed)
            return result
        except Exception as e:
            self.errors += 1
            raise AgentError(f"Batch analysis failed: {str(e)}", agent_name=self.name, chunk_id="batch")
