"""
Chunk Models

Pydantic models for the new Evidence Profile chunk format.
"""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

class TemporalPattern(str, Enum):
    STEADY = "steady"
    BURSTY = "bursty"
    BURSTY_THEN_IDLE = "bursty_then_idle"
    IDLE_THEN_BURSTY = "idle_then_bursty"
    PERIODIC = "periodic"
    ESCALATING = "escalating"
    DECLINING = "declining"
    RANDOM = "random"

class TrafficFeatures(BaseModel):
    request_count: int
    avg_rps: float
    peak_rps: float
    unique_urls: int
    url_concentration: float

class StatusFeatures(BaseModel):
    ratio_200: float = 0.0
    ratio_302: float = 0.0
    ratio_401: float = 0.0
    ratio_403: float = 0.0
    ratio_404: float = 0.0
    ratio_500: float = 0.0
    count_200: int = 0
    count_302: int = 0
    count_401: int = 0
    count_403: int = 0
    count_404: int = 0
    count_500: int = 0
    transition_404_200: int = 0
    transition_401_200: int = 0
    transition_403_200: int = 0
    status_progression: Dict[str, int] = Field(default_factory=dict)
    model_config = ConfigDict(populate_by_name=True)

class MethodDistribution(BaseModel):
    get: int = 0
    post: int = 0
    put: int = 0
    delete: int = 0
    patch: int = 0
    options: int = 0

class TargetFeature(BaseModel):
    url: str
    count: int

class SignatureFeatures(BaseModel):
    sqli_hits: int = 0
    xss_hits: int = 0
    lfi_hits: int = 0
    xpath_hits: int = 0
    cmd_injection_hits: int = 0
    # Tier classification: HIGH = explicit exploit payloads, LOW = generic keywords
    high_confidence_hits: int = 0
    low_confidence_hits: int = 0

class EvidenceSelection(BaseModel):
    top_urls: List[str] = Field(default_factory=list)           # Top N URLs by request count
    top_error_urls: List[str] = Field(default_factory=list)     # Top URLs with 4xx/5xx errors
    rare_urls: List[str] = Field(default_factory=list)
    high_entropy_urls: List[str] = Field(default_factory=list)
    signature_samples: List[str] = Field(default_factory=list)
    decoded_signature_urls: List[str] = Field(default_factory=list)

class UserAgentIntelligence(BaseModel):
    user_agents: List[str] = Field(default_factory=list)
    is_automation: bool = False
    is_browser: bool = False
    is_scanner: bool = False

class UserContext(BaseModel):
    user: str
    user_request_count: int = 0
    user_unique_urls: int = 0
    user_flooding: bool = False
    url_concentration: float = 0.0
    flood_score: int = 0

class LoginContext(BaseModel):
    login_attempts: int = 0
    failed_logins: int = 0
    successful_logins: int = 0

class DownloadContext(BaseModel):
    download_requests: int = 0
    avg_bytes: float = 0.0
    max_bytes: int = 0
    download_volume: int = 0

class BaselineContext(BaseModel):
    user_multiplier: float = 1.0
    ip_multiplier: float = 1.0
    user_ip_multiplier: float = 1.0
    url_multiplier: float = 1.0
    global_multiplier: float = 1.0
    error_multiplier: float = 1.0

class EvidenceProfile(BaseModel):
    """
    Evidence Profile representing a chunk of activity for a specific IP/User/Window.
    Passed to Llama 3.1 for analysis.
    """
    profile_type: str = "entity" # 'entity' or 'target'
    src_ip: Optional[str] = None
    dst_ip: str
    window_start: str
    traffic: TrafficFeatures
    status: StatusFeatures
    methods: MethodDistribution
    targets: List[TargetFeature]
    signatures: SignatureFeatures
    evidence: EvidenceSelection
    user_agent_intel: UserAgentIntelligence
    user_context: Optional[UserContext] = None
    login_context: LoginContext
    download_context: DownloadContext
    baseline_context: BaselineContext

    model_config = ConfigDict(populate_by_name=True)

class LLMAnalysisResult(BaseModel):
    """
    Expected outcome from LLM Analysis — aligned with spec output format.
    """
    chunk_id: str
    attack_category: str
    threat_intent: str
    severity: str
    confidence: float
    mitre_techniques: List[str]
    reasoning: str
    evidence_summary: List[str]
    recommended_actions: List[str]

    model_config = ConfigDict(populate_by_name=True)

class BatchLLMAnalysisResult(BaseModel):
    """
    Expected array outcome for batched profile analysis.
    """
    results: List[LLMAnalysisResult]

    model_config = ConfigDict(populate_by_name=True)

class CampaignSummary(BaseModel):
    """
    Outcome of Campaign Agent correlation.
    """
    campaign_name: str
    description: str
    confidence: float
    actor_profile: str
    objectives: str
    common_iocs: List[str]
