"""
Baseline Store for In-Memory historical tracking using EWMA.
Persists to disk on save and loads on startup.
"""

import json
from collections import defaultdict
from pathlib import Path
from typing import Dict
from shared_models.chunks import EvidenceProfile, BaselineContext

_BASELINE_FILE = Path("data/processed/baseline_store.json")

class BaselineStore:
    def __init__(self):
        self.alpha = 0.1 # EWMA smoothing factor
        
        # url -> frequency count (for rare URLs)
        self.url_frequencies: Dict[str, int] = defaultdict(int)
        
        # EWMA Baselines
        self.user_requests: Dict[str, float] = {}
        self.ip_requests: Dict[str, float] = {}
        self.user_ip_requests: Dict[str, float] = {}
        self.url_requests: Dict[str, float] = {}
        
        # Global EWMA metrics
        self.global_requests: float = 0.0
        self.global_errors: float = 0.0
        
        self._load()
        
    def _load(self) -> None:
        """Load persisted baselines from disk."""
        try:
            if _BASELINE_FILE.exists():
                data = json.loads(_BASELINE_FILE.read_text())
                self.user_requests = data.get("user_requests", {})
                self.ip_requests = data.get("ip_requests", {})
                self.user_ip_requests = data.get("user_ip_requests", {})
                self.url_requests = data.get("url_requests", {})
                self.url_frequencies = defaultdict(int, data.get("url_frequencies", {}))
                self.global_requests = data.get("global_requests", 0.0)
                self.global_errors = data.get("global_errors", 0.0)
        except Exception:
            pass  # Corrupt file: start fresh

    def persist(self) -> None:
        """Save current baselines to disk."""
        try:
            _BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "user_requests": self.user_requests,
                "ip_requests": self.ip_requests,
                "user_ip_requests": self.user_ip_requests,
                "url_requests": self.url_requests,
                "url_frequencies": dict(self.url_frequencies),
                "global_requests": self.global_requests,
                "global_errors": self.global_errors,
            }
            _BASELINE_FILE.write_text(json.dumps(data))
        except Exception:
            pass
        
    def record_url_access(self, url: str) -> None:
        """Track raw counts for identifying rare URLs"""
        self.url_frequencies[url] += 1
        
    def get_url_frequency(self, url: str) -> int:
        return self.url_frequencies[url]

    def get_multipliers(self, profile: EvidenceProfile) -> BaselineContext:
        """Lookup multipliers without mutating the baselines."""
        req_count = profile.traffic.request_count
        user = profile.user_context.user if profile.user_context else None
        ip = profile.src_ip
        
        u_mult = req_count / max(1.0, self.user_requests.get(user, req_count)) if user else 1.0
        ip_mult = req_count / max(1.0, self.ip_requests.get(ip, req_count)) if ip else 1.0
        u_ip_mult = req_count / max(1.0, self.user_ip_requests.get(f"{user}_{ip}", req_count)) if user and ip else 1.0
        
        # Global multiplier
        g_mult = req_count / max(1.0, self.global_requests) if self.global_requests > 0 else 1.0
        
        # URL multiplier
        url_mult = 1.0
        if profile.targets:
            top_url = profile.targets[0].url
            url_mult = profile.targets[0].count / max(1.0, self.url_requests.get(top_url, profile.targets[0].count))
            
        err_count = (profile.status.ratio_401 + profile.status.ratio_403 + profile.status.ratio_404 + profile.status.ratio_500) * req_count
        err_mult = err_count / max(1.0, self.global_errors) if self.global_errors > 0 else 1.0

        return BaselineContext(
            user_multiplier=u_mult,
            ip_multiplier=ip_mult,
            user_ip_multiplier=u_ip_mult,
            url_multiplier=url_mult,
            global_multiplier=g_mult,
            error_multiplier=err_mult
        )

    def update_baselines(self, profile: EvidenceProfile) -> None:
        """Update EWMA baselines. ONLY call this if profile is benign."""
        if profile.profile_type == "target":
            return # Target profiles handled separately or skipped for entity baselines
            
        req_count = float(profile.traffic.request_count)
        user = profile.user_context.user if profile.user_context else None
        ip = profile.src_ip
        
        if user:
            old = self.user_requests.get(user, req_count)
            self.user_requests[user] = (self.alpha * req_count) + ((1.0 - self.alpha) * old)
            
        if ip:
            old = self.ip_requests.get(ip, req_count)
            self.ip_requests[ip] = (self.alpha * req_count) + ((1.0 - self.alpha) * old)
            
        if user and ip:
            key = f"{user}_{ip}"
            old = self.user_ip_requests.get(key, req_count)
            self.user_ip_requests[key] = (self.alpha * req_count) + ((1.0 - self.alpha) * old)
            
        if profile.targets:
            for target in profile.targets:
                old = self.url_requests.get(target.url, float(target.count))
                self.url_requests[target.url] = (self.alpha * target.count) + ((1.0 - self.alpha) * old)
                
        # Global updates
        old_g = self.global_requests if self.global_requests > 0 else req_count
        self.global_requests = (self.alpha * req_count) + ((1.0 - self.alpha) * old_g)
        
        err_count = float((profile.status.ratio_401 + profile.status.ratio_403 + profile.status.ratio_404 + profile.status.ratio_500) * req_count)
        old_err = self.global_errors if self.global_errors > 0 else err_count
        self.global_errors = (self.alpha * err_count) + ((1.0 - self.alpha) * old_err)
        
        self.persist()

# Global Singleton
_store = BaselineStore()

def get_baseline_store() -> BaselineStore:
    return _store
