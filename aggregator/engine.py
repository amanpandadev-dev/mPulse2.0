import re
import math
from collections import defaultdict, Counter
from typing import List, Dict, Any, Tuple
from datetime import datetime

from shared_models.events import NormalizedEvent
from shared_models.chunks import (
    EvidenceProfile,
    TrafficFeatures,
    TargetFeature,
    StatusFeatures,
    SignatureFeatures,
    EvidenceSelection,
    UserContext,
    MethodDistribution,
    LoginContext,
    DownloadContext,
    BaselineContext,
    UserAgentIntelligence
)
from aggregator.baseline_store import get_baseline_store

from urllib.parse import unquote

# ── Tier-1: HIGH CONFIDENCE — explicit exploit payloads (single hit is meaningful) ──
SQLI_HIGH = re.compile(r"(?i)('|\"|`)\s*(or|and)\s+\d+=\d+|union\s+(all\s+)?select(?:\W|\d|$)|waitfor\s+delay|sleep\s*\(\s*\d|\bxp_cmdshell\b|exec\s*\(|information_schema|load_file\s*\(|outfile\s*'|'\s*or\s*'1'='1|or\s+1=1|@@version")
XSS_HIGH  = re.compile(r"(?i)<script[\s>]|javascript\s*:|onerror\s*=|onload\s*=|eval\s*\(|document\.cookie")
LFI_HIGH  = re.compile(r"(?i)(\.\./){2,}|etc/passwd|etc/shadow|boot\.ini|/proc/self|windows/system32")
CMD_HIGH  = re.compile(r"(?i)(;|\||&|`)\s*(ls|cat|wget|curl|nc|bash|sh|whoami|id|uname)")

# ── Tier-2: LOW CONFIDENCE — generic keywords (require corroboration) ──
SQLI_LOW  = re.compile(r"(?i)\b(union|select|insert|update|delete|drop|create|alter|exec|where|having|count\s*\(|contains\s*\()\b")
XSS_LOW   = re.compile(r"(?i)\b(script|alert|prompt|confirm|onerror|onload|onclick|onmouseover)\b")
LFI_LOW   = re.compile(r"(?i)\.\.[\/\\]|%2e%2e[\/]|%252e")
XPATH     = re.compile(r"(?i)(ancestor::|descendant::|following-sibling::)")

DOWNLOAD_EXTENSIONS = re.compile(r'(?i)\.(zip|tar|gz|bz2|exe|pdf|docx|xlsx|pptx|iso|bin)$')

AUTOMATION_UA = re.compile(r'(?i)(python-requests|curl|wget|sqlmap|nikto|nmap|headless|selenium|puppeteer)')
BROWSER_UA = re.compile(r'(?i)(mozilla|chrome|safari|firefox|edge)')
SCANNER_UA = re.compile(r'(?i)(sqlmap|nikto|nmap|zgrab|masscan)')
# Fallback: extract last quoted string from raw log (Apache combined format = User Agent)
_UA_FROM_LOG_RE = re.compile(r'"([^"]{10,})"\s*$')

def calculate_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log(p, 2) for p in probs)

class AggregatorEngine:
    def __init__(self):
        self.store = get_baseline_store()

    def process_batch(self, events: List[NormalizedEvent]) -> List[EvidenceProfile]:
        entity_sessions = defaultdict(list)
        target_sessions = defaultdict(list)
        
        # Step 1 - Sessionization
        for event in events:
            # Floor timestamp to 15 minute window
            window = event.timestamp.replace(
                minute=(event.timestamp.minute // 15) * 15,
                second=0,
                microsecond=0
            )
            
            src_ip = event.src_ip or "Unknown"
            dst_ip = event.dst_ip or "Unknown"
            user = event.username or None
            
            # Target pipeline receives everything (including static) to detect volumetric attacks
            t_key = (dst_ip, window)
            target_sessions[t_key].append(event)
            
            # Entity pipeline ignores static content to reduce noisy profiles
            if not getattr(event, "is_static", False):
                e_key = (src_ip, dst_ip, user, window)
                entity_sessions[e_key].append(event)
            
        profiles: List[EvidenceProfile] = []
        
        # Build Entity Profiles
        for key, session_events in entity_sessions.items():
            src_ip, dst_ip, user, window = key
            profiles.append(self._build_profile(session_events, "entity", src_ip, dst_ip, user, window))
            
        # Build Target Profiles
        for key, session_events in target_sessions.items():
            dst_ip, window = key
            profiles.append(self._build_profile(session_events, "target", None, dst_ip, None, window))
            
        return profiles

    def _build_profile(self, session_events: List[NormalizedEvent], profile_type: str, src_ip: str, dst_ip: str, user: str, window: datetime) -> EvidenceProfile:
        # Sort events chronologically for progression
        session_events.sort(key=lambda x: x.timestamp)
        
        request_count = len(session_events)
        timestamps = [e.timestamp for e in session_events if e.timestamp]
        min_time = min(timestamps) if timestamps else window
        max_time = max(timestamps) if timestamps else window
        duration_sec = max((max_time - min_time).total_seconds(), 1.0)
        
        avg_rps = request_count / duration_sec
        second_buckets = Counter([t.replace(microsecond=0) for t in timestamps])
        peak_rps = max(second_buckets.values()) if second_buckets else avg_rps
        
        url_counter = Counter()
        error_counter = Counter()
        status_counter = Counter()
        method_counter = Counter()
        ua_counter = Counter()
        
        high_conf_hits = low_conf_hits = 0
        sqli_hits = xss_hits = lfi_hits = xpath_hits = cmd_hits = 0
        sig_samples = set()
        decoded_sig_urls = set()
        rare_urls = []
        entropy_urls = []
        
        failed_logins = successful_logins = login_attempts = 0
        total_bytes = max_bytes = download_requests = 0
        status_progression = defaultdict(int)
        previous_status_per_url = {}
        transition_404_200 = transition_401_200 = transition_403_200 = 0
        
        for event in session_events:
            uri = event.uri_path or event.raw_url or "/"
            decoded_uri = unquote(uri)
            # Extract UA with fallback from original_message if not set by parser
            ua = event.user_agent
            if not ua and event.original_message:
                m = _UA_FROM_LOG_RE.search(event.original_message)
                if m:
                    ua = m.group(1)
            url_counter[uri] += 1
            ua_counter[ua or "Unknown"] += 1
            
            b = event.response_size or 0
            total_bytes += b
            if b > max_bytes:
                max_bytes = b
            
            if DOWNLOAD_EXTENSIONS.search(uri):
                download_requests += 1
            
            self.store.record_url_access(uri)
            if self.store.get_url_frequency(uri) < 5:
                if len(rare_urls) < 10 and uri not in rare_urls:
                    rare_urls.append(uri)
            
            if len(uri) > 50:
                entropy = calculate_entropy(uri)
                if entropy > 4.5:
                    entropy_urls.append((entropy, uri))
                
            status = event.http_status or 200
            status_counter[status] += 1
            
            prev = previous_status_per_url.get(uri)
            if prev:
                status_progression[f"{prev}->{status}"] += 1
                if status == 200:
                    if prev == 404: transition_404_200 += 1
                    elif prev == 401: transition_401_200 += 1
                    elif prev == 403: transition_403_200 += 1
            previous_status_per_url[uri] = status
            
            if status in [401, 403, 404, 500]:
                error_counter[uri] += 1
                
            method = (event.http_method or "GET").upper()
            method_counter[method] += 1
            
            if "login" in uri.lower() or "auth" in uri.lower() or "signin" in uri.lower():
                login_attempts += 1
                if status in [401, 403]:
                    failed_logins += 1
                elif status == 200:
                    successful_logins += 1
            
            raw_msg = event.original_message or ""
            # Scan both raw message and decoded URI for signatures
            scan_targets = [(raw_msg or decoded_uri, "raw"), (decoded_uri, "decoded")]
            
            hit_this_event = False
            for scan_str, src in scan_targets:
                # Tier-1 HIGH confidence checks
                if SQLI_HIGH.search(scan_str):
                    sqli_hits += 1; sig_samples.add(scan_str[:300])
                    decoded_sig_urls.add(decoded_uri); high_conf_hits += 1; hit_this_event = True; break
                if XSS_HIGH.search(scan_str):
                    xss_hits += 1; sig_samples.add(scan_str[:300])
                    decoded_sig_urls.add(decoded_uri); high_conf_hits += 1; hit_this_event = True; break
                if LFI_HIGH.search(scan_str):
                    lfi_hits += 1; sig_samples.add(scan_str[:300])
                    decoded_sig_urls.add(decoded_uri); high_conf_hits += 1; hit_this_event = True; break
                if CMD_HIGH.search(scan_str):
                    cmd_hits += 1; sig_samples.add(scan_str[:300])
                    decoded_sig_urls.add(decoded_uri); high_conf_hits += 1; hit_this_event = True; break
                if XPATH.search(scan_str):
                    xpath_hits += 1; sig_samples.add(scan_str[:300])
                    decoded_sig_urls.add(decoded_uri); high_conf_hits += 1; hit_this_event = True; break
            
            if not hit_this_event:
                # Tier-2 LOW confidence checks (only scan decoded URI to reduce noise)
                if SQLI_LOW.search(decoded_uri):
                    sqli_hits += 1; sig_samples.add(decoded_uri[:300])
                    decoded_sig_urls.add(decoded_uri); low_conf_hits += 1
                elif XSS_LOW.search(decoded_uri):
                    xss_hits += 1; sig_samples.add(decoded_uri[:300])
                    decoded_sig_urls.add(decoded_uri); low_conf_hits += 1
                elif LFI_LOW.search(decoded_uri):
                    lfi_hits += 1; sig_samples.add(decoded_uri[:300])
                    decoded_sig_urls.add(decoded_uri); low_conf_hits += 1
        
        unique_urls = len(url_counter)
        top_url_count = max(url_counter.values()) if url_counter else 0
        url_concentration = top_url_count / request_count if request_count else 0.0
        
        top_urls = [TargetFeature(url=k, count=v) for k, v in url_counter.most_common(5)]
        top_urls_ev = [k for k, v in url_counter.most_common(10)]
        top_error_urls = [k for k, v in error_counter.most_common(5)]
        
        entropy_urls.sort(key=lambda x: x[0], reverse=True)
        high_entropy_urls = [x[1] for x in entropy_urls[:5]]
        
        # User Agent Intel
        top_ua = ua_counter.most_common(1)[0][0] if ua_counter else "Unknown"
        ua_intel = UserAgentIntelligence(
            user_agents=list(ua_counter.keys())[:5],
            is_automation=bool(AUTOMATION_UA.search(top_ua)),
            is_browser=bool(BROWSER_UA.search(top_ua)),
            is_scanner=bool(SCANNER_UA.search(top_ua))
        )
        
        # User Context — skip anonymous/placeholder user IDs
        _ANON_USERS = {"-", "", "unknown", "none", "-"}
        user_context = None
        if user and user.strip().lower() not in _ANON_USERS:
            baseline_reqs = max(1.0, self.store.user_requests.get(user, 10.0))
            user_flooding = request_count > (baseline_reqs * 3)
            user_context = UserContext(
                user=user,
                user_request_count=request_count,
                user_unique_urls=unique_urls,
                user_flooding=user_flooding,
                url_concentration=url_concentration
            )
            
        profile = EvidenceProfile(
            profile_type=profile_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            window_start=window.isoformat(),
            traffic=TrafficFeatures(
                request_count=request_count,
                avg_rps=avg_rps,
                peak_rps=peak_rps,
                unique_urls=unique_urls,
                url_concentration=url_concentration
            ),
            targets=top_urls,
            status=StatusFeatures(
                ratio_200=status_counter[200] / request_count if request_count else 0,
                ratio_302=status_counter[302] / request_count if request_count else 0,
                ratio_401=status_counter[401] / request_count if request_count else 0,
                ratio_403=status_counter[403] / request_count if request_count else 0,
                ratio_404=status_counter[404] / request_count if request_count else 0,
                ratio_500=status_counter[500] / request_count if request_count else 0,
                count_200=status_counter[200],
                count_302=status_counter[302],
                count_401=status_counter[401],
                count_403=status_counter[403],
                count_404=status_counter[404],
                count_500=status_counter[500],
                transition_404_200=transition_404_200,
                transition_401_200=transition_401_200,
                transition_403_200=transition_403_200,
                status_progression=dict(status_progression)
            ),
            methods=MethodDistribution(
                get=method_counter["GET"],
                post=method_counter["POST"],
                put=method_counter["PUT"],
                delete=method_counter["DELETE"],
                patch=method_counter["PATCH"],
                options=method_counter["OPTIONS"]
            ),
            signatures=SignatureFeatures(
                sqli_hits=sqli_hits,
                xss_hits=xss_hits,
                lfi_hits=lfi_hits,
                xpath_hits=xpath_hits,
                cmd_injection_hits=cmd_hits,
                high_confidence_hits=high_conf_hits,
                low_confidence_hits=low_conf_hits
            ),
            evidence=EvidenceSelection(
                top_urls=top_urls_ev,
                top_error_urls=top_error_urls,
                rare_urls=rare_urls,
                high_entropy_urls=high_entropy_urls,
                signature_samples=list(sig_samples)[:30],
                decoded_signature_urls=list(decoded_sig_urls)[:20]
            ),
            user_agent_intel=ua_intel,
            user_context=user_context,
            login_context=LoginContext(
                login_attempts=login_attempts,
                failed_logins=failed_logins,
                successful_logins=successful_logins
            ),
            download_context=DownloadContext(
                download_requests=download_requests,
                avg_bytes=total_bytes / request_count if request_count else 0.0,
                max_bytes=max_bytes,
                download_volume=total_bytes
            ),
            baseline_context=BaselineContext() # Temporary, updated next
        )
        
        # Populate Multipliers dynamically
        profile.baseline_context = self.store.get_multipliers(profile)
        
        # Calculate user flood score if applicable
        if profile.user_context:
            score = 0
            if profile.baseline_context.user_multiplier > 20:
                score += 40
            if profile.user_context.url_concentration > 0.90:
                score += 30
            if profile.traffic.peak_rps > 50:
                score += 20
            if profile.user_context.user_unique_urls <= 5:
                score += 10
            profile.user_context.flood_score = score
            
        return profile
