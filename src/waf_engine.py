"""Defensive Web Application Firewall (WAF) signature inspection engine.

Inspects HTTP request metadata (method, normalized URL path, query string,
selected security-relevant headers, and request body) against compiled regular
expressions mapped to OWASP Top 10 and MITRE ATT&CK techniques.

Supports two enterprise operational modes:
- ``BLOCK``: Active enforcement returning HTTP 403 with a unique incident ID.
- ``MONITOR``: Shadow/audit rollout mode allowing the request through while
  recording telemetry and tagging the response with ``X-WAF-Monitor-Match``.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import re
import threading
from typing import Any, Mapping
from urllib.parse import unquote_plus
import uuid


class WafMode(str, Enum):
    """Operational enforcement mode for the WAF engine."""

    BLOCK = "BLOCK"
    MONITOR = "MONITOR"


@dataclass(frozen=True)
class WafRule:
    """Compiled WAF detection signature with OWASP & MITRE ATT&CK metadata."""

    rule_id: str
    name: str
    category: str
    severity: str
    owasp: str
    mitre: str
    targets: tuple[str, ...]
    pattern: re.Pattern[str]
    description: str


@dataclass(frozen=True)
class InspectionResult:
    """Outcome of inspecting a single HTTP request through ``WafEngine``."""

    allowed: bool
    action: str
    mode: str
    status_code: int
    matched_rule: WafRule | None = None
    matched_field: str | None = None
    matched_excerpt: str | None = None
    incident_id: str | None = None

    def to_block_payload(self) -> dict[str, Any]:
        """Serialize a standardized JSON error body for HTTP 403 responses."""
        rule = self.matched_rule
        return {
            "error": "waf_blocked",
            "message": "Request blocked by Web Application Firewall",
            "incident_id": self.incident_id,
            "rule_id": rule.rule_id if rule else None,
            "category": rule.category if rule else None,
            "severity": rule.severity if rule else None,
            "owasp": rule.owasp if rule else None,
            "mitre": rule.mitre if rule else None,
        }


def normalize_payload(raw_value: str, max_rounds: int = 3) -> str:
    """Iteratively URL-decode input to defeat single/double-encoding evasions.

    Attackers frequently encode characters multiple times (for example
    ``%252e%252e%252f`` -> ``%2e%2e%2f`` -> ``../`` or ``%253Cscript%253E`` ->
    ``<script>``) so naive single-pass regex filters miss the payload while
    downstream proxies or web frameworks decode it. Bounding the decode loop
    at ``max_rounds`` neutralizes common encoding evasions safely.
    """
    if not raw_value:
        return ""

    current = raw_value.replace("\x00", "")
    for _ in range(max_rounds):
        decoded = unquote_plus(current).replace("\x00", "")
        if decoded == current:
            break
        current = decoded
    return current


def build_default_rules() -> tuple[WafRule, ...]:
    """Build the 5 built-in defensive OWASP / AppSec WAF signature rules."""
    all_content_targets = ("path", "query", "body", "headers")
    return (
        WafRule(
            rule_id="WAF-SQLI-01",
            name="SQL Injection Signature",
            category="SQL Injection",
            severity="CRITICAL",
            owasp="OWASP A03:2021",
            mitre="MITRE T1190",
            targets=all_content_targets,
            pattern=re.compile(
                r"(?i)(?:"
                r"\bunion\s+(?:all\s+)?select\b"
                r"|['\"]\s*(?:or|and)\s+(?:['\"]?\d+['\"]?\s*=\s*['\"]?\d+|true\b)"
                r"|;\s*(?:drop|delete|truncate|alter)\s+(?:table|database|from)\b"
                r"|\b(?:sleep|pg_sleep|benchmark)\s*\("
                r"|\bwaitfor\s+delay\b"
                r"|'\s*--"
                r")"
            ),
            description=(
                "Detects classic SQLi payloads including UNION SELECT, tautology "
                "auth bypasses (' OR 1=1), stacked DDL/DML (; DROP TABLE), and "
                "time-based blind probes (SLEEP())."
            ),
        ),
        WafRule(
            rule_id="WAF-XSS-01",
            name="Cross-Site Scripting Signature",
            category="Cross-Site Scripting (XSS)",
            severity="HIGH",
            owasp="OWASP A03:2021",
            mitre="MITRE T1190",
            targets=all_content_targets,
            pattern=re.compile(
                r"(?i)(?:"
                r"<\s*/?\s*script\b"
                r"|\bon(?:error|load|click|mouseover|focus|submit)\s*="
                r"|\bjavascript\s*:"
                r"|<\s*(?:iframe|svg|img)\b[^>]{0,120}(?:\bon\w+\s*=|\bjavascript\s*:)"
                r"|\bdocument\.(?:cookie|domain|location)\b"
                r")"
            ),
            description=(
                "Detects reflected/stored XSS vectors such as <script> tags, "
                "inline event handlers (onerror=), and javascript: URI schemes."
            ),
        ),
        WafRule(
            rule_id="WAF-LFI-01",
            name="Path Traversal & Local File Inclusion",
            category="Path Traversal / LFI",
            severity="HIGH",
            owasp="OWASP A01:2021",
            mitre="MITRE T1190",
            targets=all_content_targets,
            pattern=re.compile(
                r"(?i)(?:"
                r"\.\.(?:/|\\)"
                r"|%2e%2e(?:%2f|%5c|/|\\)"
                r"|/etc/(?:passwd|shadow|hosts)"
                r"|\bwin\.ini\b"
                r"|/proc/self/environ"
                r")"
            ),
            description=(
                "Detects directory traversal sequences (../, ..\\, %2e%2e) and "
                "probing of sensitive OS files (/etc/passwd, win.ini)."
            ),
        ),
        WafRule(
            rule_id="WAF-SSRF-01",
            name="SSRF Cloud Metadata & Internal URI Schemes",
            category="Server-Side Request Forgery (SSRF)",
            severity="CRITICAL",
            owasp="OWASP A10:2021",
            mitre="MITRE T1552",
            targets=all_content_targets,
            pattern=re.compile(
                r"(?i)(?:"
                r"\b169\.254\.169\.254\b"
                r"|\bmetadata\.google\.internal\b"
                r"|\bmetadata\.goog\b"
                r"|\b(?:file|gopher|dict|ldap)://"
                r")"
            ),
            description=(
                "Detects SSRF attempts targeting cloud instance metadata "
                "endpoints (AWS IMDS 169.254.169.254, GCP metadata) or dangerous "
                "URI schemes (file://, gopher://)."
            ),
        ),
        WafRule(
            rule_id="WAF-BOT-01",
            name="Automated Security Scanner Fingerprint",
            category="Automated Reconnaissance / Scanner",
            severity="MEDIUM",
            owasp="OWASP A05:2021",
            mitre="MITRE T1595",
            targets=("user_agent",),
            pattern=re.compile(
                r"(?i)\b(?:sqlmap|nikto|dirbuster|gobuster|nmap|masscan|wpscan|acunetix|nuclei)\b"
            ),
            description=(
                "Detects known offensive/reconnaissance scanner User-Agent "
                "signatures performing automated vulnerability probing."
            ),
        ),
    )


INSPECTED_HEADERS: tuple[str, ...] = ("user-agent", "referer", "x-forwarded-for")


class WafEngine:
    """Thread-safe signature inspection engine with live telemetry metrics."""

    def __init__(
        self,
        mode: WafMode = WafMode.BLOCK,
        rules: tuple[WafRule, ...] | None = None,
        max_recent_events: int = 50,
    ) -> None:
        if max_recent_events < 1:
            raise ValueError("max_recent_events must be at least 1")

        self._mode: WafMode = WafMode(mode)
        self._rules: tuple[WafRule, ...] = rules or build_default_rules()
        self._lock = threading.Lock()
        self._max_recent_events = max_recent_events

        self._total_requests: int = 0
        self._allowed: int = 0
        self._blocked_waf: int = 0
        self._blocked_rate_limit: int = 0
        self._monitored_alerts: int = 0
        self._hits_by_rule: dict[str, int] = {r.rule_id: 0 for r in self._rules}
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=max_recent_events)

    @property
    def mode(self) -> WafMode:
        """Current operational mode (``BLOCK`` or ``MONITOR``)."""
        with self._lock:
            return self._mode

    @property
    def rules(self) -> tuple[WafRule, ...]:
        """Immutable tuple of active WAF rules."""
        return self._rules

    def set_mode(self, new_mode: WafMode | str) -> WafMode:
        """Switch WAF mode atomically between ``BLOCK`` and ``MONITOR``."""
        validated = WafMode(new_mode.upper() if isinstance(new_mode, str) else new_mode)
        with self._lock:
            self._mode = validated
            return self._mode

    def inspect_request(
        self,
        method: str,
        path: str,
        query: str = "",
        headers: Mapping[str, str] | None = None,
        body: str = "",
        client_ip: str = "127.0.0.1",
    ) -> InspectionResult:
        """Inspect an HTTP request across path, query, selected headers, and body."""
        normalized_headers = {
            key.lower(): value for key, value in (headers or {}).items()
        }
        user_agent_raw = normalized_headers.get("user-agent", "")
        selected_headers_joined = " | ".join(
            f"{name}: {normalized_headers[name]}"
            for name in INSPECTED_HEADERS
            if normalized_headers.get(name)
        )

        # Evaluate both raw and multi-round URL-decoded representations so neither
        # encoded signatures (%2e%2e) nor obfuscated double-encoded payloads slip past.
        candidate_fields: dict[str, tuple[str, str]] = {
            "path": (path, normalize_payload(path)),
            "query": (query, normalize_payload(query)),
            "body": (body, normalize_payload(body)),
            "headers": (
                selected_headers_joined,
                normalize_payload(selected_headers_joined),
            ),
            "user_agent": (user_agent_raw, normalize_payload(user_agent_raw)),
        }

        matched_rule: WafRule | None = None
        matched_field: str | None = None
        matched_excerpt: str | None = None

        for rule in self._rules:
            for field_name in rule.targets:
                raw_text, normalized_text = candidate_fields.get(field_name, ("", ""))
                if not raw_text and not normalized_text:
                    continue

                match = rule.pattern.search(normalized_text) or rule.pattern.search(
                    raw_text
                )
                if match:
                    matched_rule = rule
                    matched_field = field_name
                    matched_excerpt = self._sanitize_excerpt(match.group(0))
                    break
            if matched_rule is not None:
                break

        with self._lock:
            self._total_requests += 1
            current_mode = self._mode

            if matched_rule is None:
                self._allowed += 1
                return InspectionResult(
                    allowed=True,
                    action="ALLOW",
                    mode=current_mode.value,
                    status_code=200,
                )

            incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
            self._hits_by_rule[matched_rule.rule_id] = (
                self._hits_by_rule.get(matched_rule.rule_id, 0) + 1
            )

            if current_mode == WafMode.BLOCK:
                self._blocked_waf += 1
                action = "BLOCK"
                allowed = False
                status_code = 403
            else:
                self._monitored_alerts += 1
                self._allowed += 1
                action = "MONITOR"
                allowed = True
                status_code = 200

            self._recent_events.append(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "incident_id": incident_id,
                    "action": action,
                    "mode": current_mode.value,
                    "client_ip": client_ip,
                    "method": method.upper(),
                    "path": path,
                    "rule_id": matched_rule.rule_id,
                    "category": matched_rule.category,
                    "severity": matched_rule.severity,
                    "owasp": matched_rule.owasp,
                    "mitre": matched_rule.mitre,
                    "matched_field": matched_field,
                    "excerpt": matched_excerpt,
                }
            )

            return InspectionResult(
                allowed=allowed,
                action=action,
                mode=current_mode.value,
                status_code=status_code,
                matched_rule=matched_rule,
                matched_field=matched_field,
                matched_excerpt=matched_excerpt,
                incident_id=incident_id,
            )

    def record_rate_limit_block(
        self,
        client_ip: str,
        method: str,
        path: str,
        retry_after_sec: float,
    ) -> str:
        """Record a 429 rate-limit rejection in unified WAF telemetry."""
        incident_id = f"RL-{uuid.uuid4().hex[:8].upper()}"
        with self._lock:
            self._total_requests += 1
            self._blocked_rate_limit += 1
            self._recent_events.append(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "incident_id": incident_id,
                    "action": "RATE_LIMIT",
                    "mode": self._mode.value,
                    "client_ip": client_ip,
                    "method": method.upper(),
                    "path": path,
                    "rule_id": "RATE-LIMIT-429",
                    "category": "Rate Limit Exceeded (Token Bucket)",
                    "severity": "MEDIUM",
                    "owasp": "OWASP API4:2023",
                    "mitre": "MITRE T1498",
                    "matched_field": "client_ip",
                    "excerpt": f"retry_after={retry_after_sec}s",
                }
            )
        return incident_id

    def get_stats(self) -> dict[str, Any]:
        """Return a JSON-serializable telemetry snapshot."""
        with self._lock:
            return {
                "mode": self._mode.value,
                "total_requests": self._total_requests,
                "allowed": self._allowed,
                "blocked_waf": self._blocked_waf,
                "blocked_rate_limit": self._blocked_rate_limit,
                "monitored_alerts": self._monitored_alerts,
                "hits_by_rule": dict(self._hits_by_rule),
                "recent_events": list(self._recent_events),
            }

    def reset_metrics(self) -> None:
        """Reset all in-memory counters and recent event logs."""
        with self._lock:
            self._total_requests = 0
            self._allowed = 0
            self._blocked_waf = 0
            self._blocked_rate_limit = 0
            self._monitored_alerts = 0
            self._hits_by_rule = {r.rule_id: 0 for r in self._rules}
            self._recent_events.clear()

    @staticmethod
    def _sanitize_excerpt(snippet: str, max_len: int = 80) -> str:
        """Compact whitespace and truncate matched excerpts for safe logging."""
        compact = " ".join(snippet.split())
        if len(compact) <= max_len:
            return compact
        return f"{compact[: max_len - 3]}..."
