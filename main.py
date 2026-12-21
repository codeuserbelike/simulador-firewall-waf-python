"""Offline deterministic WAF & Token-Bucket Rate Limiter traffic simulation.

Executes 42 synthetic HTTP requests directly against the FastAPI ASGI stack
(using ``httpx.ASGITransport`` with zero live sockets required), covering:
1. Legitimate Colombian banking traffic & liveness probes (0 false positives).
2. OWASP / AppSec attack vectors in ``BLOCK`` mode (SQLi, XSS, LFI, SSRF,
   automated scanners, and double-URL-encoded evasions).
3. Shadow-rollout ``MONITOR`` mode audit verification.
4. Volumetric burst triggering ``429 Too Many Requests`` via Token Bucket.

Saves structured telemetry and results to ``reports/resumen_waf.json``.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import httpx

from src.app import create_app
from src.rate_limiter import TokenBucketLimiter
from src.waf_engine import WafEngine, WafMode


DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "reports" / "resumen_waf.json"


class _DeterministicClock:
    """Controllable monotonic clock so burst and refill phases are reproducible."""

    def __init__(self, initial: float = 0.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _send_asgi_request(
    app: Any,
    method: str,
    url: str,
    client_ip: str,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> httpx.Response:
    """Dispatch one HTTP request directly through the ASGI app without sockets."""
    transport = httpx.ASGITransport(app=app, client=(client_ip, 50000))
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://banking-gateway.local",
    ) as client:
        return await client.request(
            method=method,
            url=url,
            headers=headers,
            json=json_body,
        )


async def _execute_simulation_async() -> dict[str, Any]:
    """Run all 4 deterministic traffic phases and collect telemetry."""
    clock = _DeterministicClock(initial=10.0)
    engine = WafEngine(mode=WafMode.BLOCK, max_recent_events=100)
    limiter = TokenBucketLimiter(capacity=5, refill_rate_per_sec=1.0, clock=clock)
    app = create_app(waf_engine=engine, rate_limiter=limiter)

    normal_ua = "BancoMovil-App/4.2.1 (Android 15; Colombia)"
    phase_results: dict[str, dict[str, Any]] = {}
    sample_incidents: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Phase 1: Liveness bypass + Legitimate Banking Traffic (18 requests)
    # ------------------------------------------------------------------
    health_statuses: list[int] = []
    for _ in range(2):
        resp = await _send_asgi_request(app, "GET", "/health", client_ip="10.0.0.1")
        health_statuses.append(resp.status_code)

    legit_requests: list[tuple[str, str, str, dict[str, Any] | None]] = [
        ("GET", "/api/v1/accounts/ACC-1001", "192.0.2.10", None),
        ("GET", "/api/v1/accounts/ACC-1002", "192.0.2.11", None),
        ("GET", "/api/v1/accounts/ACC-1003", "192.0.2.12", None),
        ("GET", "/api/v1/accounts/ACC-1001", "192.0.2.10", None),
        ("GET", "/api/v1/accounts/ACC-1002", "192.0.2.11", None),
        ("GET", "/api/v1/accounts/ACC-1003", "192.0.2.12", None),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.10",
            {
                "from_account": "ACC-1001",
                "to_account": "ACC-1002",
                "amount_cop": 350_000.0,
                "concept": "Pago arriendo apartamento María José Peña",
            },
        ),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.11",
            {
                "from_account": "ACC-1002",
                "to_account": "ACC-1003",
                "amount_cop": 1_200_000.0,
                "concept": "Transferencia Carlos O'Connor matrícula Cartagena",
            },
        ),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.12",
            {
                "from_account": "ACC-1003",
                "to_account": "ACC-1001",
                "amount_cop": 185_000.0,
                "concept": "Pago servicio energía eléctrica mensual",
            },
        ),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.10",
            {
                "from_account": "ACC-1001",
                "to_account": "ACC-1003",
                "amount_cop": 420_000.0,
                "concept": "Ahorro programado educación superior",
            },
        ),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.11",
            {
                "from_account": "ACC-1002",
                "to_account": "ACC-1001",
                "amount_cop": 75_000.0,
                "concept": "Reembolso almuerzo equipo ingeniería",
            },
        ),
        (
            "POST",
            "/api/v1/transfers",
            "192.0.2.12",
            {
                "from_account": "ACC-1003",
                "to_account": "ACC-1002",
                "amount_cop": 540_000.0,
                "concept": "Abono cuota tarjeta débito bancaria",
            },
        ),
        ("GET", "/api/v1/search?q=Cartagena", "192.0.2.10", None),
        ("GET", "/api/v1/search?q=PSE", "192.0.2.11", None),
        ("GET", "/api/v1/search?q=Transferencia", "192.0.2.12", None),
        ("GET", "/api/v1/search?q=n%C3%B3mina", "192.0.2.10", None),
    ]

    legit_allowed = 0
    legit_false_positives = 0
    for method, url, ip, body in legit_requests:
        clock.advance(0.5)
        resp = await _send_asgi_request(
            app,
            method,
            url,
            client_ip=ip,
            headers={"User-Agent": normal_ua},
            json_body=body,
        )
        if resp.status_code == 200:
            legit_allowed += 1
        else:
            legit_false_positives += 1

    phase_results["phase_1_legitimate_traffic"] = {
        "health_probes_bypassed": len(health_statuses),
        "health_all_ok": all(code == 200 for code in health_statuses),
        "inspected_requests": len(legit_requests),
        "allowed_200": legit_allowed,
        "false_positives": legit_false_positives,
    }

    # ------------------------------------------------------------------
    # Phase 2: OWASP / AppSec Attacks in BLOCK Mode (12 requests)
    # ------------------------------------------------------------------
    attack_scenarios: list[dict[str, Any]] = [
        {
            "label": "SQLi tautology in query",
            "method": "GET",
            "url": "/api/v1/search?q=%27%20OR%201%3D1%20--",
            "ip": "198.51.100.44",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "SQLi UNION SELECT in path",
            "method": "GET",
            "url": "/api/v1/accounts/1%20UNION%20SELECT%20username,password%20FROM%20users",
            "ip": "198.51.100.44",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "SQLi stacked DROP TABLE in JSON body",
            "method": "POST",
            "url": "/api/v1/transfers",
            "ip": "198.51.100.44",
            "headers": {"User-Agent": normal_ua},
            "json_body": {
                "from_account": "ACC-1001",
                "to_account": "ACC-1002",
                "amount_cop": 1000.0,
                "concept": "pago; DROP TABLE accounts;--",
            },
        },
        {
            "label": "Reflected XSS <script> tag",
            "method": "GET",
            "url": "/api/v1/search?q=<script>alert(1)</script>",
            "ip": "198.51.100.44",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "Double-encoded XSS onerror evasion",
            "method": "GET",
            "url": "/api/v1/search?q=%253Cimg%2520src%3Dx%2520onerror%3Dalert(1)%253E",
            "ip": "198.51.100.55",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "Path Traversal /etc/passwd",
            "method": "GET",
            "url": "/api/v1/search?q=../../etc/passwd",
            "ip": "198.51.100.55",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "Double-encoded Path Traversal win.ini",
            "method": "GET",
            "url": "/api/v1/search?q=%252e%252e%252f%252e%252e%252fwindows%252fwin.ini",
            "ip": "198.51.100.55",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "SSRF AWS IMDS metadata endpoint",
            "method": "GET",
            "url": "/api/v1/search?q=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "ip": "198.51.100.55",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "SSRF GCP metadata in Referer header",
            "method": "POST",
            "url": "/api/v1/transfers",
            "ip": "203.0.113.77",
            "headers": {
                "User-Agent": normal_ua,
                "Referer": "http://metadata.google.internal/computeMetadata/v1/",
            },
            "json_body": {
                "from_account": "ACC-1001",
                "to_account": "ACC-1002",
                "amount_cop": 50_000.0,
                "concept": "Verificación webhook",
            },
        },
        {
            "label": "SSRF gopher protocol smuggling",
            "method": "GET",
            "url": "/api/v1/search?q=gopher://127.0.0.1:6379/_INFO",
            "ip": "203.0.113.77",
            "headers": {"User-Agent": normal_ua},
            "json_body": None,
        },
        {
            "label": "Automated scanner sqlmap User-Agent",
            "method": "GET",
            "url": "/api/v1/accounts/ACC-1001",
            "ip": "203.0.113.77",
            "headers": {"User-Agent": "sqlmap/1.8#stable (https://sqlmap.org)"},
            "json_body": None,
        },
        {
            "label": "Automated scanner Nikto User-Agent",
            "method": "GET",
            "url": "/api/v1/search?q=Cartagena",
            "ip": "203.0.113.77",
            "headers": {"User-Agent": "Mozilla/5.0 (compatible; Nikto/2.5.0)"},
            "json_body": None,
        },
    ]

    attacks_blocked = 0
    for scenario in attack_scenarios:
        clock.advance(0.25)
        resp = await _send_asgi_request(
            app,
            scenario["method"],
            scenario["url"],
            client_ip=scenario["ip"],
            headers=scenario["headers"],
            json_body=scenario["json_body"],
        )
        if resp.status_code == 403:
            attacks_blocked += 1
            payload = resp.json()
            sample_incidents.append(
                {
                    "scenario": scenario["label"],
                    "status_code": resp.status_code,
                    "incident_id": payload.get("incident_id"),
                    "rule_id": payload.get("rule_id"),
                    "severity": payload.get("severity"),
                    "owasp": payload.get("owasp"),
                    "mitre": payload.get("mitre"),
                }
            )

    phase_results["phase_2_attack_blocking"] = {
        "total_attacks_sent": len(attack_scenarios),
        "blocked_403": attacks_blocked,
        "detection_rate_pct": round((attacks_blocked / len(attack_scenarios)) * 100, 1),
    }

    # ------------------------------------------------------------------
    # Phase 3: MONITOR (Shadow Audit) Mode Rollout (2 requests)
    # ------------------------------------------------------------------
    await _send_asgi_request(
        app,
        "POST",
        "/waf/mode",
        client_ip="10.0.0.1",
        json_body={"mode": "MONITOR"},
    )

    monitor_scenarios = [
        (
            "SQLi SLEEP() in MONITOR mode",
            "GET",
            "/api/v1/search?q=1%27%20AND%20SLEEP(5)--",
            {"User-Agent": normal_ua},
        ),
        (
            "Scanner Nmap UA in MONITOR mode",
            "GET",
            "/api/v1/accounts/ACC-1001",
            {"User-Agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)"},
        ),
    ]

    monitored_passed = 0
    monitored_headers_seen: list[str] = []
    for label, method, url, hdrs in monitor_scenarios:
        resp = await _send_asgi_request(
            app,
            method,
            url,
            client_ip="198.51.100.88",
            headers=hdrs,
        )
        match_hdr = resp.headers.get("x-waf-monitor-match")
        if resp.status_code == 200 and match_hdr:
            monitored_passed += 1
            monitored_headers_seen.append(match_hdr)
            sample_incidents.append(
                {
                    "scenario": label,
                    "status_code": resp.status_code,
                    "incident_id": resp.headers.get("x-waf-incident-id"),
                    "rule_id": match_hdr,
                    "action": "MONITOR",
                }
            )

    # Restore BLOCK enforcement before rate-limit burst phase.
    await _send_asgi_request(
        app,
        "POST",
        "/waf/mode",
        client_ip="10.0.0.1",
        json_body={"mode": "BLOCK"},
    )

    phase_results["phase_3_monitor_shadow_mode"] = {
        "requests_sent": len(monitor_scenarios),
        "allowed_with_alert_header": monitored_passed,
        "matched_rules": monitored_headers_seen,
    }

    # ------------------------------------------------------------------
    # Phase 4: Token-Bucket Burst Flood Triggering HTTP 429 (10 requests)
    # ------------------------------------------------------------------
    # Freeze clock so all 10 requests arrive within the same millisecond.
    burst_allowed = 0
    burst_rate_limited = 0
    retry_after_values: list[str] = []

    for _ in range(10):
        resp = await _send_asgi_request(
            app,
            "GET",
            "/api/v1/accounts/ACC-1001",
            client_ip="203.0.113.99",
            headers={"User-Agent": normal_ua},
        )
        if resp.status_code == 200:
            burst_allowed += 1
        elif resp.status_code == 429:
            burst_rate_limited += 1
            retry_after_values.append(resp.headers.get("retry-after", ""))

    phase_results["phase_4_rate_limit_burst"] = {
        "burst_requests_sent": 10,
        "bucket_capacity": limiter.capacity,
        "allowed_200": burst_allowed,
        "blocked_429": burst_rate_limited,
        "retry_after_header_sample": retry_after_values[0] if retry_after_values else None,
    }

    # Query live telemetry from /waf/stats endpoint.
    stats_resp = await _send_asgi_request(
        app,
        "GET",
        "/waf/stats",
        client_ip="10.0.0.1",
    )
    waf_stats = stats_resp.json()

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "simulation_summary": {
            "total_http_requests_simulated": (
                len(health_statuses) + len(legit_requests) + len(attack_scenarios)
                + len(monitor_scenarios) + 10
            ),
            "bypassed_health_checks": len(health_statuses),
            "inspected_requests": waf_stats["total_requests"],
            "allowed_requests": waf_stats["allowed"],
            "blocked_waf": waf_stats["blocked_waf"],
            "blocked_rate_limit": waf_stats["blocked_rate_limit"],
            "monitored_alerts": waf_stats["monitored_alerts"],
            "false_positives_on_legitimate": legit_false_positives,
        },
        "hits_by_rule": waf_stats["hits_by_rule"],
        "rate_limiter": waf_stats["rate_limiter"],
        "phases": phase_results,
        "sample_incidents": sample_incidents,
    }


def run_simulation(output_path: Path = DEFAULT_REPORT_PATH) -> dict[str, Any]:
    """Execute the deterministic simulation and persist JSON report to disk."""
    report = asyncio.run(_execute_simulation_async())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def _print_summary(report: dict[str, Any], output_path: Path) -> None:
    """Print a concise recruiter-friendly CLI summary of simulation telemetry."""
    summary = report["simulation_summary"]
    hits = report["hits_by_rule"]
    print("=" * 66)
    print("  SIMULADOR MINI-WAF & TOKEN-BUCKET RATE LIMITER (FastAPI)")
    print("=" * 66)
    print(f"  Solicitudes HTTP simuladas : {summary['total_http_requests_simulated']}")
    print(f"  Health probes (bypass)     : {summary['bypassed_health_checks']}")
    print(f"  Inspeccionadas por WAF     : {summary['inspected_requests']}")
    print(f"  Permitidas (200 OK)        : {summary['allowed_requests']}")
    print(f"  Bloqueadas WAF (403)       : {summary['blocked_waf']}")
    print(f"  Bloqueadas Rate Limit (429): {summary['blocked_rate_limit']}")
    print(f"  Alertas modo MONITOR       : {summary['monitored_alerts']}")
    print(f"  Falsos positivos tráfico OK: {summary['false_positives_on_legitimate']}")
    print("-" * 66)
    print("  Detecciones por regla OWASP / MITRE:")
    for rule_id, count in hits.items():
        print(f"    - {rule_id:<14}: {count}")
    print("-" * 66)
    print(f"  Reporte guardado en: {output_path}")
    print("=" * 66)


if __name__ == "__main__":
    result = run_simulation()
    _print_summary(result, DEFAULT_REPORT_PATH)
