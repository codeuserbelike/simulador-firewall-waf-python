"""Pytest test suite covering Token Bucket, WAF signatures, modes, and FastAPI ASGI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from main import run_simulation
from src.app import create_app
from src.rate_limiter import TokenBucketLimiter
from src.waf_engine import WafEngine, WafMode


class FakeClock:
    """Deterministic clock helper for zero-sleep rate-limiter testing."""

    def __init__(self, start: float = 0.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def test_token_bucket_burst_block_and_deterministic_refill() -> None:
    """1. Token Bucket allows burst up to capacity, blocks excess, and refills cleanly."""
    clock = FakeClock(start=100.0)
    limiter = TokenBucketLimiter(capacity=3, refill_rate_per_sec=2.0, clock=clock)

    # Burst up to capacity (3 requests allowed immediately).
    r1 = limiter.consume("198.51.100.10")
    r2 = limiter.consume("198.51.100.10")
    r3 = limiter.consume("198.51.100.10")
    assert (r1.allowed, r1.remaining, r1.retry_after_sec) == (True, 2, 0.0)
    assert (r2.allowed, r2.remaining, r2.retry_after_sec) == (True, 1, 0.0)
    assert (r3.allowed, r3.remaining, r3.retry_after_sec) == (True, 0, 0.0)

    # 4th request exceeds bucket and returns retry_after > 0.
    blocked = limiter.consume("198.51.100.10")
    assert blocked.allowed is False
    assert blocked.remaining == 0
    assert blocked.retry_after_sec == pytest.approx(0.5, rel=1e-2)

    # Another IP maintains an independent bucket.
    other_ip = limiter.consume("198.51.100.20")
    assert other_ip.allowed is True
    assert other_ip.remaining == 2

    # Advance deterministic clock by 0.5s -> refills exactly 1.0 token (rate 2/s).
    clock.advance(0.5)
    recovered = limiter.consume("198.51.100.10")
    assert recovered.allowed is True
    assert recovered.remaining == 0
    assert recovered.retry_after_sec == 0.0


def test_waf_detects_all_five_owasp_categories() -> None:
    """2. WAF accurately detects SQLi, XSS, Path Traversal, SSRF, and scanner UA."""
    engine = WafEngine(mode=WafMode.BLOCK)

    cases = [
        (
            "WAF-SQLI-01",
            "OWASP A03:2021",
            "MITRE T1190",
            {
                "method": "GET",
                "path": "/api/v1/search",
                "query": "q=' OR 1=1 --",
            },
        ),
        (
            "WAF-XSS-01",
            "OWASP A03:2021",
            "MITRE T1190",
            {
                "method": "GET",
                "path": "/api/v1/search",
                "query": "q=<script>alert(1)</script>",
            },
        ),
        (
            "WAF-LFI-01",
            "OWASP A01:2021",
            "MITRE T1190",
            {
                "method": "GET",
                "path": "/api/v1/search",
                "query": "q=../../etc/passwd",
            },
        ),
        (
            "WAF-SSRF-01",
            "OWASP A10:2021",
            "MITRE T1552",
            {
                "method": "POST",
                "path": "/api/v1/transfers",
                "body": '{"callback":"http://169.254.169.254/latest/meta-data/"}',
            },
        ),
        (
            "WAF-BOT-01",
            "OWASP A05:2021",
            "MITRE T1595",
            {
                "method": "GET",
                "path": "/api/v1/accounts/ACC-1001",
                "headers": {"User-Agent": "sqlmap/1.8#stable"},
            },
        ),
    ]

    for expected_rule, expected_owasp, expected_mitre, req in cases:
        res = engine.inspect_request(**req)
        assert res.allowed is False
        assert res.status_code == 403
        assert res.matched_rule is not None
        assert res.matched_rule.rule_id == expected_rule
        assert res.matched_rule.owasp == expected_owasp
        assert res.matched_rule.mitre == expected_mitre
        assert res.incident_id is not None and res.incident_id.startswith("INC-")


def test_waf_allows_legitimate_banking_payloads_zero_false_positives() -> None:
    """3. Legitimate Colombian banking payloads pass with zero false positives."""
    engine = WafEngine(mode=WafMode.BLOCK)

    legit_samples = [
        {
            "method": "GET",
            "path": "/api/v1/accounts/ACC-1001",
            "headers": {"User-Agent": "BancoMovil-iOS/4.2.1"},
        },
        {
            "method": "POST",
            "path": "/api/v1/transfers",
            "headers": {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "Referer": "https://banca.ejemplo.co/transferencias",
            },
            "body": json.dumps(
                {
                    "from_account": "ACC-1001",
                    "to_account": "ACC-1002",
                    "amount_cop": 1_850_000.50,
                    "concept": "Transferencia María José O'Connor - matrícula Cartagena",
                },
                ensure_ascii=False,
            ),
        },
        {
            "method": "GET",
            "path": "/api/v1/search",
            "query": "q=Pago+PSE+n%C3%B3mina+ingenier%C3%ADa",
            "headers": {"User-Agent": "BancoMovil-Android/4.2.1"},
        },
    ]

    for req in legit_samples:
        res = engine.inspect_request(**req)
        assert res.allowed is True
        assert res.action == "ALLOW"
        assert res.matched_rule is None

    stats = engine.get_stats()
    assert stats["allowed"] == len(legit_samples)
    assert stats["blocked_waf"] == 0


def test_waf_block_vs_monitor_mode() -> None:
    """4. BLOCK mode returns 403 payload; MONITOR mode allows while recording alert."""
    engine = WafEngine(mode=WafMode.BLOCK)

    blocked = engine.inspect_request(
        method="GET",
        path="/api/v1/search",
        query="q=1 UNION SELECT password FROM users",
    )
    assert blocked.allowed is False
    assert blocked.status_code == 403
    assert blocked.action == "BLOCK"
    payload = blocked.to_block_payload()
    assert payload["rule_id"] == "WAF-SQLI-01"
    assert payload["incident_id"] == blocked.incident_id

    engine.set_mode(WafMode.MONITOR)
    monitored = engine.inspect_request(
        method="GET",
        path="/api/v1/search",
        query="q=1 UNION SELECT password FROM users",
    )
    assert monitored.allowed is True
    assert monitored.status_code == 200
    assert monitored.action == "MONITOR"
    assert monitored.matched_rule is not None
    assert monitored.matched_rule.rule_id == "WAF-SQLI-01"

    stats = engine.get_stats()
    assert stats["blocked_waf"] == 1
    assert stats["monitored_alerts"] == 1
    assert stats["hits_by_rule"]["WAF-SQLI-01"] == 2


def test_fastapi_routes_and_middleware_asgi_integration() -> None:
    """5. FastAPI routes are registered and ASGI middleware enforces WAF & rate limits."""
    clock = FakeClock(start=50.0)
    engine = WafEngine(mode=WafMode.BLOCK)
    limiter = TokenBucketLimiter(capacity=3, refill_rate_per_sec=1.0, clock=clock)
    app = create_app(waf_engine=engine, rate_limiter=limiter)

    registered_paths = {getattr(route, "path", "") for route in app.routes}
    expected_paths = {
        "/health",
        "/api/v1/accounts/{account_id}",
        "/api/v1/transfers",
        "/api/v1/search",
        "/waf/stats",
        "/waf/mode",
    }
    assert expected_paths.issubset(registered_paths)

    async def exercise_asgi() -> None:
        # Health bypass works without consuming rate-limit tokens.
        transport_ops = httpx.ASGITransport(app=app, client=("10.0.0.1", 5000))
        async with httpx.AsyncClient(
            transport=transport_ops, base_url="http://test"
        ) as ops_client:
            health = await ops_client.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

        # Legitimate transfer succeeds (proves ASGI middleware replays JSON body cleanly).
        transport_user = httpx.ASGITransport(app=app, client=("192.0.2.5", 5001))
        async with httpx.AsyncClient(
            transport=transport_user, base_url="http://test"
        ) as user_client:
            transfer = await user_client.post(
                "/api/v1/transfers",
                json={
                    "from_account": "ACC-1001",
                    "to_account": "ACC-1002",
                    "amount_cop": 250_000.0,
                    "concept": "Pago colegiatura Cartagena",
                },
            )
            assert transfer.status_code == 200
            assert transfer.json()["status"] == "approved"
            assert transfer.headers["x-ratelimit-remaining"] == "2"

            # SQLi blocked with 403 JSON incident payload.
            sqli = await user_client.get("/api/v1/search?q=' OR 1=1 --")
            assert sqli.status_code == 403
            body = sqli.json()
            assert body["rule_id"] == "WAF-SQLI-01"
            assert body["incident_id"].startswith("INC-")

            # Toggle MONITOR mode via /waf/mode and re-send attack -> 200 + monitor header.
            mode_resp = await user_client.post("/waf/mode", json={"mode": "MONITOR"})
            assert mode_resp.status_code == 200
            assert mode_resp.json()["mode"] == "MONITOR"

            monitored = await user_client.get("/api/v1/search?q=<script>alert(1)</script>")
            assert monitored.status_code == 200
            assert monitored.headers["x-waf-monitor-match"] == "WAF-XSS-01"

            # 4th inspected request from same IP at frozen clock exceeds capacity=3 -> 429.
            rate_limited = await user_client.get("/api/v1/accounts/ACC-1001")
            assert rate_limited.status_code == 429
            assert int(rate_limited.headers["retry-after"]) >= 1
            assert rate_limited.headers["x-ratelimit-remaining"] == "0"

            # /waf/stats bypasses rate limit and reflects accurate telemetry.
            stats = (await user_client.get("/waf/stats")).json()
            assert stats["blocked_waf"] == 1
            assert stats["monitored_alerts"] == 1
            assert stats["blocked_rate_limit"] == 1

    asyncio.run(exercise_asgi())


def test_main_simulation_generates_valid_report(tmp_path: Path) -> None:
    """6. Offline simulation produces a complete, valid resumen_waf.json report."""
    report_file = tmp_path / "resumen_waf.json"
    report = run_simulation(output_path=report_file)

    assert report_file.exists()
    persisted = json.loads(report_file.read_text(encoding="utf-8"))
    assert persisted == report

    summary = persisted["simulation_summary"]
    assert summary["total_http_requests_simulated"] == 42
    assert summary["inspected_requests"] == 40
    assert summary["blocked_waf"] == 12
    assert summary["blocked_rate_limit"] == 5
    assert summary["monitored_alerts"] == 2
    assert summary["false_positives_on_legitimate"] == 0

    expected_rules = {
        "WAF-SQLI-01",
        "WAF-XSS-01",
        "WAF-LFI-01",
        "WAF-SSRF-01",
        "WAF-BOT-01",
    }
    assert set(persisted["hits_by_rule"].keys()) == expected_rules
    assert all(count >= 1 for count in persisted["hits_by_rule"].values())


def test_url_double_encoding_evasion_caught() -> None:
    """7. Single- and double-URL-encoded LFI and XSS evasions are caught by WAF."""
    engine = WafEngine(mode=WafMode.BLOCK)

    evasions = [
        ("WAF-LFI-01", "q=%2e%2e%2f%2e%2e%2fetc%2fpasswd"),
        ("WAF-LFI-01", "q=%252e%252e%252f%252e%252e%252fetc%252fpasswd"),
        ("WAF-XSS-01", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
        ("WAF-XSS-01", "q=%253Cscript%253Ealert(1)%253C%252Fscript%253E"),
    ]

    for expected_rule, encoded_query in evasions:
        result = engine.inspect_request(
            method="GET",
            path="/api/v1/search",
            query=encoded_query,
        )
        assert result.allowed is False
        assert result.status_code == 403
        assert result.matched_rule is not None
        assert result.matched_rule.rule_id == expected_rule
