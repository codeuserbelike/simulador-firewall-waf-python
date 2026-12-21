"""FastAPI Protected Banking Gateway wrapped with defensive WAF middleware.

Demonstrates an enterprise AppSec gateway pattern:
1. Liveness probes (``/health``) and control-plane endpoints (``/waf/stats``,
   ``/waf/mode``) bypass request filtering so orchestrators and responders stay
   operational even during an active traffic spike.
2. Cheap O(1) Token Bucket rate limiting executes BEFORE regex WAF inspection
   to prevent volumetric floods from causing CPU/regex exhaustion.
3. A pure ASGI middleware buffers and replays the request body cleanly so
   FastAPI Pydantic models receive the exact payload on allowed requests.
"""

from __future__ import annotations

import math
from typing import Any
import uuid

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from src.rate_limiter import TokenBucketLimiter
from src.waf_engine import WafEngine, WafMode


BYPASS_PATHS: frozenset[str] = frozenset({"/health", "/waf/stats", "/waf/mode"})

# Synthetic in-memory Colombian banking dataset (100% fictitious demo data).
DEMO_ACCOUNTS: dict[str, dict[str, Any]] = {
    "ACC-1001": {
        "account_id": "ACC-1001",
        "holder": "María José Peña",
        "account_type": "Ahorros",
        "currency": "COP",
        "balance_cop": 4_850_000.0,
        "status": "ACTIVE",
    },
    "ACC-1002": {
        "account_id": "ACC-1002",
        "holder": "Carlos O'Connor",
        "account_type": "Corriente",
        "currency": "COP",
        "balance_cop": 12_300_000.0,
        "status": "ACTIVE",
    },
    "ACC-1003": {
        "account_id": "ACC-1003",
        "holder": "Sofía Mendoza",
        "account_type": "Ahorros",
        "currency": "COP",
        "balance_cop": 2_190_000.0,
        "status": "ACTIVE",
    },
}

DEMO_LEDGER: list[dict[str, Any]] = [
    {
        "id": "MOV-001",
        "branch": "Cartagena Centro",
        "concept": "Transferencia PSE matrícula Universidad de Cartagena",
        "amount_cop": 1_850_000.0,
    },
    {
        "id": "MOV-002",
        "branch": "Bogotá Norte",
        "concept": "Pago nómina mensual ingeniería de sistemas",
        "amount_cop": 5_200_000.0,
    },
    {
        "id": "MOV-003",
        "branch": "Medellín Poblado",
        "concept": "Transferencia interbancaria arriendo apartamento",
        "amount_cop": 1_600_000.0,
    },
    {
        "id": "MOV-004",
        "branch": "Barranquilla Prado",
        "concept": "Pago PSE factura energía eléctrica",
        "amount_cop": 245_000.0,
    },
]


class TransferRequest(BaseModel):
    """Pydantic schema for demo banking transfers."""

    from_account: str = Field(..., min_length=4, max_length=32)
    to_account: str = Field(..., min_length=4, max_length=32)
    amount_cop: float = Field(..., gt=0, le=500_000_000)
    concept: str = Field(..., min_length=1, max_length=200)


class WafModeUpdate(BaseModel):
    """Pydantic schema to toggle WAF mode between BLOCK and MONITOR."""

    mode: WafMode


class WafSecurityMiddleware:
    """Pure ASGI middleware enforcing Token-Bucket rate limiting and WAF rules."""

    def __init__(
        self,
        app: ASGIApp,
        waf_engine: WafEngine,
        rate_limiter: TokenBucketLimiter,
        bypass_paths: frozenset[str] = BYPASS_PATHS,
    ) -> None:
        self.app = app
        self.waf_engine = waf_engine
        self.rate_limiter = rate_limiter
        self.bypass_paths = bypass_paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        raw_path_bytes: bytes = scope.get("raw_path", b"")
        raw_path = (
            raw_path_bytes.decode("latin-1", errors="replace")
            if raw_path_bytes
            else path
        )
        # Only bypass exact control-plane / liveness paths (prevents dot-segment bypass).
        if path in self.bypass_paths and raw_path == path:
            await self.app(scope, receive, send)
            return

        method: str = scope.get("method", "GET")
        query_bytes: bytes = scope.get("query_string", b"")
        query_string = query_bytes.decode("latin-1", errors="replace")

        client_tuple = scope.get("client")
        client_ip = client_tuple[0] if client_tuple else "127.0.0.1"

        # Step 1: O(1) Token Bucket rate limit check BEFORE regex inspection.
        rate_decision = self.rate_limiter.consume(client_ip)
        if not rate_decision.allowed:
            incident_id = self.waf_engine.record_rate_limit_block(
                client_ip=client_ip,
                method=method,
                path=path,
                retry_after_sec=rate_decision.retry_after_sec,
            )
            retry_after_header = str(max(1, math.ceil(rate_decision.retry_after_sec)))
            response = JSONResponse(
                status_code=429,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too Many Requests",
                    "incident_id": incident_id,
                    "retry_after_sec": rate_decision.retry_after_sec,
                },
                headers={
                    "Retry-After": retry_after_header,
                    "X-RateLimit-Remaining": "0",
                    "X-WAF-Incident-ID": incident_id,
                },
            )
            await response(scope, receive, send)
            return

        # Step 2: Buffer request body safely so both WAF and FastAPI can read it.
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    body_chunks.append(chunk)
                more_body = message.get("more_body", False)
            else:
                more_body = False
        raw_body = b"".join(body_chunks)
        body_text = raw_body.decode("utf-8", errors="replace")

        # Extract headers cleanly (raw ASGI headers are list[tuple[bytes, bytes]]).
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1", errors="replace")
            headers[name] = value

        # Step 3: Signature-based WAF inspection (use raw_path to retain encodings).
        inspection = self.waf_engine.inspect_request(
            method=method,
            path=raw_path,
            query=query_string,
            headers=headers,
            body=body_text,
            client_ip=client_ip,
        )

        if not inspection.allowed:
            response = JSONResponse(
                status_code=403,
                content=inspection.to_block_payload(),
                headers={
                    "X-WAF-Action": "BLOCK",
                    "X-WAF-Mode": inspection.mode,
                    "X-WAF-Incident-ID": inspection.incident_id or "",
                    "X-RateLimit-Remaining": str(rate_decision.remaining),
                },
            )
            await response(scope, receive, send)
            return

        # Replay buffered body to the downstream FastAPI endpoint.
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {
                    "type": "http.request",
                    "body": raw_body,
                    "more_body": False,
                }
            return {"type": "http.request", "body": b"", "more_body": False}

        # Attach defensive telemetry headers on the outgoing response.
        extra_headers: list[tuple[bytes, bytes]] = [
            (b"x-waf-mode", inspection.mode.encode("latin-1")),
            (
                b"x-ratelimit-remaining",
                str(rate_decision.remaining).encode("latin-1"),
            ),
        ]
        if inspection.action == "MONITOR" and inspection.matched_rule is not None:
            extra_headers.append(
                (
                    b"x-waf-monitor-match",
                    inspection.matched_rule.rule_id.encode("latin-1"),
                )
            )
            if inspection.incident_id:
                extra_headers.append(
                    (b"x-waf-incident-id", inspection.incident_id.encode("latin-1"))
                )

        async def send_with_waf_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                response_headers.extend(extra_headers)
                message = {**message, "headers": response_headers}
            await send(message)

        await self.app(scope, replay_receive, send_with_waf_headers)


def create_app(
    waf_engine: WafEngine | None = None,
    rate_limiter: TokenBucketLimiter | None = None,
) -> FastAPI:
    """Create a configured FastAPI banking gateway protected by the WAF."""
    engine = waf_engine or WafEngine(mode=WafMode.BLOCK)
    limiter = rate_limiter or TokenBucketLimiter(capacity=20, refill_rate_per_sec=5.0)

    application = FastAPI(
        title="FastAPI Banking Gateway + Mini-WAF & Rate Limiter",
        description=(
            "Simulador defensivo de Web Application Firewall (OWASP Top 10 / "
            "MITRE ATT&CK) y Token Bucket Rate Limiter integrado sobre FastAPI."
        ),
        version="1.0.0",
    )

    # Expose engine & limiter on app.state for programmatic inspection and tests.
    application.state.waf_engine = engine
    application.state.rate_limiter = limiter

    application.add_middleware(
        WafSecurityMiddleware,
        waf_engine=engine,
        rate_limiter=limiter,
    )

    @application.get("/health", tags=["Operations"])
    def health_check() -> dict[str, str]:
        """Liveness endpoint bypassed by WAF and rate limiting."""
        return {
            "status": "ok",
            "service": "banking-api-gateway",
            "waf_mode": engine.mode.value,
        }

    @application.get("/api/v1/accounts/{account_id}", tags=["Banking"])
    def get_account(account_id: str) -> dict[str, Any]:
        """Retrieve a synthetic demo bank account by ID."""
        account = DEMO_ACCOUNTS.get(account_id)
        if account is None:
            raise HTTPException(status_code=404, detail="Account not found")
        return account

    @application.post("/api/v1/transfers", tags=["Banking"])
    def create_transfer(transfer: TransferRequest) -> dict[str, Any]:
        """Process a simulated transfer between demo accounts."""
        if transfer.from_account not in DEMO_ACCOUNTS:
            raise HTTPException(status_code=404, detail="Origin account not found")
        if transfer.to_account not in DEMO_ACCOUNTS:
            raise HTTPException(status_code=404, detail="Destination account not found")
        if transfer.from_account == transfer.to_account:
            raise HTTPException(
                status_code=400,
                detail="Origin and destination accounts must differ",
            )

        reference = f"TRX-{uuid.uuid4().hex[:10].upper()}"
        return {
            "status": "approved",
            "reference": reference,
            "from_account": transfer.from_account,
            "to_account": transfer.to_account,
            "amount_cop": transfer.amount_cop,
            "concept": transfer.concept,
        }

    @application.get("/api/v1/search", tags=["Banking"])
    def search_ledger(q: str = Query(..., min_length=1, max_length=200)) -> dict[str, Any]:
        """Search simulated ledger transactions using safe in-memory filtering."""
        needle = q.lower()
        matches = [
            item
            for item in DEMO_LEDGER
            if needle in item["concept"].lower() or needle in item["branch"].lower()
        ]
        return {"query": q, "count": len(matches), "results": matches}

    @application.get("/waf/stats", tags=["WAF Control Plane"])
    def get_waf_stats() -> dict[str, Any]:
        """Return live WAF inspection counters and rate-limiter telemetry."""
        stats = engine.get_stats()
        stats["rate_limiter"] = limiter.snapshot()
        return stats

    @application.post("/waf/mode", tags=["WAF Control Plane"])
    def update_waf_mode(payload: WafModeUpdate) -> dict[str, str]:
        """Switch WAF enforcement dynamically between BLOCK and MONITOR modes."""
        active_mode = engine.set_mode(payload.mode)
        return {"status": "updated", "mode": active_mode.value}

    return application


app = create_app()
