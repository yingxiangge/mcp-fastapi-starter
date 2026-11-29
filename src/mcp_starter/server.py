"""FastAPI + MCP 2.x (MCPServer) dual-transport production server."""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field, ValidationError

from mcp_starter.audit import AuditTracker
from mcp_starter.config import ServerConfig
from mcp_starter.guards import (
    CircuitBreaker,
    CircuitOpenError,
    GuardViolation,
    RateLimitExceeded,
    SlidingWindowRateLimiter,
    validate_public_http_url,
    validate_readonly_sql,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("mcp_starter.server")


class LeadIntakePayload(BaseModel):
    client_name: str = Field(min_length=1, max_length=120)
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    budget_usd: float = Field(ge=0, le=1_000_000)
    summary: str = Field(min_length=5, max_length=2000)
    priority: Literal["low", "medium", "high"] = "medium"


class IncidentReportPayload(BaseModel):
    service: str = Field(min_length=1, max_length=100)
    severity: Literal["P0", "P1", "P2", "P3"]
    message: str = Field(min_length=3, max_length=2000)
    reproducible: bool = True


SCHEMA_REGISTRY: dict[str, type[BaseModel]] = {
    "lead_intake": LeadIntakePayload,
    "incident_report": IncidentReportPayload,
}


class RuntimeState:
    """Holds shared guards, audit tracker, and config for one server instance."""

    def __init__(self, config: ServerConfig, http_transport: httpx.AsyncBaseTransport | None = None):
        self.config = config
        self.started_at = time.monotonic()
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=config.rate_limit_rpm, window_seconds=60.0)
        self.upstream_cb = CircuitBreaker(
            name="upstream_http",
            failure_threshold=config.cb_failure_threshold,
            cooldown_seconds=config.cb_cooldown_seconds,
        )
        self.audit = AuditTracker()
        self.http_transport = http_transport


def build_mcp_server(state: RuntimeState) -> MCPServer:
    """Register typed, policy-guarded tools on an official MCPServer instance."""
    mcp = MCPServer(
        name="mcp-fastapi-starter",
        instructions="Production-hardened MCP tool server with SSRF, SQL read-only, rate-limit, and circuit-breaker gates.",
        version="0.1.0",
    )

    @mcp.tool()
    def health_check() -> dict[str, Any]:
        """Return live server health, uptime, circuit-breaker state, and audit totals."""
        started = time.monotonic()
        result = {
            "status": "ok",
            "uptime_seconds": round(time.monotonic() - state.started_at, 2),
            "circuit_breaker": state.upstream_cb.snapshot(),
            "audit": {
                "total_calls": state.audit.total_calls,
                "total_errors": state.audit.total_errors,
            },
        }
        state.audit.record("health_check", "ok", started, {})
        return result

    @mcp.tool()
    async def fetch_json_api(url: str, timeout_seconds: float = 8.0) -> dict[str, Any]:
        """Fetch JSON from an allowlisted/public HTTP(S) API with SSRF guard, rate limit, and circuit breaker."""
        started = time.monotonic()
        try:
            remaining = state.rate_limiter.check_and_record("fetch_json_api")
            safe_url = validate_public_http_url(url, allowed_hosts=state.config.allowed_hosts)
            state.upstream_cb.allow_request()

            bounded_timeout = max(0.5, min(float(timeout_seconds), 20.0))
            async with httpx.AsyncClient(timeout=bounded_timeout, follow_redirects=False, transport=state.http_transport) as client:
                resp = await client.get(safe_url, headers={"Accept": "application/json"})

            if resp.status_code >= 500:
                state.upstream_cb.record_failure()
                raise RuntimeError(f"Upstream HTTP {resp.status_code}")

            state.upstream_cb.record_success()
            raw_bytes = resp.content
            truncated = len(raw_bytes) > state.config.max_response_bytes
            text_body = raw_bytes[: state.config.max_response_bytes].decode("utf-8", errors="replace")

            parsed_json: Any = None
            if not truncated:
                try:
                    parsed_json = resp.json()
                except ValueError:
                    parsed_json = None

            payload = {
                "ok": resp.is_success,
                "status_code": resp.status_code,
                "url": safe_url,
                "truncated": truncated,
                "rate_limit_remaining": remaining,
                "data": parsed_json if parsed_json is not None else text_body,
            }
            state.audit.record("fetch_json_api", "ok", started, {"url": safe_url, "status_code": resp.status_code})
            return payload
        except (GuardViolation, RateLimitExceeded, CircuitOpenError) as exc:
            state.audit.record("fetch_json_api", "blocked", started, {"url": url}, error=str(exc))
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        except Exception as exc:
            state.upstream_cb.record_failure()
            logger.warning("fetch_json_api upstream error for %s: %s", url, exc)
            state.audit.record("fetch_json_api", "error", started, {"url": url}, error=str(exc))
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}

    @mcp.tool()
    def query_sqlite_readonly(sql: str, max_rows: int = 50) -> dict[str, Any]:
        """Run a validated read-only SELECT/WITH query against the configured SQLite database."""
        started = time.monotonic()
        try:
            state.rate_limiter.check_and_record("query_sqlite_readonly")
            safe_sql = validate_readonly_sql(sql)
            db_path = Path(state.config.sqlite_path) if state.config.sqlite_path else None
            if db_path is None or not db_path.is_file():
                raise FileNotFoundError("SQLite database path is not configured or does not exist.")

            bounded_limit = max(1, min(int(max_rows), 200))
            uri = f"file:{db_path.resolve()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=3.0)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only = ON;")
                cur = conn.execute(safe_sql)
                fetched = cur.fetchmany(bounded_limit + 1)
                truncated = len(fetched) > bounded_limit
                rows = [dict(row) for row in fetched[:bounded_limit]]
            finally:
                conn.close()

            state.audit.record("query_sqlite_readonly", "ok", started, {"sql": safe_sql, "rows": len(rows)})
            return {
                "ok": True,
                "row_count": len(rows),
                "truncated": truncated,
                "rows": rows,
            }
        except (GuardViolation, RateLimitExceeded) as exc:
            state.audit.record("query_sqlite_readonly", "blocked", started, {"sql": sql}, error=str(exc))
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        except Exception as exc:
            logger.warning("query_sqlite_readonly failure: %s", exc)
            state.audit.record("query_sqlite_readonly", "error", started, {"sql": sql}, error=str(exc))
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}

    @mcp.tool()
    def validate_structured_payload(schema_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and normalize an untrusted JSON payload against a registered Pydantic v2 schema."""
        started = time.monotonic()
        try:
            state.rate_limiter.check_and_record("validate_structured_payload")
            model_cls = SCHEMA_REGISTRY.get(schema_name)
            if model_cls is None:
                available = ", ".join(sorted(SCHEMA_REGISTRY))
                raise GuardViolation(f"Unknown schema {schema_name!r}. Available: {available}")

            validated = model_cls.model_validate(payload)
            normalized = validated.model_dump()
            state.audit.record("validate_structured_payload", "ok", started, {"schema_name": schema_name, "payload": normalized})
            return {"ok": True, "schema": schema_name, "normalized": normalized}
        except ValidationError as exc:
            state.audit.record("validate_structured_payload", "invalid", started, {"schema_name": schema_name}, error="validation_error")
            return {"ok": False, "error": "Schema validation failed", "details": json.loads(exc.json())}
        except (GuardViolation, RateLimitExceeded) as exc:
            state.audit.record("validate_structured_payload", "blocked", started, {"schema_name": schema_name}, error=str(exc))
            return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}

    return mcp


def create_app(
    config: ServerConfig | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create FastAPI ASGI application with mounted Streamable HTTP MCP transport and Bearer auth."""
    cfg = config or ServerConfig.from_env()
    if not cfg.allow_unauthenticated and not cfg.api_token:
        raise RuntimeError("MCP_API_TOKEN must be set when MCP_ALLOW_UNAUTHENTICATED is false (fail-closed).")

    state = RuntimeState(cfg, http_transport=http_transport)
    mcp_server = build_mcp_server(state)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", *cfg.allowed_server_hosts],
    )
    mcp_asgi = mcp_server.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
        transport_security=transport_security,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(
        title="mcp-fastapi-starter",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.runtime = state
    app.state.mcp = mcp_server

    @app.middleware("http")
    async def bearer_auth_middleware(request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)

        if not cfg.allow_unauthenticated:
            auth_header = request.headers.get("authorization", "")
            prefix = "Bearer "
            if not auth_header.startswith(prefix):
                return JSONResponse(status_code=401, content={"detail": "Missing Bearer token."})
            presented = auth_header[len(prefix) :].strip()
            if not hmac.compare_digest(presented, cfg.api_token):
                return JSONResponse(status_code=401, content={"detail": "Invalid Bearer token."})

        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "mcp-fastapi-starter",
            "circuit_breaker": state.upstream_cb.snapshot(),
        }

    @app.get("/api/metrics")
    def metrics() -> dict[str, Any]:
        return {
            "uptime_seconds": round(time.monotonic() - state.started_at, 2),
            "total_calls": state.audit.total_calls,
            "total_errors": state.audit.total_errors,
            "circuit_breaker": state.upstream_cb.snapshot(),
            "recent_audit": state.audit.entries[-20:],
        }

    app.mount("/mcp", mcp_asgi)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mcp-fastapi-starter in stdio or HTTP mode.")
    parser.add_argument("--transport", choices=["stdio", "http"], default="http")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    cfg = ServerConfig.from_env()
    if args.transport == "stdio":
        state = RuntimeState(cfg)
        build_mcp_server(state).run(transport="stdio")
    else:
        app = create_app(cfg)
        uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
