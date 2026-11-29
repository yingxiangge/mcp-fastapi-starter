"""End-to-end offline tests for FastAPI auth, metrics, and Streamable HTTP MCP protocol."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from mcp_starter.config import ServerConfig
from mcp_starter.server import create_app


def _make_sample_db(tmp_path: Path) -> Path:
    db_file = tmp_path / "sample.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, status TEXT)")
    conn.executemany(
        "INSERT INTO items (id, name, status) VALUES (?, ?, ?)",
        [(1, "alpha", "active"), (2, "beta", "active"), (3, "gamma", "archived")],
    )
    conn.commit()
    conn.close()
    return db_file


def _mcp_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }


def test_fail_closed_when_token_missing() -> None:
    with pytest.raises(RuntimeError, match="MCP_API_TOKEN"):
        create_app(ServerConfig(api_token="", allow_unauthenticated=False))


def test_bearer_auth_and_health_endpoint(tmp_path: Path) -> None:
    db_file = _make_sample_db(tmp_path)
    app = create_app(ServerConfig(api_token="test-secret-token", sqlite_path=str(db_file)))

    with TestClient(app) as client:
        # /health is open for load-balancer probes
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # Protected endpoints reject missing or wrong tokens
        assert client.get("/api/metrics").status_code == 401
        assert client.get("/api/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post("/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401

        # Valid token succeeds
        metrics = client.get("/api/metrics", headers={"Authorization": "Bearer test-secret-token"})
        assert metrics.status_code == 200
        assert metrics.json()["total_calls"] == 0


def test_mcp_streamable_http_tools_end_to_end(tmp_path: Path) -> None:
    db_file = _make_sample_db(tmp_path)

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.public-example.org":
            return httpx.Response(200, json={"service": "upstream", "ok": True})
        return httpx.Response(503, json={"error": "unavailable"})

    cfg = ServerConfig(
        api_token="test-secret-token",
        sqlite_path=str(db_file),
        allowed_hosts=("api.public-example.org", "failing.public-example.org"),
        cb_failure_threshold=2,
    )
    app = create_app(cfg, http_transport=httpx.MockTransport(mock_handler))
    headers = _mcp_headers("test-secret-token")

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # DNS rebinding protection rejects unexpected Host headers
        rebinding_resp = client.post(
            "/mcp/",
            headers={**headers, "Host": "evil.attacker.com"},
            json={"jsonrpc": "2.0", "id": 0, "method": "tools/list"},
        )
        assert rebinding_resp.status_code == 421
        init_resp = client.post(
            "/mcp/",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert init_resp.status_code == 200
        assert "mcp-fastapi-starter" in init_resp.text

        list_resp = client.post(
            "/mcp/",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert list_resp.status_code == 200
        tool_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
        assert {"health_check", "fetch_json_api", "query_sqlite_readonly", "validate_structured_payload"} <= tool_names

        # 1. Safe SQL query with honest truncation flag
        sql_resp = client.post(
            "/mcp/",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "query_sqlite_readonly",
                    "arguments": {"sql": "SELECT id, name FROM items ORDER BY id", "max_rows": 2},
                },
            },
        )
        assert sql_resp.status_code == 200
        sql_payload = json.loads(sql_resp.json()["result"]["content"][0]["text"])
        assert sql_payload["ok"] is True
        assert sql_payload["row_count"] == 2
        assert sql_payload["truncated"] is True

        # 2. Unsafe SQL write attempt is blocked
        bad_sql_resp = client.post(
            "/mcp/",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "query_sqlite_readonly",
                    "arguments": {"sql": "DROP TABLE items"},
                },
            },
        )
        bad_sql_payload = json.loads(bad_sql_resp.json()["result"]["content"][0]["text"])
        assert bad_sql_payload["ok"] is False
        assert bad_sql_payload["error_type"] == "GuardViolation"

        # 3. SSRF URL is blocked cleanly
        ssrf_resp = client.post(
            "/mcp/",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "fetch_json_api",
                    "arguments": {"url": "http://169.254.169.254/latest/meta-data/"},
                },
            },
        )
        ssrf_payload = json.loads(ssrf_resp.json()["result"]["content"][0]["text"])
        assert ssrf_payload["ok"] is False
        assert ssrf_payload["error_type"] == "GuardViolation"

        # 4. Schema validator normalizes valid payload and rejects invalid email
        val_ok = client.post(
            "/mcp/",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "validate_structured_payload",
                    "arguments": {
                        "schema_name": "lead_intake",
                        "payload": {
                            "client_name": "Acme Corp",
                            "email": "cto@acme.example",
                            "budget_usd": 1500,
                            "summary": "Build FastAPI MCP server with RBAC.",
                            "priority": "high",
                        },
                    },
                },
            },
        )
        val_ok_payload = json.loads(val_ok.json()["result"]["content"][0]["text"])
        assert val_ok_payload["ok"] is True
        assert val_ok_payload["normalized"]["priority"] == "high"
