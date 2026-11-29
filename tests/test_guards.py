"""Bidirectional unit tests for deterministic MCP security and resilience guards."""

from __future__ import annotations

import pytest

from mcp_starter.guards import (
    CircuitBreaker,
    CircuitOpenError,
    GuardViolation,
    RateLimitExceeded,
    SlidingWindowRateLimiter,
    redact_sensitive,
    validate_public_http_url,
    validate_readonly_sql,
)


class FakeClock:
    def __init__(self, start: float = 100.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://example.com/data.json",
        "http://localhost:8080/admin",
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/config",
        "http://my-service.local/api",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(GuardViolation):
        validate_public_http_url(bad_url, resolver=lambda _h: ["93.184.216.34"])


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    with pytest.raises(GuardViolation):
        validate_public_http_url("https://rebind.example.com/data", resolver=lambda _h: ["10.10.0.4"])


def test_ssrf_enforces_host_allowlist_and_allows_public_ip() -> None:
    url = validate_public_http_url(
        "https://api.github.com/zen",
        allowed_hosts=("api.github.com",),
        resolver=lambda _h: ["140.82.121.6"],
    )
    assert url == "https://api.github.com/zen"

    with pytest.raises(GuardViolation):
        validate_public_http_url(
            "https://evil.example.com/hook",
            allowed_hosts=("api.github.com",),
            resolver=lambda _h: ["93.184.216.34"],
        )


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "DROP TABLE users",
        "DELETE FROM orders WHERE id = 1",
        "INSERT INTO logs VALUES ('x')",
        "SELECT 1; DROP TABLE users;",
        "PRAGMA journal_mode = WAL",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "WITH cte AS (SELECT 1) DELETE FROM items",
    ],
)
def test_sql_gate_blocks_writes_and_multistatement(bad_sql: str) -> None:
    with pytest.raises(GuardViolation):
        validate_readonly_sql(bad_sql)


def test_sql_gate_allows_safe_select_and_ignores_keywords_inside_strings() -> None:
    q1 = validate_readonly_sql("SELECT id, name FROM tickets WHERE status = 'delete' LIMIT 10;")
    assert q1 == "SELECT id, name FROM tickets WHERE status = 'delete' LIMIT 10"

    q2 = validate_readonly_sql("WITH active AS (SELECT id FROM accounts WHERE enabled = 1) SELECT * FROM active")
    assert q2.startswith("WITH active AS")


def test_rate_limiter_sliding_window() -> None:
    clk = FakeClock()
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0, clock=clk)
    assert limiter.check_and_record("tool_a") == 1
    assert limiter.check_and_record("tool_a") == 0
    with pytest.raises(RateLimitExceeded):
        limiter.check_and_record("tool_a")

    clk.advance(10.1)
    assert limiter.check_and_record("tool_a") == 1


def test_circuit_breaker_lifecycle() -> None:
    clk = FakeClock()
    cb = CircuitBreaker("upstream", failure_threshold=2, cooldown_seconds=15.0, clock=clk)
    assert cb.state == "CLOSED"

    cb.record_failure()
    assert cb.state == "CLOSED"
    cb.record_failure()
    assert cb.state == "OPEN"

    with pytest.raises(CircuitOpenError):
        cb.allow_request()

    clk.advance(15.1)
    assert cb.state == "HALF_OPEN"
    cb.allow_request()
    cb.record_success()
    assert cb.state == "CLOSED"


def test_redact_sensitive_masks_secrets() -> None:
    out = redact_sensitive({"url": "https://example.com", "api_token": "super-secret-123", "nested": {"password": "pw"}})
    assert out["url"] == "https://example.com"
    assert out["api_token"] == "***REDACTED***"
    assert out["nested"]["password"] == "***REDACTED***"
