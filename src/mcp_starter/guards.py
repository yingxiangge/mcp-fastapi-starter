"""Deterministic security, resilience, and sanitization guards for MCP tools."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable
from urllib.parse import urlparse


class GuardViolation(ValueError):
    """Raised when an input or target violates deterministic policy gates."""


class RateLimitExceeded(RuntimeError):
    """Raised when a caller or tool exceeds its sliding-window rate limit."""


class CircuitOpenError(RuntimeError):
    """Raised when the upstream circuit breaker is open."""


_SENSITIVE_KEYS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
)


def redact_sensitive(value: Any, depth: int = 0) -> Any:
    """Recursively mask sensitive fields before writing audit logs."""
    if depth > 6:
        return "<truncated>"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in _SENSITIVE_KEYS):
                sanitized[str(k)] = "***REDACTED***"
            else:
                sanitized[str(k)] = redact_sensitive(v, depth + 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [redact_sensitive(item, depth + 1) for item in value[:50]]
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "...<truncated>"
    return value


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_http_url(
    url: str,
    allowed_hosts: tuple[str, ...] = (),
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Validate HTTP(S) URL against SSRF vectors (private/loopback/metadata IPs)."""
    if not isinstance(url, str) or not url.strip():
        raise GuardViolation("URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise GuardViolation(f"Unsupported URL scheme: {parsed.scheme!r}. Only http/https allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise GuardViolation("URL is missing a valid hostname.")

    if hostname in {"localhost", "metadata.google.internal", "metadata"} or hostname.endswith(".local"):
        raise GuardViolation(f"Blocked internal hostname: {hostname!r}")

    if allowed_hosts and hostname not in allowed_hosts:
        raise GuardViolation(f"Host {hostname!r} is not in MCP_ALLOWED_HOSTS allowlist.")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise GuardViolation(f"Blocked non-public IP literal: {hostname}")
        return cleaned

    # DNS resolution check (fail closed on unresolvable or private-IP DNS records)
    resolve_fn = resolver or (
        lambda h: [info[4][0] for info in socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)]
    )
    try:
        resolved_ips = resolve_fn(hostname)
    except OSError as exc:
        raise GuardViolation(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    if not resolved_ips:
        raise GuardViolation(f"DNS resolution returned no addresses for {hostname!r}.")

    for raw_ip in resolved_ips:
        ip_obj = ipaddress.ip_address(raw_ip.split("%")[0])
        if _is_forbidden_ip(ip_obj):
            raise GuardViolation(f"Blocked resolved private/internal IP {raw_ip} for host {hostname!r}.")

    return cleaned


_SQL_FORBIDDEN_KEYWORDS = re.compile(
    r"\b("
    r"insert|update|delete|drop|alter|create|replace|truncate|"
    r"attach|detach|pragma|vacuum|reindex|grant|revoke|exec|execute|call"
    r")\b",
    re.IGNORECASE,
)
_SQL_LINE_COMMENT = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_STRING_LITERAL = re.compile(r"'(?:''|[^'])*'")


def validate_readonly_sql(sql: str) -> str:
    """Enforce single-statement read-only SELECT/WITH SQL queries."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardViolation("SQL query must be a non-empty string.")

    cleaned = sql.strip()
    # Strip comments and string literals before scanning structural tokens
    stripped = _SQL_BLOCK_COMMENT.sub(" ", cleaned)
    stripped = _SQL_LINE_COMMENT.sub(" ", stripped)
    stripped_no_strings = _SQL_STRING_LITERAL.sub(" '' ", stripped).strip()

    # Allow at most one trailing semicolon, never multiple statements
    no_trailing = stripped_no_strings[:-1].strip() if stripped_no_strings.endswith(";") else stripped_no_strings
    if ";" in no_trailing:
        raise GuardViolation("Multiple SQL statements are not permitted.")

    normalized = " ".join(no_trailing.split())
    if not normalized:
        raise GuardViolation("SQL query contains no executable tokens.")

    first_token = normalized.split(" ", 1)[0].upper()
    if first_token not in {"SELECT", "WITH"}:
        raise GuardViolation(f"Only SELECT or WITH queries are permitted (got {first_token!r}).")

    match = _SQL_FORBIDDEN_KEYWORDS.search(normalized)
    if match:
        raise GuardViolation(f"Forbidden write/DDL keyword detected in SQL: {match.group(1).upper()}.")

    return cleaned.rstrip(";").strip()


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float = 60.0, clock: Callable[[], float] | None = None):
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(0.1, window_seconds)
        self._clock = clock or time.monotonic
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str) -> int:
        """Record a call for `key` and return remaining quota, or raise RateLimitExceeded."""
        now = self._clock()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                raise RateLimitExceeded(
                    f"Rate limit exceeded for {key!r}: max {self.max_requests} requests per {self.window_seconds:.0f}s."
                )
            q.append(now)
            return self.max_requests - len(q)


class CircuitBreaker:
    """Three-state circuit breaker (CLOSED -> OPEN -> HALF_OPEN)."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ):
        self.name = name
        self.failure_threshold = max(1, failure_threshold)
        self.cooldown_seconds = max(0.1, cooldown_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._state = "CLOSED"
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_transition_half_open()
            return self._state

    def _maybe_transition_half_open(self) -> None:
        if self._state == "OPEN" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self.cooldown_seconds:
                self._state = "HALF_OPEN"

    def allow_request(self) -> None:
        with self._lock:
            self._maybe_transition_half_open()
            if self._state == "OPEN":
                raise CircuitOpenError(f"Circuit breaker {self.name!r} is OPEN; upstream calls temporarily suspended.")

    def record_success(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._state == "HALF_OPEN" or self._failures >= self.failure_threshold:
                self._state = "OPEN"
                self._opened_at = self._clock()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._maybe_transition_half_open()
            return {
                "name": self.name,
                "state": self._state,
                "failures": self._failures,
                "failure_threshold": self.failure_threshold,
                "cooldown_seconds": self.cooldown_seconds,
            }
