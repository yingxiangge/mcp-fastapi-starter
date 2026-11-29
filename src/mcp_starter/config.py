"""Environment-backed runtime configuration for mcp-fastapi-starter."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_hosts(val: str | None) -> tuple[str, ...]:
    if not val:
        return ()
    return tuple(h.strip().lower() for h in val.split(",") if h.strip())


@dataclass(frozen=True)
class ServerConfig:
    api_token: str = ""
    allow_unauthenticated: bool = False
    sqlite_path: str = ""
    rate_limit_rpm: int = 60
    cb_failure_threshold: int = 3
    cb_cooldown_seconds: float = 30.0
    allowed_hosts: tuple[str, ...] = field(default_factory=tuple)
    allowed_server_hosts: tuple[str, ...] = field(default_factory=tuple)
    max_response_bytes: int = 32_768

    @classmethod
    def from_env(cls) -> "ServerConfig":
        return cls(
            api_token=os.getenv("MCP_API_TOKEN", "").strip(),
            allow_unauthenticated=_parse_bool(os.getenv("MCP_ALLOW_UNAUTHENTICATED"), default=False),
            sqlite_path=os.getenv("MCP_SQLITE_PATH", "").strip(),
            rate_limit_rpm=max(1, int(os.getenv("MCP_RATE_LIMIT_RPM", "60"))),
            cb_failure_threshold=max(1, int(os.getenv("MCP_CB_FAILURE_THRESHOLD", "3"))),
            cb_cooldown_seconds=max(1.0, float(os.getenv("MCP_CB_COOLDOWN_SECONDS", "30.0"))),
            allowed_hosts=_parse_hosts(os.getenv("MCP_ALLOWED_HOSTS")),
            allowed_server_hosts=_parse_hosts(os.getenv("MCP_ALLOWED_SERVER_HOSTS")),
            max_response_bytes=max(1024, int(os.getenv("MCP_MAX_RESPONSE_BYTES", "32768"))),
        )
