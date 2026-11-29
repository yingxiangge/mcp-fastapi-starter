"""Structured JSON audit logging for MCP tool invocations."""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from mcp_starter.guards import redact_sensitive

logger = logging.getLogger("mcp_starter.audit")


@dataclass
class AuditTracker:
    """In-memory ring buffer + structured logger for tool audit metrics."""

    max_entries: int = 200
    entries: list[dict[str, Any]] = field(default_factory=list)
    total_calls: int = 0
    total_errors: int = 0

    def record(
        self,
        tool: str,
        status: str,
        started_at: float,
        params: dict[str, Any],
        error: str | None = None,
    ) -> dict[str, Any]:
        latency_ms = round((time.monotonic() - started_at) * 1000.0, 2)
        entry = {
            "request_id": uuid.uuid4().hex[:12],
            "tool": tool,
            "status": status,
            "latency_ms": latency_ms,
            "params": redact_sensitive(params),
        }
        if error:
            entry["error"] = error[:300]

        self.total_calls += 1
        if status != "ok":
            self.total_errors += 1

        self.entries.append(entry)
        if len(self.entries) > self.max_entries:
            self.entries = self.entries[-self.max_entries :]

        log_level = logging.INFO if status == "ok" else logging.WARNING
        logger.log(log_level, json.dumps(entry, ensure_ascii=False))
        return entry
