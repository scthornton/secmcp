import json
import logging
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REDACT_KEYS = {"api_key", "password", "secret", "token", "authorization"}

logger = logging.getLogger("secmcp.audit")


@dataclass
class AuditEntry:
    timestamp: str  # ISO 8601 UTC
    server_name: str
    tool_name: str
    parameters: dict[str, Any]  # redacted
    success: bool
    duration_ms: float
    result_summary: str = ""  # first 500 chars for read tools
    result_full: str | None = None  # full output for destructive tools
    error: str | None = None
    caller_id: str | None = None  # from MCP client info if available


def redact_dict(d: dict[str, Any]) -> dict[str, Any]:
    """Deep-redact sensitive values from a dict."""
    redacted = {}
    for key, value in d.items():
        if any(sensitive in key.lower() for sensitive in REDACT_KEYS):
            redacted[key] = "***REDACTED***"
        elif isinstance(value, dict):
            redacted[key] = redact_dict(value)
        else:
            redacted[key] = value
    return redacted


class AuditLogger:
    def __init__(self, server_name: str, log_file: Path | None = None):
        self.server_name = server_name
        self.log_file = log_file

    def log_tool_call(
        self,
        tool_name: str,
        parameters: dict[str, Any],
        success: bool,
        duration_ms: float,
        result_summary: str = "",
        result_full: str | None = None,
        error: str | None = None,
    ) -> None:
        entry = AuditEntry(
            timestamp=datetime.now(UTC).isoformat(),
            server_name=self.server_name,
            tool_name=tool_name,
            parameters=redact_dict(parameters),
            success=success,
            duration_ms=duration_ms,
            result_summary=result_summary[:500],
            result_full=result_full,
            error=error,
        )
        line = json.dumps(asdict(entry), default=str)
        logger.info(line)

        if self.log_file:
            with open(self.log_file, "a") as f:
                f.write(line + "\n")

        # For destructive tools with full output, write to separate file
        if result_full and self.log_file:
            detail_path = self.log_file.with_suffix(".details.jsonl")
            detail = {
                "timestamp": entry.timestamp,
                "tool_name": tool_name,
                "result_full": result_full[:10000],  # cap at 10k chars
            }
            with open(detail_path, "a") as f:
                f.write(json.dumps(detail, default=str) + "\n")
