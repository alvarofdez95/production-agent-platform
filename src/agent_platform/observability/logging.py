"""Structured JSON logging with trace/request context correlation and automatic redaction."""

from __future__ import annotations

import json
import logging
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from typing import Any

from agent_platform.observability.audit import redact_secrets_in_text, redact_secrets_in_value

_request_id_var: ContextVar[str | None] = ContextVar("pap_request_id", default=None)
_trace_id_var: ContextVar[str | None] = ContextVar("pap_trace_id", default=None)
_tenant_id_var: ContextVar[str | None] = ContextVar("pap_tenant_id", default=None)
_run_id_var: ContextVar[str | None] = ContextVar("pap_run_id", default=None)


def bind_log_context(
    *,
    request_id: str | None = None,
    trace_id: str | None = None,
    tenant_id: str | None = None,
    run_id: str | None = None,
) -> dict[str, Token[str | None]]:
    """Bind correlation identifiers to the current async task / thread context."""
    tokens: dict[str, Token[str | None]] = {}
    if request_id is not None:
        tokens["request_id"] = _request_id_var.set(request_id)
    if trace_id is not None:
        tokens["trace_id"] = _trace_id_var.set(trace_id)
    if tenant_id is not None:
        tokens["tenant_id"] = _tenant_id_var.set(tenant_id)
    if run_id is not None:
        tokens["run_id"] = _run_id_var.set(run_id)
    return tokens


def reset_log_context(tokens: dict[str, Token[str | None]]) -> None:
    """Restore previously bound correlation context tokens cleanly."""
    var_map: dict[str, ContextVar[str | None]] = {
        "request_id": _request_id_var,
        "trace_id": _trace_id_var,
        "tenant_id": _tenant_id_var,
        "run_id": _run_id_var,
    }
    for name, token in tokens.items():
        var = var_map.get(name)
        if var is not None:
            var.reset(token)


def get_log_context() -> dict[str, str | None]:
    """Return the active correlation identifiers for the current execution context."""
    return {
        "request_id": _request_id_var.get(),
        "trace_id": _trace_id_var.get(),
        "tenant_id": _tenant_id_var.get(),
        "run_id": _run_id_var.get(),
    }


class JSONLogFormatter(logging.Formatter):
    """Emits single-line JSON logs with correlation IDs and automatic secret redaction."""

    def __init__(self, *, service_name: str = "production-agent-platform") -> None:
        super().__init__()
        self._service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        ctx = get_log_context()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "service": self._service_name,
            "logger": record.name,
            "message": redact_secrets_in_text(record.getMessage()),
        }
        for key in ("request_id", "trace_id", "tenant_id", "run_id"):
            val = getattr(record, key, None) or ctx.get(key)
            if val is not None:
                payload[key] = str(val)

        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload["fields"] = redact_secrets_in_value(extra_fields)

        if record.exc_info:
            payload["exception"] = redact_secrets_in_text(self.formatException(record.exc_info))

        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_json_logging(
    *,
    service_name: str = "production-agent-platform",
    level: str = "INFO",
    logger_name: str = "agent_platform",
) -> logging.Logger:
    """Attach a structured JSONLogFormatter handler to the platform root logger."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not any(isinstance(handler.formatter, JSONLogFormatter) for handler in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(JSONLogFormatter(service_name=service_name))
        logger.addHandler(handler)
    return logger
