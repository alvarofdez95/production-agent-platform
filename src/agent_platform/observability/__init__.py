"""Observability: hash-chained audit logging, OpenTelemetry tracing, JSON logs, and Prometheus."""

from __future__ import annotations

from agent_platform.observability.audit import (
    GENESIS_HASH,
    AuditChainVerification,
    AuditLogger,
    redact_secrets_in_text,
    redact_secrets_in_value,
)
from agent_platform.observability.logging import (
    JSONLogFormatter,
    bind_log_context,
    configure_json_logging,
    get_log_context,
    reset_log_context,
)
from agent_platform.observability.metrics import PlatformMetrics
from agent_platform.observability.telemetry import (
    OTLPHttpSpanExporter,
    TelemetryManager,
    current_trace_id,
)

__all__ = [
    "GENESIS_HASH",
    "AuditChainVerification",
    "AuditLogger",
    "JSONLogFormatter",
    "OTLPHttpSpanExporter",
    "PlatformMetrics",
    "TelemetryManager",
    "bind_log_context",
    "configure_json_logging",
    "current_trace_id",
    "get_log_context",
    "redact_secrets_in_text",
    "redact_secrets_in_value",
    "reset_log_context",
]
