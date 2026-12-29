"""Immutable SHA-256 hash-chained audit logging with automatic secret redaction (AI Act Art. 12)."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict

from agent_platform.auth.models import utc_now, validate_tenant_id
from agent_platform.storage.repositories import AuditEventRecord, AuditEventRepository

GENESIS_HASH = "0" * 64

_SENSITIVE_KEY_RE = re.compile(
    r"(?:api[_-]?key|secret|password|passwd|token|authorization|pepper|signature|hmac)",
    re.IGNORECASE,
)
_PAP_KEY_RE = re.compile(r"\bpap_(?:live|test)_[0-9a-f]{12}_[0-9a-f]{48}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def redact_secrets_in_text(text: str) -> str:
    """Redact platform keys, Bearer headers, and JWTs from free-form log strings."""
    cleaned = _PAP_KEY_RE.sub("[REDACTED_API_KEY]", text)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    return cleaned


def redact_secrets_in_value(value: Any) -> Any:
    """Recursively redact sensitive keys and secret tokens inside structured payloads."""
    if isinstance(value, str):
        return redact_secrets_in_text(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _SENSITIVE_KEY_RE.search(key_str):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = redact_secrets_in_value(item)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [redact_secrets_in_value(item) for item in value]
    return value


def _compute_event_hash(
    *,
    prev_event_hash: str,
    tenant_id: str,
    run_id: str | None,
    event_type: str,
    actor_id: str,
    payload_json: str,
    created_at_iso: str,
) -> str:
    canonical = (
        f"{prev_event_hash}|{tenant_id}|{run_id or ''}|{event_type}|"
        f"{actor_id}|{payload_json}|{created_at_iso}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditChainVerification(BaseModel):
    """Result of verifying cryptographic continuity of a tenant audit trail."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    valid: bool
    event_count: int
    head_hash: str
    broken_at_event_id: str | None = None


class AuditLogger:
    """Writes tenant-scoped SHA-256 hash-chained audit events with secret redaction."""

    def __init__(self, repository: AuditEventRepository, *, enabled: bool = True) -> None:
        self._repo = repository
        self._enabled = enabled
        self._lock = threading.Lock()
        self._last_timestamp: dict[str, datetime] = {}

    @property
    def enabled(self) -> bool:
        return self._enabled

    def record(
        self,
        *,
        tenant_id: str,
        event_type: str,
        actor_id: str,
        payload: dict[str, Any],
        run_id: str | None = None,
        now: datetime | None = None,
    ) -> AuditEventRecord:
        """Redact sensitive fields, chain against the previous SHA-256 hash, and persist."""
        validated_tenant = validate_tenant_id(tenant_id)
        created_at = (now or utc_now()).astimezone(UTC)
        sanitized = redact_secrets_in_value(payload)
        payload_json = json.dumps(
            sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )

        with self._lock:
            created_at = (now or utc_now()).astimezone(UTC)
            if now is None:
                prev_ts = self._last_timestamp.get(validated_tenant)
                if prev_ts is not None and created_at <= prev_ts:
                    created_at = prev_ts + timedelta(microseconds=1)
                self._last_timestamp[validated_tenant] = created_at
            prev_hash = (
                self._repo.get_latest_hash(validated_tenant) if self._enabled else None
            ) or GENESIS_HASH
            event_hash = _compute_event_hash(
                prev_event_hash=prev_hash,
                tenant_id=validated_tenant,
                run_id=run_id,
                event_type=event_type,
                actor_id=actor_id,
                payload_json=payload_json,
                created_at_iso=created_at.isoformat(),
            )
            record = AuditEventRecord(
                event_id=f"aud_{uuid.uuid4().hex[:16]}",
                tenant_id=validated_tenant,
                run_id=run_id,
                event_type=event_type,
                actor_id=actor_id,
                payload_json=payload_json,
                prev_event_hash=prev_hash,
                event_hash=event_hash,
                created_at=created_at,
            )
            if self._enabled:
                self._repo.append_event(validated_tenant, record)
            return record

    def list_events(self, tenant_id: str, *, run_id: str | None = None) -> list[AuditEventRecord]:
        """Return ordered audit events strictly scoped to `tenant_id`."""
        return self._repo.list_events(tenant_id, run_id=run_id)

    def verify_chain(self, tenant_id: str) -> AuditChainVerification:
        """Verify end-to-end SHA-256 chain integrity for all audit events of `tenant_id`."""
        validated_tenant = validate_tenant_id(tenant_id)
        events = self._repo.list_events(validated_tenant)
        expected_prev = GENESIS_HASH
        for event in events:
            if event.prev_event_hash != expected_prev:
                return AuditChainVerification(
                    tenant_id=validated_tenant,
                    valid=False,
                    event_count=len(events),
                    head_hash=expected_prev,
                    broken_at_event_id=event.event_id,
                )
            recomputed = _compute_event_hash(
                prev_event_hash=event.prev_event_hash,
                tenant_id=event.tenant_id,
                run_id=event.run_id,
                event_type=event.event_type,
                actor_id=event.actor_id,
                payload_json=event.payload_json,
                created_at_iso=event.created_at.astimezone(UTC).isoformat(),
            )
            if recomputed != event.event_hash:
                return AuditChainVerification(
                    tenant_id=validated_tenant,
                    valid=False,
                    event_count=len(events),
                    head_hash=expected_prev,
                    broken_at_event_id=event.event_id,
                )
            expected_prev = event.event_hash

        return AuditChainVerification(
            tenant_id=validated_tenant,
            valid=True,
            event_count=len(events),
            head_hash=expected_prev,
        )
