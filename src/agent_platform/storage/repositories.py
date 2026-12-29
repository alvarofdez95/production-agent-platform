"""Tenant-isolated repositories for tenants, API keys, runs, cost ledger, and audit events."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent_platform.auth.models import (
    APIKeyRecord,
    Role,
    TenantQuota,
    TenantRecord,
    utc_now,
    validate_tenant_id,
)
from agent_platform.storage.database import DatabaseBackend


def _to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _from_iso(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)
    parsed = datetime.fromisoformat(value)
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _as_json_text(value: Any) -> str | None:
    """Normalize SQLite TEXT JSON or PostgreSQL JSONB dict/list back to canonical JSON text."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _require_dt(value: str | datetime | None) -> datetime:
    parsed = _from_iso(value)
    if parsed is None:
        raise ValueError("Expected non-null datetime value")
    return parsed


class RunRecord(BaseModel):
    """Persisted agent run state."""

    model_config = ConfigDict(frozen=True)

    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str
    agent_id: str = Field(min_length=1, max_length=64)
    subject_id: str = Field(min_length=1, max_length=128)
    status: str = Field(min_length=1, max_length=32)
    model_used: str = Field(min_length=1, max_length=128)
    prompt: str
    response_json: str | None = None
    checkpoint_json: str | None = None
    idempotency_key: str | None = None
    total_cost_micro_usd: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class ApprovalRecord(BaseModel):
    """Persisted Human-in-the-Loop approval request linked to a paused run."""

    model_config = ConfigDict(frozen=True)

    approval_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str
    tool_name: str = Field(min_length=1, max_length=80)
    canonical_args_json: str
    args_sha256: str = Field(min_length=64, max_length=64)
    hmac_token: str = Field(min_length=64, max_length=128)
    status: str = Field(default="pending", min_length=1, max_length=32)
    requested_by: str = Field(min_length=1, max_length=128)
    decided_by: str | None = None
    decision_reason: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    decided_at: datetime | None = None

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class CostLedgerEntry(BaseModel):
    """Immutable cost ledger row denominated in integer micro-USD."""

    model_config = ConfigDict(frozen=True)

    entry_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str
    agent_id: str = Field(min_length=1, max_length=64)
    provider: str = Field(min_length=1, max_length=32)
    model: str = Field(min_length=1, max_length=128)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    cached_tokens: int = Field(default=0, ge=0)
    cost_micro_usd: int = Field(ge=0)
    latency_ms: int = Field(default=0, ge=0)
    was_fallback: bool = False
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class AuditEventRecord(BaseModel):
    """Hash-chained immutable audit log record aligned with AI Act Art. 12."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(min_length=1, max_length=64)
    tenant_id: str
    run_id: str | None = None
    event_type: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(min_length=1, max_length=128)
    payload_json: str
    prev_event_hash: str = Field(min_length=64, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class CreditNoteRecord(BaseModel):
    """Persisted HITL-authorized customer credit note protected by tenant RLS."""

    model_config = ConfigDict(frozen=True)

    credit_note_id: str = Field(min_length=1, max_length=64)
    tenant_id: str
    customer_id: str = Field(min_length=1, max_length=64)
    company_name: str = Field(min_length=1, max_length=200)
    amount_eur: float = Field(gt=0.0)
    reason: str = Field(min_length=1, max_length=500)
    approved_by_token: str | None = None
    status: str = Field(default="issued", min_length=1, max_length=32)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class TenantRepository:
    """Persistence for tenant registry and per-tenant budget/rate quotas."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    def create_tenant(
        self, tenant: TenantRecord, *, quota: TenantQuota | None = None
    ) -> TenantRecord:
        with self._backend.platform_session() as session:
            session.execute(
                """
                INSERT INTO tenants (tenant_id, name, budget_tier, active, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    name = excluded.name,
                    budget_tier = excluded.budget_tier,
                    active = excluded.active
                """,
                (
                    tenant.tenant_id,
                    tenant.name,
                    tenant.budget_tier,
                    bool(tenant.active),
                    tenant.created_at.isoformat(),
                ),
            )
        effective_quota = quota or TenantQuota(tenant_id=tenant.tenant_id)
        self.upsert_quota(effective_quota)
        return tenant

    def get_tenant(self, tenant_id: str) -> TenantRecord | None:
        validated = validate_tenant_id(tenant_id)
        with self._backend.platform_session() as session:
            row = session.fetchone(
                "SELECT tenant_id, name, budget_tier, active, created_at "
                "FROM tenants WHERE tenant_id = ?",
                (validated,),
            )
        if row is None:
            return None
        return TenantRecord(
            tenant_id=str(row["tenant_id"]),
            name=str(row["name"]),
            budget_tier=str(row["budget_tier"]),
            active=bool(row["active"]),
            created_at=_require_dt(row["created_at"]),
        )

    def list_tenants(self) -> list[TenantRecord]:
        with self._backend.platform_session() as session:
            rows = session.fetchall(
                "SELECT tenant_id, name, budget_tier, active, created_at "
                "FROM tenants ORDER BY tenant_id ASC"
            )
        return [
            TenantRecord(
                tenant_id=str(row["tenant_id"]),
                name=str(row["name"]),
                budget_tier=str(row["budget_tier"]),
                active=bool(row["active"]),
                created_at=_require_dt(row["created_at"]),
            )
            for row in rows
        ]

    def upsert_quota(self, quota: TenantQuota) -> TenantQuota:
        with self._backend.tenant_scoped_session(quota.tenant_id) as session:
            session.execute(
                """
                INSERT INTO tenant_quotas (
                    tenant_id, daily_budget_micro_usd, monthly_budget_micro_usd,
                    max_run_cost_micro_usd, rate_limit_requests, rate_limit_window_seconds,
                    alert_threshold_pct, allowed_models_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    daily_budget_micro_usd = excluded.daily_budget_micro_usd,
                    monthly_budget_micro_usd = excluded.monthly_budget_micro_usd,
                    max_run_cost_micro_usd = excluded.max_run_cost_micro_usd,
                    rate_limit_requests = excluded.rate_limit_requests,
                    rate_limit_window_seconds = excluded.rate_limit_window_seconds,
                    alert_threshold_pct = excluded.alert_threshold_pct,
                    allowed_models_json = excluded.allowed_models_json,
                    updated_at = excluded.updated_at
                """,
                (
                    session.tenant_id,
                    quota.daily_budget_micro_usd,
                    quota.monthly_budget_micro_usd,
                    quota.max_run_cost_micro_usd,
                    quota.rate_limit_requests,
                    quota.rate_limit_window_seconds,
                    quota.alert_threshold_pct,
                    json.dumps(list(quota.allowed_models)),
                    quota.updated_at.isoformat(),
                ),
            )
        return quota

    def get_quota(self, tenant_id: str) -> TenantQuota | None:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            row = session.fetchone(
                """
                SELECT tenant_id, daily_budget_micro_usd, monthly_budget_micro_usd,
                       max_run_cost_micro_usd, rate_limit_requests, rate_limit_window_seconds,
                       alert_threshold_pct, allowed_models_json, updated_at
                FROM tenant_quotas WHERE tenant_id = ?
                """,
                (session.tenant_id,),
            )
        if row is None:
            return None
        raw_models = row["allowed_models_json"]
        parsed_models = json.loads(raw_models) if isinstance(raw_models, str) else raw_models
        return TenantQuota(
            tenant_id=str(row["tenant_id"]),
            daily_budget_micro_usd=int(row["daily_budget_micro_usd"]),
            monthly_budget_micro_usd=int(row["monthly_budget_micro_usd"]),
            max_run_cost_micro_usd=int(row["max_run_cost_micro_usd"]),
            rate_limit_requests=int(row["rate_limit_requests"]),
            rate_limit_window_seconds=int(row["rate_limit_window_seconds"]),
            alert_threshold_pct=int(row["alert_threshold_pct"]),
            allowed_models=tuple(str(item) for item in parsed_models),
            updated_at=_require_dt(row["updated_at"]),
        )


class APIKeyRepository:
    """Tenant-isolated API key persistence storing only hashed digests."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> APIKeyRecord:
        return APIKeyRecord(
            key_id=str(row["key_id"]),
            tenant_id=str(row["tenant_id"]),
            name=str(row["name"]),
            role=Role(str(row["role"])),
            prefix=str(row["prefix"]),
            key_hash=str(row["key_hash"]),
            created_at=_require_dt(row["created_at"]),
            expires_at=_from_iso(row["expires_at"]),
            revoked_at=_from_iso(row["revoked_at"]),
            last_used_at=_from_iso(row["last_used_at"]),
        )

    def store_key(self, record: APIKeyRecord) -> APIKeyRecord:
        with self._backend.tenant_scoped_session(record.tenant_id) as session:
            session.execute(
                """
                INSERT INTO api_keys (
                    key_id, tenant_id, name, role, prefix, key_hash,
                    created_at, expires_at, revoked_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.key_id,
                    session.tenant_id,
                    record.name,
                    record.role.value,
                    record.prefix,
                    record.key_hash,
                    record.created_at.isoformat(),
                    _to_iso(record.expires_at),
                    _to_iso(record.revoked_at),
                    _to_iso(record.last_used_at),
                ),
            )
        return record

    def get_by_key_id_for_auth(self, key_id: str) -> APIKeyRecord | None:
        with self._backend.platform_session(auth_lookup=True) as session:
            row = session.fetchone(
                """
                SELECT key_id, tenant_id, name, role, prefix, key_hash,
                       created_at, expires_at, revoked_at, last_used_at
                FROM api_keys WHERE key_id = ?
                """,
                (key_id,),
            )
        return self._row_to_record(row) if row is not None else None

    def list_keys(self, tenant_id: str) -> list[APIKeyRecord]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            rows = session.fetchall(
                """
                SELECT key_id, tenant_id, name, role, prefix, key_hash,
                       created_at, expires_at, revoked_at, last_used_at
                FROM api_keys
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (session.tenant_id,),
            )
        return [self._row_to_record(row) for row in rows]

    def revoke_key(
        self, tenant_id: str, key_id: str, *, revoked_at: datetime | None = None
    ) -> bool:
        timestamp = (revoked_at or utc_now()).isoformat()
        with self._backend.tenant_scoped_session(tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE api_keys
                SET revoked_at = ?
                WHERE tenant_id = ? AND key_id = ? AND revoked_at IS NULL
                """,
                (timestamp, session.tenant_id, key_id),
            )
            return cursor.rowcount > 0

    def touch_last_used(self, key_id: str, used_at: datetime) -> None:
        with self._backend.platform_session(auth_lookup=True) as session:
            session.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                (used_at.isoformat(), key_id),
            )


class RunRepository:
    """Tenant-scoped persistence for agent runs and idempotency keys."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    @staticmethod
    def _row_to_run(row: dict[str, Any]) -> RunRecord:
        return RunRecord(
            run_id=str(row["run_id"]),
            tenant_id=str(row["tenant_id"]),
            agent_id=str(row["agent_id"]),
            subject_id=str(row["subject_id"]),
            status=str(row["status"]),
            model_used=str(row["model_used"]),
            prompt=str(row["prompt"]),
            response_json=_as_json_text(row["response_json"]),
            checkpoint_json=_as_json_text(row["checkpoint_json"]),
            idempotency_key=(
                str(row["idempotency_key"]) if row["idempotency_key"] is not None else None
            ),
            total_cost_micro_usd=int(row["total_cost_micro_usd"]),
            created_at=_require_dt(row["created_at"]),
            updated_at=_require_dt(row["updated_at"]),
        )

    def create_run(self, tenant_id: str, run: RunRecord) -> RunRecord:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if run.tenant_id != session.tenant_id:
                raise ValueError("RunRecord tenant_id does not match active tenant session")
            session.execute(
                """
                INSERT INTO agent_runs (
                    run_id, tenant_id, agent_id, subject_id, status, model_used,
                    prompt, response_json, checkpoint_json, idempotency_key,
                    total_cost_micro_usd, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    session.tenant_id,
                    run.agent_id,
                    run.subject_id,
                    run.status,
                    run.model_used,
                    run.prompt,
                    run.response_json,
                    run.checkpoint_json,
                    run.idempotency_key,
                    run.total_cost_micro_usd,
                    run.created_at.isoformat(),
                    run.updated_at.isoformat(),
                ),
            )
        return run

    def get_run(self, tenant_id: str, run_id: str) -> RunRecord | None:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            row = session.fetchone(
                """
                SELECT run_id, tenant_id, agent_id, subject_id, status, model_used,
                       prompt, response_json, checkpoint_json, idempotency_key,
                       total_cost_micro_usd, created_at, updated_at
                FROM agent_runs
                WHERE tenant_id = ? AND run_id = ?
                """,
                (session.tenant_id, run_id),
            )
        return self._row_to_run(row) if row is not None else None

    def get_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> RunRecord | None:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            row = session.fetchone(
                """
                SELECT run_id, tenant_id, agent_id, subject_id, status, model_used,
                       prompt, response_json, checkpoint_json, idempotency_key,
                       total_cost_micro_usd, created_at, updated_at
                FROM agent_runs
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (session.tenant_id, idempotency_key),
            )
        return self._row_to_run(row) if row is not None else None

    def list_runs(self, tenant_id: str, *, limit: int = 50) -> list[RunRecord]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            rows = session.fetchall(
                """
                SELECT run_id, tenant_id, agent_id, subject_id, status, model_used,
                       prompt, response_json, checkpoint_json, idempotency_key,
                       total_cost_micro_usd, created_at, updated_at
                FROM agent_runs
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (session.tenant_id, limit),
            )
        return [self._row_to_run(row) for row in rows]

    def update_run(
        self,
        tenant_id: str,
        run_id: str,
        *,
        status: str,
        model_used: str | None = None,
        response_json: str | None = None,
        checkpoint_json: str | None = None,
        total_cost_micro_usd: int | None = None,
        updated_at: datetime | None = None,
    ) -> bool:
        timestamp = (updated_at or utc_now()).isoformat()
        with self._backend.tenant_scoped_session(tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE agent_runs
                SET status = ?,
                    model_used = COALESCE(?, model_used),
                    response_json = COALESCE(?, response_json),
                    checkpoint_json = ?,
                    total_cost_micro_usd = COALESCE(?, total_cost_micro_usd),
                    updated_at = ?
                WHERE tenant_id = ? AND run_id = ?
                """,
                (
                    status,
                    model_used,
                    response_json,
                    checkpoint_json,
                    total_cost_micro_usd,
                    timestamp,
                    session.tenant_id,
                    run_id,
                ),
            )
            return cursor.rowcount > 0


class ApprovalRepository:
    """Tenant-scoped persistence for signed Human-in-the-Loop approval requests."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> ApprovalRecord:
        canonical_args = _as_json_text(row["canonical_args_json"]) or "{}"
        return ApprovalRecord(
            approval_id=str(row["approval_id"]),
            run_id=str(row["run_id"]),
            tenant_id=str(row["tenant_id"]),
            tool_name=str(row["tool_name"]),
            canonical_args_json=canonical_args,
            args_sha256=str(row["args_sha256"]),
            hmac_token=str(row["hmac_token"]),
            status=str(row["status"]),
            requested_by=str(row["requested_by"]),
            decided_by=str(row["decided_by"]) if row["decided_by"] is not None else None,
            decision_reason=(
                str(row["decision_reason"]) if row["decision_reason"] is not None else None
            ),
            created_at=_require_dt(row["created_at"]),
            expires_at=_require_dt(row["expires_at"]),
            decided_at=_from_iso(row["decided_at"]),
        )

    def create_approval(self, tenant_id: str, record: ApprovalRecord) -> ApprovalRecord:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if record.tenant_id != session.tenant_id:
                raise ValueError("ApprovalRecord tenant_id does not match active tenant session")
            session.execute(
                """
                INSERT INTO tool_approvals (
                    approval_id, run_id, tenant_id, tool_name, canonical_args_json,
                    args_sha256, hmac_token, status, requested_by, decided_by,
                    decision_reason, created_at, expires_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.approval_id,
                    record.run_id,
                    session.tenant_id,
                    record.tool_name,
                    record.canonical_args_json,
                    record.args_sha256,
                    record.hmac_token,
                    record.status,
                    record.requested_by,
                    record.decided_by,
                    record.decision_reason,
                    record.created_at.isoformat(),
                    record.expires_at.isoformat(),
                    _to_iso(record.decided_at),
                ),
            )
        return record

    def get_approval(self, tenant_id: str, approval_id: str) -> ApprovalRecord | None:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            row = session.fetchone(
                """
                SELECT approval_id, run_id, tenant_id, tool_name, canonical_args_json,
                       args_sha256, hmac_token, status, requested_by, decided_by,
                       decision_reason, created_at, expires_at, decided_at
                FROM tool_approvals
                WHERE tenant_id = ? AND approval_id = ?
                """,
                (session.tenant_id, approval_id),
            )
        return self._row_to_record(row) if row is not None else None

    def list_approvals(
        self, tenant_id: str, *, status: str | None = "pending"
    ) -> list[ApprovalRecord]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if status is None:
                rows = session.fetchall(
                    """
                    SELECT approval_id, run_id, tenant_id, tool_name, canonical_args_json,
                           args_sha256, hmac_token, status, requested_by, decided_by,
                           decision_reason, created_at, expires_at, decided_at
                    FROM tool_approvals
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (session.tenant_id,),
                )
            else:
                rows = session.fetchall(
                    """
                    SELECT approval_id, run_id, tenant_id, tool_name, canonical_args_json,
                           args_sha256, hmac_token, status, requested_by, decided_by,
                           decision_reason, created_at, expires_at, decided_at
                    FROM tool_approvals
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC
                    """,
                    (session.tenant_id, status),
                )
        return [self._row_to_record(row) for row in rows]

    def claim_pending_approval(
        self,
        tenant_id: str,
        approval_id: str,
        *,
        claimed_by: str,
    ) -> bool:
        """Atomically transition a pending approval to 'processing' across replicas."""
        with self._backend.tenant_scoped_session(tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE tool_approvals
                SET status = 'processing', decided_by = ?
                WHERE tenant_id = ? AND approval_id = ? AND status = 'pending'
                """,
                (claimed_by, session.tenant_id, approval_id),
            )
            return cursor.rowcount > 0

    def release_processing_claim(self, tenant_id: str, approval_id: str) -> bool:
        """Revert a 'processing' claim back to 'pending' if execution aborted before commit."""
        with self._backend.tenant_scoped_session(tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE tool_approvals
                SET status = 'pending', decided_by = NULL
                WHERE tenant_id = ? AND approval_id = ? AND status = 'processing'
                """,
                (session.tenant_id, approval_id),
            )
            return cursor.rowcount > 0

    def decide_approval(
        self,
        tenant_id: str,
        approval_id: str,
        *,
        status: str,
        decided_by: str,
        decision_reason: str,
        decided_at: datetime | None = None,
    ) -> bool:
        timestamp = (decided_at or utc_now()).isoformat()
        with self._backend.tenant_scoped_session(tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE tool_approvals
                SET status = ?, decided_by = ?, decision_reason = ?, decided_at = ?
                WHERE tenant_id = ? AND approval_id = ? AND status IN ('pending', 'processing')
                """,
                (status, decided_by, decision_reason, timestamp, session.tenant_id, approval_id),
            )
            return cursor.rowcount > 0


class CostLedgerRepository:
    """Tenant-scoped append-only micro-USD cost ledger."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    def append_entry(self, tenant_id: str, entry: CostLedgerEntry) -> CostLedgerEntry:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if entry.tenant_id != session.tenant_id:
                raise ValueError("CostLedgerEntry tenant_id does not match active tenant session")
            session.execute(
                """
                INSERT INTO cost_ledger (
                    entry_id, run_id, tenant_id, agent_id, provider, model,
                    input_tokens, output_tokens, cached_tokens, cost_micro_usd,
                    latency_ms, was_fallback, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.entry_id,
                    entry.run_id,
                    session.tenant_id,
                    entry.agent_id,
                    entry.provider,
                    entry.model,
                    entry.input_tokens,
                    entry.output_tokens,
                    entry.cached_tokens,
                    entry.cost_micro_usd,
                    entry.latency_ms,
                    bool(entry.was_fallback),
                    entry.created_at.isoformat(),
                ),
            )
        return entry

    def sum_cost_micro_usd(self, tenant_id: str, *, since: datetime | None = None) -> int:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if since is None:
                row = session.fetchone(
                    "SELECT COALESCE(SUM(cost_micro_usd), 0) AS total "
                    "FROM cost_ledger WHERE tenant_id = ?",
                    (session.tenant_id,),
                )
            else:
                row = session.fetchone(
                    "SELECT COALESCE(SUM(cost_micro_usd), 0) AS total "
                    "FROM cost_ledger WHERE tenant_id = ? AND created_at >= ?",
                    (session.tenant_id, since.isoformat()),
                )
        return int(row["total"]) if row is not None else 0

    def list_entries(
        self,
        tenant_id: str,
        *,
        since: datetime | None = None,
        limit: int = 500,
    ) -> list[CostLedgerEntry]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if since is None:
                rows = session.fetchall(
                    """
                    SELECT entry_id, run_id, tenant_id, agent_id, provider, model,
                           input_tokens, output_tokens, cached_tokens, cost_micro_usd,
                           latency_ms, was_fallback, created_at
                    FROM cost_ledger
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (session.tenant_id, limit),
                )
            else:
                rows = session.fetchall(
                    """
                    SELECT entry_id, run_id, tenant_id, agent_id, provider, model,
                           input_tokens, output_tokens, cached_tokens, cost_micro_usd,
                           latency_ms, was_fallback, created_at
                    FROM cost_ledger
                    WHERE tenant_id = ? AND created_at >= ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (session.tenant_id, since.isoformat(), limit),
                )
        return [
            CostLedgerEntry(
                entry_id=str(row["entry_id"]),
                run_id=str(row["run_id"]),
                tenant_id=str(row["tenant_id"]),
                agent_id=str(row["agent_id"]),
                provider=str(row["provider"]),
                model=str(row["model"]),
                input_tokens=int(row["input_tokens"]),
                output_tokens=int(row["output_tokens"]),
                cached_tokens=int(row["cached_tokens"]),
                cost_micro_usd=int(row["cost_micro_usd"]),
                latency_ms=int(row["latency_ms"]),
                was_fallback=bool(row["was_fallback"]),
                created_at=_require_dt(row["created_at"]),
            )
            for row in rows
        ]


class AuditEventRepository:
    """Tenant-scoped append-only audit trail repository."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    def append_event(self, tenant_id: str, event: AuditEventRecord) -> AuditEventRecord:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if event.tenant_id != session.tenant_id:
                raise ValueError("AuditEventRecord tenant_id does not match active tenant session")
            session.execute(
                """
                INSERT INTO audit_events (
                    event_id, tenant_id, run_id, event_type, actor_id,
                    payload_json, prev_event_hash, event_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    session.tenant_id,
                    event.run_id,
                    event.event_type,
                    event.actor_id,
                    event.payload_json,
                    event.prev_event_hash,
                    event.event_hash,
                    event.created_at.isoformat(),
                ),
            )
        return event

    def list_events(self, tenant_id: str, *, run_id: str | None = None) -> list[AuditEventRecord]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if run_id is None:
                rows = session.fetchall(
                    """
                    SELECT event_id, tenant_id, run_id, event_type, actor_id,
                           payload_json, prev_event_hash, event_hash, created_at
                    FROM audit_events
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC
                    """,
                    (session.tenant_id,),
                )
            else:
                rows = session.fetchall(
                    """
                    SELECT event_id, tenant_id, run_id, event_type, actor_id,
                           payload_json, prev_event_hash, event_hash, created_at
                    FROM audit_events
                    WHERE tenant_id = ? AND run_id = ?
                    ORDER BY created_at ASC
                    """,
                    (session.tenant_id, run_id),
                )
        return [
            AuditEventRecord(
                event_id=str(row["event_id"]),
                tenant_id=str(row["tenant_id"]),
                run_id=str(row["run_id"]) if row["run_id"] is not None else None,
                event_type=str(row["event_type"]),
                actor_id=str(row["actor_id"]),
                payload_json=_as_json_text(row["payload_json"]) or "{}",
                prev_event_hash=str(row["prev_event_hash"]),
                event_hash=str(row["event_hash"]),
                created_at=_require_dt(row["created_at"]),
            )
            for row in rows
        ]

    def get_latest_hash(self, tenant_id: str) -> str | None:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            row = session.fetchone(
                """
                SELECT event_hash
                FROM audit_events
                WHERE tenant_id = ?
                ORDER BY created_at DESC, event_id DESC
                LIMIT 1
                """,
                (session.tenant_id,),
            )
        return str(row["event_hash"]) if row is not None else None


class CreditNoteRepository:
    """Tenant-scoped persistence for HITL-approved customer credit notes."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._backend = backend

    def create_credit_note(self, tenant_id: str, record: CreditNoteRecord) -> CreditNoteRecord:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            if record.tenant_id != session.tenant_id:
                raise ValueError("CreditNoteRecord tenant_id does not match active tenant session")
            session.execute(
                """
                INSERT INTO credit_notes (
                    credit_note_id, tenant_id, customer_id, company_name,
                    amount_eur, reason, approved_by_token, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.credit_note_id,
                    session.tenant_id,
                    record.customer_id,
                    record.company_name,
                    round(record.amount_eur, 2),
                    record.reason,
                    record.approved_by_token,
                    record.status,
                    record.created_at.isoformat(),
                ),
            )
        return record

    def list_credit_notes(self, tenant_id: str, *, limit: int = 100) -> list[CreditNoteRecord]:
        with self._backend.tenant_scoped_session(tenant_id) as session:
            rows = session.fetchall(
                """
                SELECT credit_note_id, tenant_id, customer_id, company_name,
                       amount_eur, reason, approved_by_token, status, created_at
                FROM credit_notes
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (session.tenant_id, limit),
            )
        return [
            CreditNoteRecord(
                credit_note_id=str(row["credit_note_id"]),
                tenant_id=str(row["tenant_id"]),
                customer_id=str(row["customer_id"]),
                company_name=str(row["company_name"]),
                amount_eur=float(row["amount_eur"]),
                reason=str(row["reason"]),
                approved_by_token=(
                    str(row["approved_by_token"]) if row["approved_by_token"] is not None else None
                ),
                status=str(row["status"]),
                created_at=_require_dt(row["created_at"]),
            )
            for row in rows
        ]


class StorageAuthStore:
    """Adapter exposing TenantRepository and APIKeyRepository to Authenticator."""

    def __init__(self, backend: DatabaseBackend) -> None:
        self._tenants = TenantRepository(backend)
        self._keys = APIKeyRepository(backend)

    def get_api_key_for_auth(self, key_id: str) -> APIKeyRecord | None:
        return self._keys.get_by_key_id_for_auth(key_id)

    def get_tenant(self, tenant_id: str) -> TenantRecord | None:
        return self._tenants.get_tenant(tenant_id)

    def get_tenant_quota(self, tenant_id: str) -> TenantQuota | None:
        return self._tenants.get_quota(tenant_id)

    def touch_api_key_last_used(self, key_id: str, used_at: datetime) -> None:
        self._keys.touch_last_used(key_id, used_at)
