"""Tests for multi-tenant repository isolation, PostgreSQL RLS DDL, and DB backends."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_platform.auth import Role, TenantQuota, TenantRecord, generate_api_key
from agent_platform.config import PlatformSettings
from agent_platform.storage import (
    CORE_RLS_TABLES,
    POSTGRES_RLS_TABLES,
    SET_AUTH_LOOKUP_SQL,
    SET_TENANT_CONTEXT_SQL,
    APIKeyRepository,
    AuditEventRecord,
    AuditEventRepository,
    CostLedgerEntry,
    CostLedgerRepository,
    PostgresBackend,
    RunRecord,
    RunRepository,
    SQLiteBackend,
    TenantRepository,
    build_postgres_ddl,
    create_database_backend,
    render_postgres_ddl_sql,
)


class _FakeCursor:
    def __init__(self, row: Any = None, rows: list[Any] | None = None, rowcount: int = 1) -> None:
        self._row = row
        self._rows = rows or []
        self.rowcount = rowcount

    def fetchone(self) -> Any:
        return self._row

    def fetchall(self) -> list[Any]:
        return list(self._rows)


class _FakePostgresConnection:
    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _FakeCursor:
        self.executed.append((sql, tuple(params)))
        if sql.strip().startswith("SELECT 1"):
            return _FakeCursor(row={"ok": 1})
        return _FakeCursor()

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True

    def close(self) -> None:
        self.closed = True


def test_strict_tenant_isolation_across_all_repositories(tmp_path: Path) -> None:
    db_file = tmp_path / "nested" / "platform.sqlite3"
    backend = SQLiteBackend(db_file)
    backend.initialize()
    assert backend.ping() is True

    try:
        tenants = TenantRepository(backend)
        keys = APIKeyRepository(backend)
        runs = RunRepository(backend)
        ledger = CostLedgerRepository(backend)
        audit = AuditEventRepository(backend)

        tenants.create_tenant(
            TenantRecord(tenant_id="acme", name="Acme S.A."),
            quota=TenantQuota(tenant_id="acme", daily_budget_micro_usd=2_000_000),
        )
        tenants.create_tenant(
            TenantRecord(tenant_id="beta-corp", name="Beta Corp"),
            quota=TenantQuota(tenant_id="beta-corp", daily_budget_micro_usd=8_000_000),
        )

        all_tenants = tenants.list_tenants()
        assert [t.tenant_id for t in all_tenants] == ["acme", "beta-corp"]
        acme_quota = tenants.get_quota("acme")
        beta_quota = tenants.get_quota("beta-corp")
        assert acme_quota is not None and acme_quota.daily_budget_micro_usd == 2_000_000
        assert beta_quota is not None and beta_quota.daily_budget_micro_usd == 8_000_000

        # API Keys isolation (including cross-tenant revocation resistance)
        acme_key = generate_api_key(
            tenant_id="acme", name="acme-op", role=Role.OPERATOR, pepper="pep"
        )
        beta_key = generate_api_key(
            tenant_id="beta-corp", name="beta-op", role=Role.OPERATOR, pepper="pep"
        )
        keys.store_key(acme_key.record)
        keys.store_key(beta_key.record)

        assert [k.key_id for k in keys.list_keys("acme")] == [acme_key.record.key_id]
        assert [k.key_id for k in keys.list_keys("beta-corp")] == [beta_key.record.key_id]

        # acme attempting to revoke beta-corp's key MUST fail and leave it active
        assert keys.revoke_key("acme", beta_key.record.key_id) is False
        beta_loaded = keys.get_by_key_id_for_auth(beta_key.record.key_id)
        assert beta_loaded is not None and beta_loaded.revoked_at is None

        # Runs isolation + idempotency scoped per tenant
        acme_run = RunRecord(
            run_id="run-acme-1",
            tenant_id="acme",
            agent_id="research_analyst",
            subject_id="u1",
            status="completed",
            model_used="mock:deterministic-v1",
            prompt="Analyze Q4 margins",
            idempotency_key="shared-idem-key",
            total_cost_micro_usd=1200,
        )
        beta_run = RunRecord(
            run_id="run-beta-1",
            tenant_id="beta-corp",
            agent_id="research_analyst",
            subject_id="u2",
            status="completed",
            model_used="mock:deterministic-v1",
            prompt="Analyze Beta pipeline",
            idempotency_key="shared-idem-key",
            total_cost_micro_usd=3400,
        )
        runs.create_run("acme", acme_run)
        runs.create_run("beta-corp", beta_run)

        assert runs.get_run("acme", "run-acme-1") is not None
        assert runs.get_run("acme", "run-beta-1") is None
        assert runs.get_run("beta-corp", "run-acme-1") is None
        assert [r.run_id for r in runs.list_runs("acme")] == ["run-acme-1"]
        assert [r.run_id for r in runs.list_runs("beta-corp")] == ["run-beta-1"]

        # Same Idempotency-Key resolves independently per tenant
        acme_idem = runs.get_by_idempotency_key("acme", "shared-idem-key")
        beta_idem = runs.get_by_idempotency_key("beta-corp", "shared-idem-key")
        assert acme_idem is not None and acme_idem.run_id == "run-acme-1"
        assert beta_idem is not None and beta_idem.run_id == "run-beta-1"

        # Mismatched tenant write is rejected at repository boundary
        with pytest.raises(ValueError, match="does not match active tenant session"):
            runs.create_run("acme", beta_run)

        # Cost ledger isolation
        t0 = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)
        ledger.append_entry(
            "acme",
            CostLedgerEntry(
                entry_id="cl-1",
                run_id="run-acme-1",
                tenant_id="acme",
                agent_id="research_analyst",
                provider="mock",
                model="mock:deterministic-v1",
                input_tokens=100,
                output_tokens=50,
                cost_micro_usd=1_500,
                created_at=t0,
            ),
        )
        ledger.append_entry(
            "beta-corp",
            CostLedgerEntry(
                entry_id="cl-2",
                run_id="run-beta-1",
                tenant_id="beta-corp",
                agent_id="research_analyst",
                provider="mock",
                model="mock:deterministic-v1",
                input_tokens=200,
                output_tokens=100,
                cost_micro_usd=9_999,
                created_at=t0 + timedelta(hours=1),
            ),
        )
        assert ledger.sum_cost_micro_usd("acme") == 1_500
        assert ledger.sum_cost_micro_usd("beta-corp") == 9_999
        assert ledger.sum_cost_micro_usd("acme", since=t0 + timedelta(minutes=30)) == 0

        # Audit events isolation
        zero_hash = "0" * 64
        event_hash = "a" * 64
        audit.append_event(
            "acme",
            AuditEventRecord(
                event_id="ev-1",
                tenant_id="acme",
                run_id="run-acme-1",
                event_type="run.completed",
                actor_id="u1",
                payload_json='{"ok": true}',
                prev_event_hash=zero_hash,
                event_hash=event_hash,
            ),
        )
        audit.append_event(
            "beta-corp",
            AuditEventRecord(
                event_id="ev-2",
                tenant_id="beta-corp",
                run_id="run-beta-1",
                event_type="run.completed",
                actor_id="u2",
                payload_json='{"ok": true}',
                prev_event_hash=zero_hash,
                event_hash="b" * 64,
            ),
        )
        assert [e.event_id for e in audit.list_events("acme")] == ["ev-1"]
        assert [e.event_id for e in audit.list_events("acme", run_id="run-beta-1")] == []
        assert [e.event_id for e in audit.list_events("beta-corp", run_id="run-beta-1")] == ["ev-2"]
    finally:
        backend.close()


def test_postgres_ddl_generates_pgvector_and_rls_for_all_multi_tenant_tables() -> None:
    statements = build_postgres_ddl(embedding_dim=256)
    full_sql = render_postgres_ddl_sql(embedding_dim=256)

    assert "CREATE EXTENSION IF NOT EXISTS vector;" in statements
    assert "USING hnsw (embedding vector_cosine_ops)" in full_sql
    assert "embedding vector(256) NOT NULL" in full_sql

    for core_table in CORE_RLS_TABLES:
        assert core_table in POSTGRES_RLS_TABLES

    for table in POSTGRES_RLS_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in statements
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in statements
        assert f"CREATE POLICY {table}_tenant_isolation ON {table}" in full_sql
        assert "current_setting('app.current_tenant_id', true)" in full_sql

    # api_keys policy allows auth_lookup GUC for read verification, never for WITH CHECK writes
    assert "current_setting('app.auth_lookup', true) = 'on'" in full_sql

    with pytest.raises(ValueError, match="embedding_dim"):
        build_postgres_ddl(embedding_dim=0)


def test_postgres_backend_applies_rls_context_and_ddl() -> None:
    connections: list[_FakePostgresConnection] = []

    def _factory(_url: str) -> _FakePostgresConnection:
        conn = _FakePostgresConnection()
        connections.append(conn)
        return conn

    backend = PostgresBackend(
        "postgresql://user:pass@localhost:5432/platform",
        connection_factory=_factory,
        pool_size=2,
    )
    assert backend.dialect == "postgres"
    backend.initialize()
    assert connections[-1].committed is True
    # Pooled connection stays open and is reused on subsequent calls.
    assert connections[-1].closed is False
    assert any("ENABLE ROW LEVEL SECURITY" in sql for sql, _ in connections[-1].executed)

    assert backend.ping() is True
    assert len(connections) == 1

    with backend.tenant_scoped_session("acme") as session:
        assert session.tenant_id == "acme"
        assert session.placeholder == "%s"
        assert session.dialect == "postgres"
        session.execute("SELECT * FROM agent_runs WHERE tenant_id = ?", ("acme",))

    tenant_conn = connections[-1]
    assert (SET_TENANT_CONTEXT_SQL, ("acme",)) in tenant_conn.executed
    assert (
        "SELECT * FROM agent_runs WHERE tenant_id = %s",
        ("acme",),
    ) in tenant_conn.executed
    assert tenant_conn.committed is True

    with backend.platform_session(auth_lookup=True) as psession:
        psession.execute("SELECT * FROM api_keys WHERE key_id = ?", ("1234567890ab",))
    auth_conn = connections[-1]
    assert (SET_AUTH_LOOKUP_SQL, ()) in auth_conn.executed

    # Error rolls back and immediately closes the tainted connection without returning to pool.
    with pytest.raises(RuntimeError, match="boom"), backend.tenant_scoped_session("acme"):
        raise RuntimeError("boom")
    assert connections[-1].rolled_back is True
    assert connections[-1].closed is True

    # Next healthy call opens a fresh connection, then close() drains and closes the pool.
    assert backend.ping() is True
    assert len(connections) == 2
    assert connections[-1].closed is False
    backend.close()
    assert connections[-1].closed is True

    with pytest.raises(ValueError, match="database_url"):
        PostgresBackend("   ")
    with pytest.raises(ValueError, match="pool_size"):
        PostgresBackend("postgresql://u:p@localhost/db", pool_size=-1)


def test_create_database_backend_factory(tmp_path: Path) -> None:
    sqlite_settings = PlatformSettings(  # type: ignore[call-arg]
        _env_file=None,
        sqlite_path=str(tmp_path / "factory.sqlite3"),
    )
    sqlite_db = create_database_backend(sqlite_settings)
    assert isinstance(sqlite_db, SQLiteBackend)
    sqlite_db.close()

    pg_settings = PlatformSettings(  # type: ignore[call-arg]
        _env_file=None,
        storage_backend="postgres",
        database_url="postgresql://user:pass@localhost:5432/db",  # type: ignore[arg-type]
    )
    pg_db = create_database_backend(pg_settings)
    assert isinstance(pg_db, PostgresBackend)
