"""Unit tests for PG1: PostgreSQL pgvector HNSW, JSONB/BOOLEAN types, pooling, and dialect."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest

from agent_platform.auth import TenantRecord
from agent_platform.config import PlatformSettings
from agent_platform.kb import HybridRetriever
from agent_platform.observability import AuditLogger
from agent_platform.storage import (
    AuditEventRepository,
    CostLedgerEntry,
    CostLedgerRepository,
    CreditNoteRecord,
    CreditNoteRepository,
    PostgresBackend,
    RunRepository,
    SQLiteBackend,
    TenantRepository,
)
from agent_platform.tools import build_default_tool_registry


class _MockPgCursor:
    def __init__(self, row: Any = None, rows: list[Any] | None = None, rowcount: int = 1) -> None:
        self._row = row
        self._rows = rows or []
        self.rowcount = rowcount

    def fetchone(self) -> Any:
        return self._row

    def fetchall(self) -> list[Any]:
        return list(self._rows)


class _MockPgJSONBConn:
    """Simulates psycopg dict_row behavior returning native Python dict for JSONB & bool."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self.audit_rows: list[dict[str, Any]] = []
        self.closed = False

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _MockPgCursor:
        self.executed.append((sql, tuple(params)))
        norm = " ".join(sql.split())
        if norm.startswith("INSERT INTO audit_events"):
            self.audit_rows.append(
                {
                    "event_id": params[0],
                    "tenant_id": params[1],
                    "run_id": params[2],
                    "event_type": params[3],
                    "actor_id": params[4],
                    # Simulate psycopg JSONB auto-deserialization to dict!
                    "payload_json": json.loads(str(params[5])),
                    "prev_event_hash": params[6],
                    "event_hash": params[7],
                    "created_at": datetime.fromisoformat(str(params[8])),
                }
            )
            return _MockPgCursor()
        if "SELECT event_hash FROM audit_events" in norm:
            assert "rowid" not in norm.lower(), "PostgreSQL query must not reference SQLite rowid"
            latest = self.audit_rows[-1] if self.audit_rows else None
            return _MockPgCursor(row={"event_hash": latest["event_hash"]} if latest else None)
        if "FROM audit_events" in norm:
            return _MockPgCursor(rows=self.audit_rows)
        if "FROM agent_runs" in norm and "WHERE tenant_id" in norm:
            return _MockPgCursor(
                row={
                    "run_id": "run_pg_1",
                    "tenant_id": "acme",
                    "agent_id": "research_analyst",
                    "subject_id": "apikey:k1",
                    "status": "completed",
                    "model_used": "mock:deterministic-v1",
                    "prompt": "Q4 sales",
                    # psycopg returns JSONB columns as native dicts!
                    "response_json": {"run_id": "run_pg_1", "status": "completed"},
                    "checkpoint_json": {"step": "paused"},
                    "idempotency_key": None,
                    "total_cost_micro_usd": 120,
                    "created_at": datetime(2026, 12, 29, 12, 0, tzinfo=UTC),
                    "updated_at": datetime(2026, 12, 29, 12, 1, tzinfo=UTC),
                }
            )
        if "c.embedding <=> %s::vector" in norm:
            return _MockPgCursor(
                rows=[
                    {
                        "chunk_id": "chk_pg_1",
                        "doc_id": "doc_pg_1",
                        "tenant_id": "acme",
                        "data_subject_id": None,
                        "heading": "SLA",
                        "content": "Response time is 15 minutes for critical incidents.",
                        "trust_level": "verified_internal",
                        "title": "Acme SLA",
                        "source": "docs/sla.md",
                        "vector_score": 0.91,
                    }
                ]
            )
        return _MockPgCursor()

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def test_postgres_repositories_use_native_booleans_jsonb_and_no_rowid() -> None:
    conn = _MockPgJSONBConn()
    backend = PostgresBackend(
        "postgresql://user:pass@localhost:5432/platform",
        connection_factory=lambda _u: conn,
    )
    try:
        tenants = TenantRepository(backend)
        tenants.create_tenant(TenantRecord(tenant_id="acme", name="Acme", active=True))
        tenant_insert = next(
            params for sql, params in conn.executed if "INSERT INTO tenants" in sql
        )
        assert tenant_insert[3] is True

        ledger = CostLedgerRepository(backend)
        ledger.append_entry(
            "acme",
            CostLedgerEntry(
                entry_id="cl_pg_1",
                run_id="run_pg_1",
                tenant_id="acme",
                agent_id="research_analyst",
                provider="bedrock",
                model="bedrock:eu.anthropic.claude-sonnet-4-6",
                input_tokens=100,
                output_tokens=50,
                cost_micro_usd=1050,
                was_fallback=True,
            ),
        )
        ledger_insert = next(
            params for sql, params in conn.executed if "INSERT INTO cost_ledger" in sql
        )
        assert ledger_insert[11] is True

        # JSONB dicts from psycopg deserialize back into valid JSON strings!
        runs = RunRepository(backend)
        loaded_run = runs.get_run("acme", "run_pg_1")
        assert loaded_run is not None
        assert loaded_run.response_json is not None
        assert json.loads(loaded_run.response_json)["run_id"] == "run_pg_1"
        assert loaded_run.checkpoint_json is not None
        assert json.loads(loaded_run.checkpoint_json)["step"] == "paused"

        # Hash-chained AuditLogger verifies cleanly when psycopg returns JSONB dicts!
        audit = AuditLogger(AuditEventRepository(backend))
        audit.record(
            tenant_id="acme",
            run_id="run_pg_1",
            event_type="run.started",
            actor_id="u1",
            payload={"agent_id": "research_analyst"},
        )
        audit.record(
            tenant_id="acme",
            run_id="run_pg_1",
            event_type="run.completed",
            actor_id="u1",
            payload={"status": "completed"},
        )
        verification = audit.verify_chain("acme")
        assert verification.valid is True
        assert verification.event_count == 2
    finally:
        backend.close()
    assert conn.closed is True


def test_postgres_hybrid_retriever_uses_pgvector_column_and_hnsw_cosine() -> None:
    conn = _MockPgJSONBConn()
    backend = PostgresBackend(
        "postgresql://user:pass@localhost:5432/platform",
        connection_factory=lambda _u: conn,
    )
    try:
        retriever = HybridRetriever(backend)
        doc = retriever.ingest_document(
            "acme",
            title="Acme SLA",
            source="docs/sla.md",
            content="# SLA\nResponse time is 15 minutes for critical incidents.",
        )
        assert doc.chunk_count == 1
        chunk_inserts = [
            (sql, params) for sql, params in conn.executed if "INSERT INTO document_chunks" in sql
        ]
        assert len(chunk_inserts) == 1
        insert_sql, insert_params = chunk_inserts[0]
        assert "embedding_json" not in insert_sql
        assert "%s::vector" in insert_sql
        assert str(insert_params[7]).startswith("[") and str(insert_params[7]).endswith("]")

        hits = retriever.search("acme", "critical incidents response time", top_k=3)
        assert len(hits) == 1
        assert hits[0].doc_id == "doc_pg_1"
        assert hits[0].score > 0
        assert any("c.embedding <=> %s::vector" in sql for sql, _ in conn.executed)

        # ToolRegistry wires SQLGuard with postgres dialect automatically.
        settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
        registry = build_default_tool_registry(backend=backend, settings=settings)
        assert registry.sql_tool._guard._dialect == "postgres"
    finally:
        backend.close()


def test_credit_note_repository_tenant_isolation() -> None:
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        tenants = TenantRepository(backend)
        tenants.create_tenant(TenantRecord(tenant_id="acme", name="Acme"))
        tenants.create_tenant(TenantRecord(tenant_id="beta-corp", name="Beta"))
        with backend.tenant_scoped_session("acme") as session:
            session.execute(
                "INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("cust_acme_01", "acme", "Iberia Robotics", "enterprise", "ES", 180000, "active"),
            )

        repo = CreditNoteRepository(backend)
        repo.create_credit_note(
            "acme",
            CreditNoteRecord(
                credit_note_id="cn_test_01",
                tenant_id="acme",
                customer_id="cust_acme_01",
                company_name="Iberia Robotics",
                amount_eur=150.0,
                reason="SLA credit",
                approved_by_token="apr_1",
            ),
        )
        assert [c.credit_note_id for c in repo.list_credit_notes("acme")] == ["cn_test_01"]
        assert repo.list_credit_notes("beta-corp") == []
        with pytest.raises(ValueError, match="does not match"):
            repo.create_credit_note(
                "beta-corp",
                CreditNoteRecord(
                    credit_note_id="cn_bad",
                    tenant_id="acme",
                    customer_id="cust_acme_01",
                    company_name="Iberia Robotics",
                    amount_eur=10.0,
                    reason="bad",
                ),
            )
    finally:
        backend.close()
