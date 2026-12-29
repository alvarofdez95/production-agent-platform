"""Live PostgreSQL 16 (pgvector + NOBYPASSRLS) and Valkey 8 integration tests."""

from __future__ import annotations

import asyncio
import os
from urllib.parse import urlsplit, urlunsplit

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_platform.api import create_app
from agent_platform.auth import (
    Role,
    TenantQuota,
    TenantRecord,
    create_redis_rate_limiter,
    generate_api_key,
)
from agent_platform.config import PlatformSettings
from agent_platform.storage import APIKeyRepository, PostgresBackend, TenantRepository

pytestmark = pytest.mark.postgres


def _replace_url_credentials(url: str, *, username: str, password: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = f":{parsed.port}" if parsed.port else ""
    return urlunsplit((parsed.scheme, f"{username}:{password}@{host}{port}", parsed.path, "", ""))


def _provision_nobypassrls_role(admin_url: str, *, role_name: str, password: str) -> str:
    import psycopg

    with psycopg.connect(admin_url, autocommit=True) as conn:
        exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s",
            (role_name,),
        ).fetchone()
        if exists is None:
            conn.execute(
                f"CREATE ROLE {role_name} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS"
            )
        conn.execute(f"GRANT USAGE ON SCHEMA public TO {role_name}")
        conn.execute(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role_name}"
        )
    return _replace_url_credentials(admin_url, username=role_name, password=password)


async def test_live_postgres16_pgvector_nobypassrls_and_valkey_lua() -> None:
    admin_url = os.environ.get("DATABASE_URL", "").strip()
    redis_url = os.environ.get("REDIS_URL", "").strip()
    if not admin_url:
        pytest.skip("DATABASE_URL not set; skipping live PostgreSQL 16 integration test")

    import psycopg

    # 1. Initialize PostgreSQL 16 schema + pgvector HNSW + FORCE ROW LEVEL SECURITY as admin
    admin_backend = PostgresBackend(admin_url)
    try:
        admin_backend.initialize()
        assert admin_backend.ping() is True
    finally:
        admin_backend.close()

    # 2. Switch to dedicated non-superuser NOBYPASSRLS role (true production RLS enforcement!)
    app_url = _provision_nobypassrls_role(
        admin_url,
        role_name="pap_app_user",
        password="pap_app_user_ci_pass",
    )

    settings = PlatformSettings(
        storage_backend="postgres",
        database_url=SecretStr(app_url),
        redis_url=SecretStr(redis_url) if redis_url else None,
        auth_api_key_pepper=SecretStr("pg-ci-pepper-1234567890"),
        auth_jwt_secret=SecretStr("pg-ci-jwt-secret-1234567890123456"),
        hitl_hmac_secret=SecretStr("pg-ci-hitl-secret-1234567890123456"),
        llm_default_model="mock:deterministic-v1",
    )

    backend = PostgresBackend(app_url)
    try:
        tenants = TenantRepository(backend)
        keys = APIKeyRepository(backend)
        for tid, name in (("acme", "ACME Corp"), ("beta-corp", "Beta Corp")):
            tenants.create_tenant(
                TenantRecord(tenant_id=tid, name=name),
                quota=TenantQuota(
                    tenant_id=tid,
                    rate_limit_requests=200,
                    rate_limit_window_seconds=60,
                    allowed_models=("mock:deterministic-v1", "mock:fallback-v1"),
                ),
            )
        acme_admin = generate_api_key(
            tenant_id="acme",
            name="pg-acme-admin",
            role=Role.TENANT_ADMIN,
            pepper=settings.auth_api_key_pepper.get_secret_value(),
            mode="test",
        )
        beta_op = generate_api_key(
            tenant_id="beta-corp",
            name="pg-beta-op",
            role=Role.OPERATOR,
            pepper=settings.auth_api_key_pepper.get_secret_value(),
            mode="test",
        )
        keys.store_key(acme_admin.record)
        keys.store_key(beta_op.record)

        app = create_app(settings=settings, backend=backend, seed_demo_data=True)
        acme_headers = {"X-API-Key": acme_admin.plaintext_key}
        beta_headers = {"X-API-Key": beta_op.plaintext_key}

        with TestClient(app) as client:
            # A. Readiness probe confirms real PostgreSQL + Valkey connectivity
            ready = client.get("/ready")
            assert ready.status_code == 200
            ready_body = ready.json()
            assert ready_body["status"] == "ready"
            assert ready_body["database_ok"] is True
            if redis_url:
                assert ready_body["redis_ok"] is True

            # B. True PostgreSQL NOBYPASSRLS proof: SELECT WITHOUT WHERE returns ONLY active tenant
            with backend.tenant_scoped_session("acme") as session:
                acme_docs = session.fetchall("SELECT tenant_id, title FROM documents")
                assert len(acme_docs) >= 1
                assert all(row["tenant_id"] == "acme" for row in acme_docs)

            with backend.tenant_scoped_session("beta-corp") as session:
                beta_docs = session.fetchall("SELECT tenant_id, title FROM documents")
                assert len(beta_docs) >= 1
                assert all(row["tenant_id"] == "beta-corp" for row in beta_docs)

            # Attempting cross-tenant INSERT inside acme RLS session MUST fail at PostgreSQL layer
            with (
                pytest.raises(psycopg.errors.InsufficientPrivilege),
                backend.tenant_scoped_session("acme") as session,
            ):
                session.execute(
                    "INSERT INTO customers (customer_id, tenant_id, company_name, segment, "
                    "country, annual_contract_value_eur, status) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    ("cust_rls_violation", "beta-corp", "Forbidden", "ent", "DE", 1, "active"),
                )

            # C. Real pgvector HNSW cosine search + GDPR Art. 17 physical erasure
            ingest = client.post(
                "/v1/kb/documents",
                headers=acme_headers,
                json={
                    "title": "Expediente PGVector GDPR",
                    "source": "crm/pgvector_gdpr.md",
                    "content": "Expediente PGVector DNI 12345678Z cliente soberano Europa.",
                    "data_subject_id": "subj_pg_gdpr",
                    "redact_pii": True,
                },
            )
            assert ingest.status_code == 200

            search_acme = client.post(
                "/v1/kb/search",
                headers=acme_headers,
                json={"query": "Expediente PGVector soberano Europa", "top_k": 5},
            )
            assert search_acme.status_code == 200
            assert search_acme.json()["count"] >= 1
            assert "REDACTED_DNI" in search_acme.text
            assert "12345678Z" not in search_acme.text

            # Beta-corp cannot see acme's pgvector document
            search_beta = client.post(
                "/v1/kb/search",
                headers=beta_headers,
                json={"query": "Expediente PGVector soberano Europa", "top_k": 5},
            )
            assert search_beta.status_code == 200
            beta_hits = search_beta.json()["hits"]
            assert all(hit["tenant_id"] == "beta-corp" for hit in beta_hits)
            assert all("Expediente PGVector" not in hit["title"] for hit in beta_hits)

            erased = client.post(
                "/v1/gdpr/erasure",
                headers=acme_headers,
                json={"data_subject_id": "subj_pg_gdpr"},
            )
            assert erased.status_code == 200
            assert erased.json()["verified_remaining_chunks"] == 0
            assert erased.json()["verified_absent"] is True

            inspected = client.get("/v1/gdpr/subjects/subj_pg_gdpr", headers=acme_headers)
            assert inspected.status_code == 200
            assert inspected.json()["physical_vector_count"] == 0
            assert inspected.json()["gdpr_art17_compliant"] is True

            # D. Full agent run + JSONB audit chain verification + X-RateLimit headers
            run_resp = client.post(
                "/v1/runs",
                headers=acme_headers,
                json={
                    "agent_id": "research_analyst",
                    "prompt": "Analiza las ventas Q4 de Acme y el SLA",
                    "lang": "es",
                },
            )
            assert run_resp.status_code == 200
            assert "X-RateLimit-Limit" in run_resp.headers
            assert "X-Trace-ID" in run_resp.headers

            audit_verify = client.get("/v1/admin/audit/verify", headers=acme_headers)
            assert audit_verify.status_code == 200
            assert audit_verify.json()["valid"] is True
            assert audit_verify.json()["event_count"] >= 2

            # E. HITL pause + approval -> persisted credit note under PostgreSQL RLS + 409 replay
            hitl_run = client.post(
                "/v1/runs",
                headers=acme_headers,
                json={
                    "agent_id": "operations_copilot",
                    "prompt": "Emitir nota de crédito de 180 EUR para cust_acme_01 por SLA",
                    "lang": "es",
                },
            )
            assert hitl_run.status_code == 200
            assert hitl_run.json()["status"] == "awaiting_approval"
            approval_id = hitl_run.json()["pending_approval"]["approval_id"]

            decided = client.post(
                f"/v1/approvals/{approval_id}/decide",
                headers=acme_headers,
                json={"decision": "approve", "reason": "Verified on live PostgreSQL 16"},
            )
            assert decided.status_code == 200
            replay = client.post(
                f"/v1/approvals/{approval_id}/decide",
                headers=acme_headers,
                json={"decision": "approve", "reason": "Duplicate replay"},
            )
            assert replay.status_code == 409

            credit_notes = client.get("/v1/tools/credit-notes", headers=acme_headers)
            assert credit_notes.status_code == 200
            assert any(note["amount_eur"] == 180.0 for note in credit_notes.json()["credit_notes"])
            # Beta-corp sees zero of acme's credit notes under RLS
            beta_notes = client.get("/v1/tools/credit-notes", headers=beta_headers)
            assert beta_notes.status_code == 200
            assert beta_notes.json()["count"] == 0

        # F. Real Valkey 8 atomic Lua sliding-window concurrency check (zero TOCTOU race)
        if redis_url:
            limiter = create_redis_rate_limiter(redis_url)
            try:
                assert await limiter.ping() is True
                results = await asyncio.gather(
                    *(
                        limiter.check(
                            "acme:concurrent-burst",
                            limit=4,
                            window_seconds=30,
                        )
                        for _ in range(10)
                    )
                )
                allowed_count = sum(1 for dec in results if dec.allowed)
                denied_count = sum(1 for dec in results if not dec.allowed)
                assert allowed_count == 4
                assert denied_count == 6
            finally:
                await limiter.close()
    finally:
        backend.close()
