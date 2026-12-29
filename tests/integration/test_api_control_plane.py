"""HTTP integration tests for the FastAPI `/v1` control plane, SSE streaming, and `/console`."""

from __future__ import annotations

import json
import re
from contextlib import ExitStack
from typing import Any

import httpx
from fastapi.testclient import TestClient

from agent_platform import __version__
from agent_platform.api import create_app
from agent_platform.auth import (
    InMemorySlidingWindowRateLimiter,
    Role,
    TenantQuota,
    TenantRecord,
    generate_api_key,
)
from agent_platform.config import PlatformSettings
from agent_platform.storage import APIKeyRepository, SQLiteBackend, TenantRepository


class _TestFixture:
    def __init__(
        self,
        *,
        acme_rate_limit: int = 100,
        acme_daily_budget: int = 5_000_000,
        acme_max_run_budget: int = 500_000,
    ) -> None:
        self.settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
        self.backend = SQLiteBackend(":memory:")
        self.backend.initialize()
        tenants = TenantRepository(self.backend)
        keys = APIKeyRepository(self.backend)

        tenants.create_tenant(
            TenantRecord(tenant_id="acme", name="Acme Industrial S.A.", budget_tier="enterprise"),
            quota=TenantQuota(
                tenant_id="acme",
                daily_budget_micro_usd=acme_daily_budget,
                monthly_budget_micro_usd=max(acme_daily_budget * 10, 50_000_000),
                max_run_cost_micro_usd=acme_max_run_budget,
                rate_limit_requests=acme_rate_limit,
                rate_limit_window_seconds=60,
                allowed_models=("mock:deterministic-v1", "mock:fallback-v1"),
            ),
        )
        tenants.create_tenant(
            TenantRecord(tenant_id="beta-corp", name="Beta Corp Europe", budget_tier="standard"),
            quota=TenantQuota(
                tenant_id="beta-corp",
                daily_budget_micro_usd=5_000_000,
                monthly_budget_micro_usd=50_000_000,
                max_run_cost_micro_usd=500_000,
                rate_limit_requests=100,
                rate_limit_window_seconds=60,
                allowed_models=("mock:deterministic-v1", "mock:fallback-v1"),
            ),
        )

        pepper = self.settings.auth_api_key_pepper.get_secret_value()
        self.keys: dict[str, str] = {}
        for label, tenant, role in (
            ("acme_admin", "acme", Role.TENANT_ADMIN),
            ("acme_op", "acme", Role.OPERATOR),
            ("acme_viewer", "acme", Role.VIEWER),
            ("beta_admin", "beta-corp", Role.TENANT_ADMIN),
            ("beta_op", "beta-corp", Role.OPERATOR),
        ):
            issued = generate_api_key(
                tenant_id=tenant,
                name=label,
                role=role,
                pepper=pepper,
                mode="test",
            )
            keys.store_key(issued.record)
            self.keys[label] = issued.plaintext_key

        self.app = create_app(
            settings=self.settings,
            backend=self.backend,
            rate_limiter=InMemorySlidingWindowRateLimiter(),
            seed_demo_data=True,
        )

    def close(self) -> None:
        self.backend.close()


def _headers(api_key: str, **extra: str) -> dict[str, str]:
    result = {"X-API-Key": api_key}
    result.update(extra)
    return result


def test_system_health_ready_metrics_security_headers_and_error_envelope() -> None:
    fx = _TestFixture()
    try:
        with TestClient(fx.app) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "version": __version__}
            assert "unsafe-inline" not in health.headers["Content-Security-Policy"]
            assert "script-src 'self'" in health.headers["Content-Security-Policy"]
            assert health.headers["X-Content-Type-Options"] == "nosniff"
            assert health.headers["X-Frame-Options"] == "DENY"
            assert health.headers["Referrer-Policy"] == "no-referrer"
            assert health.headers["X-Request-ID"].startswith("req_")

            ready = client.get("/ready")
            assert ready.status_code == 200
            ready_data = ready.json()
            assert ready_data["status"] == "ready"
            assert ready_data["database_ok"] is True
            assert "mock" in ready_data["providers"]

            unauth = client.get("/v1/me")
            assert unauth.status_code == 401
            assert set(unauth.json()["error"].keys()) == {"code", "message", "run_id"}

            oversized = client.post(
                "/v1/runs",
                headers={"Content-Length": "2000000", "X-API-Key": fx.keys["acme_op"]},
                content=b"{}",
            )
            assert oversized.status_code == 413
            assert oversized.json()["error"]["code"] == "payload_too_large"

            bad_payload = client.post(
                "/v1/runs",
                headers=_headers(fx.keys["acme_op"]),
                json={"prompt": ""},
            )
            assert bad_payload.status_code == 422
            assert bad_payload.json()["error"]["code"] == "validation_error"
    finally:
        fx.close()


def test_full_v1_control_plane_and_strict_multi_tenant_isolation() -> None:
    fx = _TestFixture()
    try:
        with TestClient(fx.app) as client:
            acme_admin = _headers(fx.keys["acme_admin"])
            acme_op = _headers(fx.keys["acme_op"])
            acme_viewer = _headers(fx.keys["acme_viewer"])
            beta_admin = _headers(fx.keys["beta_admin"])
            beta_op = _headers(fx.keys["beta_op"])

            # 1. Identity, admin config, and API key management
            me = client.get("/v1/me", headers=acme_op)
            assert me.status_code == 200
            assert me.json()["tenant_id"] == "acme"
            assert me.json()["role"] == "operator"

            cfg = client.get("/v1/admin/config", headers=acme_admin)
            assert cfg.status_code == 200
            assert cfg.json()["audit_logging_enabled"] is True
            assert cfg.json()["ai_act_art50_enabled"] is True
            assert "local-dev-" not in json.dumps(cfg.json())
            assert client.get("/v1/admin/config", headers=acme_op).status_code == 403

            created_key = client.post(
                "/v1/admin/api-keys",
                headers=acme_admin,
                json={"name": "temp-key", "role": "viewer", "mode": "test", "expires_in_days": 7},
            )
            assert created_key.status_code == 200
            new_key_id = created_key.json()["key"]["key_id"]
            assert created_key.json()["api_key"].startswith("pap_test_")
            assert "key_hash" not in json.dumps(created_key.json())

            # Platform admin escalation forbidden for tenant_admin
            assert (
                client.post(
                    "/v1/admin/api-keys",
                    headers=acme_admin,
                    json={"name": "escalate", "role": "platform_admin"},
                ).status_code
                == 403
            )

            keys_list = client.get("/v1/admin/api-keys", headers=acme_admin)
            assert keys_list.status_code == 200
            assert any(k["key_id"] == new_key_id for k in keys_list.json()["keys"])

            # beta-corp cannot revoke acme's key
            assert (
                client.delete(f"/v1/admin/api-keys/{new_key_id}", headers=beta_admin).status_code
                == 404
            )
            assert (
                client.delete(f"/v1/admin/api-keys/{new_key_id}", headers=acme_admin).status_code
                == 200
            )

            # 2. Agents catalog + idempotent runs + run audit trail + cross-tenant isolation
            agents_resp = client.get("/v1/agents", headers=acme_viewer)
            assert agents_resp.status_code == 200
            assert {a["agent_id"] for a in agents_resp.json()["agents"]} == {
                "research_analyst",
                "operations_copilot",
                "compliance_reviewer",
            }

            run_body = {
                "agent_id": "research_analyst",
                "prompt": "Analiza las ventas Q4 de clientes y la política SLA",
                "model": "mock:deterministic-v1",
            }
            run1 = client.post(
                "/v1/runs",
                headers=_headers(fx.keys["acme_op"], **{"Idempotency-Key": "idem-api-1"}),
                json=run_body,
            )
            assert run1.status_code == 200
            run1_data = run1.json()
            assert run1_data["status"] == "completed"
            assert run1_data["citations"]["valid"] is True

            # Idempotency retry returns identical run_id
            run1_retry = client.post(
                "/v1/runs",
                headers=_headers(fx.keys["acme_op"], **{"Idempotency-Key": "idem-api-1"}),
                json=run_body,
            )
            assert run1_retry.status_code == 200
            assert run1_retry.json()["run_id"] == run1_data["run_id"]

            run_id = run1_data["run_id"]
            assert client.get("/v1/runs", headers=acme_viewer).json()["count"] == 1
            assert client.get(f"/v1/runs/{run_id}", headers=acme_viewer).status_code == 200
            audit_resp = client.get(f"/v1/runs/{run_id}/audit", headers=acme_viewer)
            assert audit_resp.status_code == 200
            assert audit_resp.json()["chain_verification"]["valid"] is True

            # beta-corp sees ZERO acme runs or audit trails
            assert client.get("/v1/runs", headers=beta_op).json()["count"] == 0
            assert client.get(f"/v1/runs/{run_id}", headers=beta_op).status_code == 404
            assert client.get(f"/v1/runs/{run_id}/audit", headers=beta_op).status_code == 404

            # 3. HITL pause + approval inbox + cross-tenant block + approve resume
            hitl_run = client.post(
                "/v1/runs",
                headers=acme_op,
                json={
                    "agent_id": "operations_copilot",
                    "prompt": "Emitir nota de crédito de 220 EUR para cust_acme_01 por SLA",
                },
            )
            assert hitl_run.status_code == 200
            assert hitl_run.json()["status"] == "awaiting_approval"
            approval_id = hitl_run.json()["pending_approval"]["approval_id"]

            assert client.get("/v1/approvals", headers=acme_viewer).json()["count"] == 1
            assert client.get("/v1/approvals", headers=beta_op).json()["count"] == 0

            # beta-corp cannot decide acme's approval; acme viewer gets 403
            assert (
                client.post(
                    f"/v1/approvals/{approval_id}/decide",
                    headers=beta_op,
                    json={"decision": "approve", "reason": "hijack"},
                ).status_code
                == 404
            )
            assert (
                client.post(
                    f"/v1/approvals/{approval_id}/decide",
                    headers=acme_viewer,
                    json={"decision": "approve", "reason": "viewer"},
                ).status_code
                == 403
            )

            decided = client.post(
                f"/v1/approvals/{approval_id}/decide",
                headers=acme_op,
                json={"decision": "approve", "reason": "SLA verified"},
            )
            assert decided.status_code == 200
            assert decided.json()["status"] == "completed"
            assert decided.json()["hitl_decision"] == "approve"

            # 4. KB ingest, search, cross-tenant isolation, GDPR Art. 17 erasure, and delete
            ingested = client.post(
                "/v1/kb/documents",
                headers=acme_op,
                json={
                    "title": "Expediente GDPR Test",
                    "source": "crm/subj_77.md",
                    "content": "# Cliente\nDNI 12345678Z solicita soporte en eu-west-1.",
                    "data_subject_id": "subj_77",
                    "redact_pii": True,
                },
            )
            assert ingested.status_code == 200
            doc_id = ingested.json()["doc_id"]

            search_acme = client.post(
                "/v1/kb/search",
                headers=acme_viewer,
                json={"query": "soporte eu-west-1", "top_k": 5},
            )
            assert search_acme.status_code == 200
            assert any(h["doc_id"] == doc_id for h in search_acme.json()["hits"])
            assert "12345678Z" not in json.dumps(search_acme.json())

            # beta-corp cannot find or delete acme's document
            search_beta = client.post(
                "/v1/kb/search",
                headers=beta_op,
                json={"query": "Expediente GDPR Test", "top_k": 5},
            )
            assert all(h["doc_id"] != doc_id for h in search_beta.json()["hits"])
            assert client.delete(f"/v1/kb/documents/{doc_id}", headers=beta_op).status_code == 404

            # GET /v1/kb/search also enforces tenant isolation and returns chunk sub-object
            search_get = client.get(
                "/v1/kb/search",
                headers=acme_viewer,
                params={"query": "soporte eu-west-1", "top_k": 5, "tenant_id": "beta-corp"},
            )
            assert search_get.status_code == 200
            assert any(h["chunk"]["doc_id"] == doc_id for h in search_get.json()["hits"])
            assert all(h["chunk"]["tenant_id"] == "acme" for h in search_get.json()["hits"])

            # GDPR Art. 17 physical erasure + post-erasure storage inspection
            erasure = client.post(
                "/v1/gdpr/erasure",
                headers=acme_admin,
                json={"data_subject_id": "subj_77"},
            )
            assert erasure.status_code == 200
            assert erasure.json()["documents_deleted"] == 1
            assert erasure.json()["verified_remaining_chunks"] == 0
            assert erasure.json()["strategy"] == "physical_delete_and_compact"
            assert erasure.json()["index_compacted"] is True
            assert erasure.json()["verified_absent"] is True
            assert len(erasure.json()["receipt_sha256"]) == 64

            inspected = client.get("/v1/gdpr/subjects/subj_77", headers=acme_admin)
            assert inspected.status_code == 200
            assert inspected.json()["physical_vector_count"] == 0
            assert inspected.json()["gdpr_art17_compliant"] is True

            # Delete another ingested doc cleanly
            temp_doc = client.post(
                "/v1/kb/documents",
                headers=acme_op,
                json={"title": "Temp", "source": "tmp.md", "content": "# Temp\nTemporary note."},
            )
            assert (
                client.delete(
                    f"/v1/kb/documents/{temp_doc.json()['doc_id']}",
                    headers=acme_op,
                ).status_code
                == 200
            )
            assert client.get("/v1/kb/documents", headers=acme_viewer).status_code == 200

            # 5. Governed MCP and SQL endpoints (least-privilege read-only discovery by default)
            mcp_list = client.get("/v1/tools/mcp", headers=acme_viewer)
            assert mcp_list.status_code == 200
            assert mcp_list.json()["count"] == 3
            assert all(t["read_only"] is True for t in mcp_list.json()["tools"])
            assert all(
                t["version"] == "1.0.0" and len(t["sha256"]) == 64 for t in mcp_list.json()["tools"]
            )

            mcp_full = client.get("/v1/tools/mcp?include_hitl=true", headers=acme_viewer)
            assert mcp_full.status_code == 200
            assert mcp_full.json()["count"] == 5

            mcp_ok = client.post(
                "/v1/tools/mcp/call",
                headers=acme_op,
                json={
                    "tool_name": "get_account_summary",
                    "arguments": {"customer_id": "cust_acme_01"},
                },
            )
            assert mcp_ok.status_code == 200
            assert mcp_ok.json()["data"]["found"] is True

            # Write tool without HITL -> 403; tainted write (tainted or context_tainted) -> 403
            mcp_no_hitl = client.post(
                "/v1/tools/mcp/call",
                headers=acme_op,
                json={
                    "tool_name": "issue_credit_note",
                    "arguments": {"customer_id": "cust_acme_01", "amount_eur": 100, "reason": "x"},
                },
            )
            assert mcp_no_hitl.status_code == 403
            assert mcp_no_hitl.json()["error"]["code"] == "hitl_approval_required"

            mcp_tainted = client.post(
                "/v1/tools/mcp/call",
                headers=acme_op,
                json={
                    "tool_name": "issue_credit_note",
                    "arguments": {"customer_id": "cust_acme_01", "amount_eur": 100, "reason": "x"},
                    "context_tainted": True,
                },
            )
            assert mcp_tainted.status_code == 403
            assert mcp_tainted.json()["error"]["code"] == "taint_guard_blocked"

            sql_ok = client.post(
                "/v1/tools/sql/query",
                headers=acme_op,
                json={"sql": "SELECT customer_id, company_name FROM customers"},
            )
            assert sql_ok.status_code == 200
            assert {r["customer_id"] for r in sql_ok.json()["data"]["rows"]} == {
                "cust_acme_01",
                "cust_acme_02",
            }

            sql_blocked = client.post(
                "/v1/tools/sql/query",
                headers=acme_op,
                json={"sql": "SELECT * FROM customers WHERE company_name = 'acme' OR '1'='1'"},
            )
            assert sql_blocked.status_code == 403
            assert sql_blocked.json()["error"]["code"] == "sql_policy_violation"

            # 6. Cost usage summary, ledger isolation, and budget update
            acme_usage = client.get("/v1/usage/summary?period=day", headers=acme_admin)
            beta_usage = client.get("/v1/usage/summary?period=day", headers=beta_admin)
            assert acme_usage.status_code == 200
            assert acme_usage.json()["total_calls"] >= 2
            assert beta_usage.status_code == 200
            assert beta_usage.json()["total_calls"] == 0

            ledger_resp = client.get("/v1/usage/ledger", headers=acme_admin)
            assert ledger_resp.status_code == 200
            assert ledger_resp.json()["count"] >= 2
            assert client.get("/v1/usage/ledger", headers=beta_admin).json()["count"] == 0

            budget_upd = client.put(
                "/v1/usage/budget",
                headers=acme_admin,
                json={"daily_budget_micro_usd": 3_000_000, "alert_threshold_pct": 85},
            )
            assert budget_upd.status_code == 200
            assert budget_upd.json()["daily_budget_micro_usd"] == 3_000_000

            # 7. Prometheus /metrics exposes updated run and security block counters
            metrics_resp = client.get("/metrics")
            assert metrics_resp.status_code == 200
            metrics_text = metrics_resp.text
            assert "agent_runs_total" in metrics_text
            assert "security_blocks_total" in metrics_text
            assert "sql_guard" in metrics_text
    finally:
        fx.close()


async def test_sse_streaming_endpoint_with_async_httpx() -> None:
    fx = _TestFixture()
    try:
        # Enter lifespan cleanly using TestClient or ASGI lifespan
        with ExitStack() as stack:
            stack.enter_context(TestClient(fx.app))
            transport = httpx.ASGITransport(app=fx.app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                # Unknown agent fails cleanly before opening stream
                bad_agent = await client.post(
                    "/v1/runs/stream",
                    headers=_headers(fx.keys["acme_op"]),
                    json={"agent_id": "unknown_agent", "prompt": "hi"},
                )
                assert bad_agent.status_code == 404
                assert bad_agent.json()["error"]["code"] == "agent_not_found"

                events: list[tuple[str, dict[str, Any]]] = []
                async with client.stream(
                    "POST",
                    "/v1/runs/stream",
                    headers=_headers(fx.keys["acme_op"]),
                    json={
                        "agent_id": "research_analyst",
                        "prompt": "Resume las ventas Q4 y el SLA",
                    },
                ) as resp:
                    assert resp.status_code == 200
                    assert "text/event-stream" in resp.headers["content-type"]
                    current_event = ""
                    async for raw_line in resp.aiter_lines():
                        line = raw_line.strip()
                        if line.startswith("event:"):
                            current_event = line[6:].strip()
                        elif line.startswith("data:"):
                            events.append((current_event, json.loads(line[5:].strip())))

                names = [name for name, _ in events]
                assert names[0] == "run.started"
                assert names[1] == "plan.created"
                assert "tool.called" in names
                assert "token.delta" in names
                assert names[-2] == "citations.validated"
                assert names[-1] == "run.completed"
                assert events[-1][1]["data"]["status"] == "completed"
    finally:
        fx.close()


def test_rate_limit_429_and_budget_exceeded_429() -> None:
    # 1. Rate limit 429
    fx_rate = _TestFixture(acme_rate_limit=2)
    try:
        with TestClient(fx_rate.app) as client:
            assert (
                client.get("/v1/me", headers=_headers(fx_rate.keys["acme_op"])).status_code == 200
            )
            assert (
                client.get("/v1/me", headers=_headers(fx_rate.keys["acme_op"])).status_code == 200
            )
            limited = client.get("/v1/me", headers=_headers(fx_rate.keys["acme_op"]))
            assert limited.status_code == 429
            assert limited.json()["error"]["code"] == "rate_limit_exceeded"
            assert "Retry-After" in limited.headers
            # beta-corp unaffected
            assert (
                client.get("/v1/me", headers=_headers(fx_rate.keys["beta_op"])).status_code == 200
            )
    finally:
        fx_rate.close()

    # 2. Budget exhaustion 429
    fx_budget = _TestFixture(acme_daily_budget=10, acme_max_run_budget=10)
    try:
        with TestClient(fx_budget.app) as client:
            blocked = client.post(
                "/v1/runs",
                headers=_headers(fx_budget.keys["acme_op"]),
                json={"agent_id": "research_analyst", "prompt": "Analiza el SLA completo de Acme"},
            )
            assert blocked.status_code == 429
            assert blocked.json()["error"]["code"] in {"quota_exceeded", "run_budget_exceeded"}
            # beta-corp unaffected
            beta_ok = client.post(
                "/v1/runs",
                headers=_headers(fx_budget.keys["beta_op"]),
                json={"agent_id": "research_analyst", "prompt": "Describe Project Helios"},
            )
            assert beta_ok.status_code == 200
    finally:
        fx_budget.close()


def test_console_static_assets_csp_and_anti_xss_invariants() -> None:
    fx = _TestFixture()
    try:
        with TestClient(fx.app) as client:
            html_resp = client.get("/console")
            css_resp = client.get("/console/styles.css")
            js_resp = client.get("/console/app.js")

            assert html_resp.status_code == 200
            assert css_resp.status_code == 200
            assert js_resp.status_code == 200

            csp = html_resp.headers["Content-Security-Policy"]
            assert "unsafe-inline" not in csp
            assert "script-src 'self'" in csp
            assert "style-src 'self'" in csp

            html = html_resp.text
            # Zero inline scripts, inline styles, or inline event handlers in HTML
            assert "<style" not in html.lower()
            assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
            assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
            assert re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE) is None

            js = js_resp.text
            # Strictly forbidden XSS sinks and unsafe browser credential storage
            for forbidden in (
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "localStorage",
                "sessionStorage",
                "document.cookie",
            ):
                assert forbidden not in js, (
                    f"Forbidden pattern '{forbidden}' found in console app.js"
                )

            # Safe DOM APIs are actively used
            assert "textContent" in js
            assert "createElement" in js
    finally:
        fx.close()
