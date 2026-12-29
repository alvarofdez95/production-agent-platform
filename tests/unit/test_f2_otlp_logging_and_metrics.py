"""Tests for F2: OTLP/HTTP span exporter, JSON logging redaction, metrics, and audit verify."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_platform.api import create_app
from agent_platform.auth import Role, TenantQuota, TenantRecord, generate_api_key
from agent_platform.config import PlatformSettings
from agent_platform.observability import (
    JSONLogFormatter,
    OTLPHttpSpanExporter,
    TelemetryManager,
    bind_log_context,
    configure_json_logging,
    current_trace_id,
    get_log_context,
    reset_log_context,
)
from agent_platform.storage import APIKeyRepository, SQLiteBackend, TenantRepository


def test_otlp_http_span_exporter_payload_and_fail_open_resilience() -> None:
    captured: list[dict[str, Any]] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/traces"
        assert request.headers["content-type"].startswith("application/json")
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"partialSuccess": {}})

    ok_client = httpx.Client(transport=httpx.MockTransport(_ok_handler))
    telemetry = TelemetryManager(
        service_name="pap-otlp-test",
        exporter_mode="otlp",
        otlp_endpoint="https://otel.example.internal:4318",
        otlp_client=ok_client,
    )
    try:
        with telemetry.span(
            "agent.run",
            attributes={"tenant.id": "acme", "tokens": 42, "latency": 1.25, "ok": True},
        ):
            active_tid = current_trace_id()
            assert active_tid is not None and len(active_tid) == 32
            with telemetry.span("tool.call", attributes={"tool.name": "kb_search"}):
                pass
        assert telemetry.otlp_exporter is not None
        assert telemetry.otlp_exporter.exported_spans == 2
        assert telemetry.otlp_exporter.failed_exports == 0
        assert len(captured) == 2
        first_span = captured[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        assert first_span["name"] == "tool.call"
        assert len(first_span["traceId"]) == 32
        assert "parentSpanId" in first_span
    finally:
        telemetry.shutdown()
        ok_client.close()

    # Fail-open resilience: 500 or network error must never disrupt application flow
    def _fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("OTLP collector unreachable")

    fail_client = httpx.Client(transport=httpx.MockTransport(_fail_handler))
    fail_exporter = OTLPHttpSpanExporter(
        endpoint="https://down.example.internal/v1/traces",
        client=fail_client,
    )
    fail_tm = TelemetryManager(
        service_name="pap-otlp-fail",
        exporter_mode="otlp",
        otlp_endpoint="https://down.example.internal/v1/traces",
        otlp_client=fail_client,
    )
    try:
        assert fail_exporter.endpoint == "https://down.example.internal/v1/traces"
        with fail_tm.span("resilient.span"):
            pass
        assert fail_tm.otlp_exporter is not None
        assert fail_tm.otlp_exporter.failed_exports == 1
        assert fail_tm.otlp_exporter.exported_spans == 0
    finally:
        fail_tm.shutdown()
        fail_exporter.shutdown()
        fail_client.close()


def test_structured_json_logging_correlation_and_secret_redaction() -> None:
    formatter = JSONLogFormatter(service_name="pap-logging-test")
    tokens = bind_log_context(
        request_id="req_abc123",
        trace_id="0123456789abcdef0123456789abcdef",
        tenant_id="acme",
        run_id="run_99",
    )
    try:
        assert get_log_context()["tenant_id"] == "acme"
        record = logging.LogRecord(
            name="agent_platform.api",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=(
                "Auth check with key pap_live_1234567890ab_"
                + "f" * 48
                + " and Bearer supersecrettoken12345"
            ),
            args=(),
            exc_info=None,
        )
        record.fields = {
            "tenant_id": "acme",
            "api_key": "pap_live_secret_value",
            "note": "ok",
        }
        rendered = formatter.format(record)
        parsed = json.loads(rendered)
        assert parsed["service"] == "pap-logging-test"
        assert parsed["request_id"] == "req_abc123"
        assert parsed["trace_id"] == "0123456789abcdef0123456789abcdef"
        assert parsed["tenant_id"] == "acme"
        assert parsed["run_id"] == "run_99"
        assert "[REDACTED_API_KEY]" in parsed["message"]
        assert "[REDACTED_TOKEN]" in parsed["message"]
        assert "ffff" not in parsed["message"]
        assert parsed["fields"]["api_key"] == "[REDACTED]"
        assert parsed["fields"]["note"] == "ok"
    finally:
        reset_log_context(tokens)

    assert get_log_context()["request_id"] is None
    configured = configure_json_logging(service_name="pap-test-cfg", logger_name="pap_test_logger")
    assert any(isinstance(h.formatter, JSONLogFormatter) for h in configured.handlers)


def test_api_trace_id_header_extended_metrics_and_audit_verify_endpoint(tmp_path: Path) -> None:
    db_path = tmp_path / "f2_obs.sqlite3"
    settings = PlatformSettings(
        database_url=SecretStr(f"sqlite:///{db_path}"),
        auth_api_key_pepper=SecretStr("f2-test-pepper-1234567890"),
        auth_jwt_secret=SecretStr("f2-test-jwt-secret-1234567890123456"),
        hitl_hmac_secret=SecretStr("f2-test-hitl-secret-1234567890123456"),
        llm_default_model="mock:deterministic-v1",
        otel_exporter="memory",
    )
    backend = SQLiteBackend(db_path)
    backend.initialize()
    tenants = TenantRepository(backend)
    tenants.create_tenant(
        TenantRecord(tenant_id="acme", name="ACME Corp"),
        quota=TenantQuota(
            tenant_id="acme",
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
        ),
    )
    admin_key = generate_api_key(
        tenant_id="acme",
        name="acme-admin",
        role=Role.TENANT_ADMIN,
        pepper=settings.auth_api_key_pepper.get_secret_value(),
    )
    APIKeyRepository(backend).store_key(admin_key.record)
    app = create_app(settings=settings, backend=backend, seed_demo_data=True)
    headers = {"X-API-Key": admin_key.plaintext_key}

    with TestClient(app) as client:
        # 1. X-Trace-ID header is propagated on responses
        run_resp = client.post(
            "/v1/runs",
            headers=headers,
            json={"agent_id": "research_analyst", "prompt": "Resume controles AI Act"},
        )
        assert run_resp.status_code == 200
        trace_id = run_resp.headers.get("x-trace-id", "")
        assert len(trace_id) == 32

        # 2. GET /v1/admin/audit/verify confirms cryptographic SHA-256 chain integrity
        verify_ok = client.get("/v1/admin/audit/verify", headers=headers)
        assert verify_ok.status_code == 200
        v_body = verify_ok.json()
        assert v_body["valid"] is True
        assert v_body["tenant_id"] == "acme"
        assert v_body["event_count"] >= 2
        assert len(v_body["head_hash"]) == 64
        assert v_body["broken_at_event_id"] is None

        # 3. Trigger rate-limit (limit=3; 3rd request ok, 4th -> 429) and check /metrics
        assert client.get("/v1/me", headers=headers).status_code == 200
        rate_limited = client.get("/v1/me", headers=headers)
        assert rate_limited.status_code == 429

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        metrics_text = metrics_resp.text
        assert "http_requests_total" in metrics_text
        assert "http_request_duration_seconds" in metrics_text
        assert "rate_limit_blocks_total" in metrics_text
        assert 'llm_circuit_breaker_state{provider="mock"} 0.0' in metrics_text

        # 4. Tamper directly with audit_events in SQLite -> verify detects broken chain
        with backend.tenant_scoped_session("acme") as session:
            session.execute(
                "UPDATE audit_events SET payload_json = '{\"tampered\":true}' "
                "WHERE tenant_id = ? AND event_type = 'run.started'",
                ("acme",),
            )
        # Wait: use a fresh non-rate-limited check via container.audit_logger.verify_chain
        tampered_check = app.state.container.audit_logger.verify_chain("acme")
        assert tampered_check.valid is False
        assert tampered_check.broken_at_event_id is not None
