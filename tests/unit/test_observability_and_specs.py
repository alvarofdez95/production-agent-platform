"""Unit tests for AgentSpecs, seed docs, citations, AuditLogger chain, OTel, and Prometheus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_platform.auth import TenantRecord
from agent_platform.cost import CostController, load_default_pricing_catalog
from agent_platform.kb import HybridRetriever
from agent_platform.llm import GatewayContext, MockProvider, ModelGateway
from agent_platform.observability import (
    GENESIS_HASH,
    AuditLogger,
    PlatformMetrics,
    TelemetryManager,
    redact_secrets_in_text,
)
from agent_platform.runtime import (
    AgentCatalog,
    AgentSpec,
    load_default_agent_catalog,
    repair_report,
    seed_demo_documents,
    validate_citations,
)
from agent_platform.security import AI_ACT_ART50_NOTICE_ES, EvidenceItem
from agent_platform.storage import (
    AuditEventRepository,
    CostLedgerRepository,
    SQLiteBackend,
    TenantRepository,
)


def test_agent_catalog_yaml_specs_and_seed_documents(tmp_path: Path) -> None:
    catalog = load_default_agent_catalog()
    ids = {spec.agent_id for spec in catalog.list_specs()}
    assert ids == {"research_analyst", "operations_copilot", "compliance_reviewer"}

    ops = catalog.get("operations_copilot")
    assert "issue_credit_note" in ops.hitl_tools
    assert ops.max_cost_micro_usd == 250_000

    with pytest.raises(ValueError, match="allowed_tools"):
        AgentSpec(
            agent_id="bad_agent",
            name="Bad Agent",
            description="Invalid HITL tool declaration",
            system_prompt="System prompt text",
            allowed_tools=("kb_search",),
            hitl_tools=("issue_credit_note",),
        )

    custom_yaml = tmp_path / "custom.yaml"
    custom_yaml.write_text(
        (
            "agent_id: custom_helper\n"
            "name: Custom Helper\n"
            "description: Custom test spec\n"
            "system_prompt: Answer concisely with citations.\n"
            "allowed_tools: [kb_search]\n"
        ),
        encoding="utf-8",
    )
    custom_catalog = AgentCatalog.from_directory(tmp_path)
    assert custom_catalog.has_agent("custom_helper") is True

    # Seed documents idempotency across tenants
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        tenants = TenantRepository(backend)
        tenants.create_tenant(TenantRecord(tenant_id="acme", name="Acme"))
        tenants.create_tenant(TenantRecord(tenant_id="beta-corp", name="Beta Corp"))
        retriever = HybridRetriever(backend)
        first_count = seed_demo_documents(retriever)
        second_count = seed_demo_documents(retriever)
        assert first_count == 3
        assert second_count == 0
        assert len(retriever.list_documents("acme")) == 2
        assert len(retriever.list_documents("beta-corp")) == 1
    finally:
        backend.close()


def test_audit_logger_secret_redaction_and_sha256_tamper_detection() -> None:
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        TenantRepository(backend).create_tenant(TenantRecord(tenant_id="acme", name="Acme"))
        audit = AuditLogger(AuditEventRepository(backend))

        fake_pap = "pap_test_" + ("a" * 12) + "_" + ("b" * 48)
        ev1 = audit.record(
            tenant_id="acme",
            run_id="run-1",
            event_type="auth.checked",
            actor_id="user:1",
            payload={
                "api_key": "raw-secret-value",
                "header": f"Bearer {fake_pap}",
                "note": f"caller used {fake_pap}",
                "safe": "visible",
            },
        )
        ev2 = audit.record(
            tenant_id="acme",
            run_id="run-1",
            event_type="run.completed",
            actor_id="user:1",
            payload={"status": "completed"},
        )

        assert ev1.prev_event_hash == GENESIS_HASH
        assert ev2.prev_event_hash == ev1.event_hash
        parsed_payload = json.loads(ev1.payload_json)
        assert parsed_payload["api_key"] == "[REDACTED]"
        assert fake_pap not in ev1.payload_json
        assert parsed_payload["safe"] == "visible"
        assert "[REDACTED_API_KEY]" in redact_secrets_in_text(f"key={fake_pap}")

        check_ok = audit.verify_chain("acme")
        assert check_ok.valid is True
        assert check_ok.event_count == 2
        assert check_ok.head_hash == ev2.event_hash

        # Simulate DB tampering -> chain verification detects exact tampered event!
        with backend.tenant_scoped_session("acme") as session:
            session.execute(
                "UPDATE audit_events SET payload_json = ? WHERE event_id = ?",
                ('{"tampered":true}', ev1.event_id),
            )
        check_tampered = audit.verify_chain("acme")
        assert check_tampered.valid is False
        assert check_tampered.broken_at_event_id == ev1.event_id
    finally:
        backend.close()


def test_telemetry_memory_exporter_and_isolated_prometheus_metrics() -> None:
    telemetry = TelemetryManager(exporter_mode="memory")
    try:
        with (
            telemetry.span("agent.run", attributes={"tenant.id": "acme"}),
            telemetry.span("agent.node.plan", attributes={"step": 1}),
        ):
            pass
        with pytest.raises(RuntimeError, match="boom"), telemetry.span("tool.call"):
            raise RuntimeError("boom")

        names = [s.name for s in telemetry.finished_spans()]
        assert "agent.run" in names
        assert "agent.node.plan" in names
        assert "tool.call" in names
        telemetry.clear_spans()
        assert telemetry.finished_spans() == ()
    finally:
        telemetry.shutdown()

    # Two PlatformMetrics instances use isolated registries (no duplicate metric errors)
    m1 = PlatformMetrics()
    m2 = PlatformMetrics()
    m1.record_run(agent_id="research_analyst", status="completed", duration_seconds=0.4)
    m1.record_llm_usage(
        provider="mock",
        model="mock:fallback-v1",
        agent_id="research_analyst",
        input_tokens=100,
        output_tokens=40,
        cached_tokens=20,
        cost_micro_usd=50,
        was_fallback=True,
        primary_model="mock:deterministic-v1",
    )
    m1.record_security_block(control="sql_guard", reason="tautology")
    m1.set_hitl_pending(tenant_id="acme", pending_count=2)

    body_1, content_type = m1.render_prometheus_text()
    body_2, _ = m2.render_prometheus_text()
    text_1 = body_1.decode("utf-8")
    assert "text/plain" in content_type
    assert "agent_runs_total" in text_1
    assert "llm_failover_total" in text_1
    assert "security_blocks_total" in text_1
    assert 'hitl_pending_gauge{tenant_id="acme"} 2.0' in text_1
    assert 'tenant_id="acme"' not in body_2.decode("utf-8")


async def test_citation_validator_and_bounded_repair_fallback() -> None:
    evidence = [
        EvidenceItem(evidence_id="E1", source="sla.md", content="Uptime target is 99.9%."),
        EvidenceItem(evidence_id="E2", source="sales.sql", content="Q4 sales 118000 EUR."),
    ]
    valid_ids = {"E1", "E2"}

    bad_draft = f"Uptime is 99.9% [E99].\n\n{AI_ACT_ART50_NOTICE_ES}"
    val = validate_citations(bad_draft, valid_evidence_ids=valid_ids)
    assert val.valid is False
    assert val.invalid_ids == ("E99",)

    missing_draft = f"Uptime is 99.9% without any citation.\n\n{AI_ACT_ART50_NOTICE_ES}"
    val_missing = validate_citations(missing_draft, valid_evidence_ids=valid_ids)
    assert val_missing.valid is False
    assert val_missing.missing_citations is True

    # Repair when LLM still hallucinates triggers deterministic safety fallback
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        TenantRepository(backend).create_tenant(TenantRecord(tenant_id="acme", name="Acme"))
        mock = MockProvider()
        mock.enqueue_response("Still broken citation [E77] without real tags.")
        controller = CostController(
            tenants=TenantRepository(backend),
            ledger=CostLedgerRepository(backend),
            pricing=load_default_pricing_catalog(),
        )
        gateway = ModelGateway(providers={"mock": mock}, cost_controller=controller)

        outcome = await repair_report(
            draft_text=bad_draft,
            validation=val,
            evidence=evidence,
            gateway=gateway,
            primary_model="mock:deterministic-v1",
            fallback_models=(),
            context=GatewayContext(tenant_id="acme", run_id="run-rep", agent_id="research_analyst"),
        )
        assert outcome.used_llm_repair is True
        assert outcome.used_deterministic_fallback is True
        assert outcome.validation.valid is True
        assert "[E77]" not in outcome.repaired_text
        assert "[E1]" in outcome.repaired_text
        assert AI_ACT_ART50_NOTICE_ES in outcome.repaired_text
    finally:
        backend.close()
