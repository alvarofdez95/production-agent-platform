"""Unit tests for LangGraph AgentRuntimeEngine, citation repair, HITL pause/resume, and SSE."""

from __future__ import annotations

import pytest

from agent_platform.auth import ROLE_DEFAULT_SCOPES, AuthorizationError, Principal, Role
from agent_platform.config import PlatformSettings
from agent_platform.cost import CostController, load_default_pricing_catalog
from agent_platform.llm import MockProvider, ModelGateway
from agent_platform.observability import AuditLogger, PlatformMetrics, TelemetryManager
from agent_platform.runtime import (
    AgentNotFoundError,
    AgentRuntimeEngine,
    ApprovalConflictError,
    ApprovalNotFoundError,
    ModelNotAllowedError,
    load_default_agent_catalog,
    seed_demo_documents,
)
from agent_platform.security import AI_ACT_ART50_NOTICE_ES
from agent_platform.storage import (
    AuditEventRepository,
    CostLedgerRepository,
    SQLiteBackend,
    TenantRepository,
)
from agent_platform.tools import build_default_tool_registry, seed_demo_business_data


def _make_principal(tenant_id: str, role: Role = Role.OPERATOR) -> Principal:
    return Principal(
        tenant_id=tenant_id,
        subject_id=f"user:{tenant_id}:{role.value}",
        role=role,
        scopes=ROLE_DEFAULT_SCOPES[role],
        auth_method="api_key",
    )


def _build_runtime() -> tuple[SQLiteBackend, MockProvider, AgentRuntimeEngine]:
    settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    seed_demo_business_data(backend)

    mock = MockProvider()
    controller = CostController(
        tenants=TenantRepository(backend),
        ledger=CostLedgerRepository(backend),
        pricing=load_default_pricing_catalog(),
    )
    gateway = ModelGateway(providers={"mock": mock}, cost_controller=controller)
    tools = build_default_tool_registry(backend=backend, settings=settings, gateway=gateway)
    seed_demo_documents(tools.retriever)

    engine = AgentRuntimeEngine(
        settings=settings,
        backend=backend,
        catalog=load_default_agent_catalog(),
        tools=tools,
        gateway=gateway,
        cost_controller=controller,
        audit_logger=AuditLogger(AuditEventRepository(backend)),
        telemetry=TelemetryManager(exporter_mode="memory"),
        metrics=PlatformMetrics(),
    )
    return backend, mock, engine


async def test_research_analyst_and_compliance_reviewer_with_spans_and_audit_chain() -> None:
    backend, _mock, engine = _build_runtime()
    try:
        acme_op = _make_principal("acme", Role.OPERATOR)
        res = await engine.run_agent(
            acme_op,
            agent_id="research_analyst",
            prompt="Analiza las ventas Q4 de clientes y la política SLA en eu-west-1",
            idempotency_key="idem-research-1",
        )
        assert res.status == "completed"
        assert res.repaired is False
        assert "kb_search" in res.tool_calls_executed
        assert "sql_query" in res.tool_calls_executed
        assert res.citations is not None and res.citations.valid is True
        assert AI_ACT_ART50_NOTICE_ES in res.answer
        assert len(res.evidence) >= 2
        assert all(ev.evidence_id.startswith("E") for ev in res.evidence)

        # Idempotent retry returns exact cached result without re-running
        cached = await engine.run_agent(
            acme_op,
            agent_id="research_analyst",
            prompt="Analiza las ventas Q4 de clientes y la política SLA en eu-west-1",
            idempotency_key="idem-research-1",
        )
        assert cached.run_id == res.run_id

        # OpenTelemetry spans captured across run, nodes, tools, and LLM
        span_names = {span.name for span in engine.telemetry.finished_spans()}
        assert {
            "agent.run",
            "agent.node.plan",
            "agent.node.parallel_tools",
            "tool.call",
            "agent.node.hitl_gate",
            "agent.node.fuse_evidence",
            "agent.node.synthesize",
            "llm.call",
            "agent.node.validate_or_repair",
        }.issubset(span_names)

        # Cryptographic audit chain is valid end-to-end
        chain = engine.audit_logger.verify_chain("acme")
        assert chain.valid is True
        assert chain.event_count >= 5

        # Compliance reviewer run
        comp_res = await engine.run_agent(
            acme_op,
            agent_id="compliance_reviewer",
            prompt="Evalúa nuestros controles de cumplimiento AI Act y RGPD Art. 17",
        )
        assert comp_res.status == "completed"
        assert "list_compliance_controls" in comp_res.tool_calls_executed
        assert comp_res.citations is not None and comp_res.citations.valid is True

        # Guard checks: unknown agent and disallowed model override
        with pytest.raises(AgentNotFoundError):
            await engine.run_agent(acme_op, agent_id="nonexistent", prompt="hello")
        with pytest.raises(ModelNotAllowedError):
            await engine.run_agent(
                acme_op,
                agent_id="research_analyst",
                prompt="hello",
                model_override="openai:gpt-4.1",
            )
    finally:
        engine.telemetry.shutdown()
        backend.close()


async def test_citation_self_repair_loop_fixes_broken_draft_once() -> None:
    backend, mock, engine = _build_runtime()
    try:
        # 1st LLM response contains an invented citation [E99]; 2nd LLM response repairs it to [E1]
        mock.enqueue_response("El SLA de Acme es 99.9% [E99].")
        mock.enqueue_response("El SLA de Acme garantiza 99.9% mensual en AWS eu-west-1 [E1].")

        acme_op = _make_principal("acme", Role.OPERATOR)
        res = await engine.run_agent(
            acme_op,
            agent_id="research_analyst",
            prompt="Cuál es el SLA de disponibilidad?",
        )
        assert res.status == "completed"
        assert res.repaired is True
        assert res.citations is not None and res.citations.valid is True
        assert "[E99]" not in res.answer
        assert "[E1]" in res.answer
        assert AI_ACT_ART50_NOTICE_ES in res.answer
        assert mock.call_count == 2  # synthesis + exactly 1 repair call

        events = engine.audit_logger.list_events("acme", run_id=res.run_id)
        assert any(ev.event_type == "citations.repaired" for ev in events)
        assert engine.audit_logger.verify_chain("acme").valid is True
    finally:
        engine.telemetry.shutdown()
        backend.close()


async def test_operations_copilot_hitl_pause_approve_reject_and_cross_tenant_block() -> None:
    backend, _mock, engine = _build_runtime()
    try:
        acme_op = _make_principal("acme", Role.OPERATOR)
        acme_viewer = _make_principal("acme", Role.VIEWER)
        beta_op = _make_principal("beta-corp", Role.OPERATOR)

        # 1. Pause before executing sensitive credit note tool
        paused = await engine.run_agent(
            acme_op,
            agent_id="operations_copilot",
            prompt="Emitir nota de crédito de 300 EUR para cust_acme_01 por caída SLA",
        )
        assert paused.status == "awaiting_approval"
        assert paused.pending_approval is not None
        assert paused.pending_approval.tool_name == "issue_credit_note"
        assert paused.pending_approval.arguments["customer_id"] == "cust_acme_01"
        assert paused.pending_approval.arguments["amount_eur"] == 300.0
        assert "issue_credit_note" not in paused.tool_calls_executed

        approval_id = paused.pending_approval.approval_id

        # Cross-tenant approval attempt by beta-corp is blocked!
        with pytest.raises(ApprovalNotFoundError):
            await engine.resume_after_approval(
                run_id=paused.run_id,
                approval_id=approval_id,
                decision="approve",
                approver_principal=beta_op,
                reason="cross-tenant attempt",
            )

        # Viewer role cannot approve HITL requests
        with pytest.raises(AuthorizationError):
            await engine.resume_after_approval(
                run_id=paused.run_id,
                approval_id=approval_id,
                decision="approve",
                approver_principal=acme_viewer,
            )

        # Legitimate operator approval verifies HMAC seal, runs tool, and completes graph
        approved = await engine.resume_after_approval(
            run_id=paused.run_id,
            approval_id=approval_id,
            decision="approve",
            approver_principal=acme_op,
            reason="Verified SLA incident INC-402",
        )
        assert approved.status == "completed"
        assert approved.hitl_decision == "approve"
        assert "issue_credit_note" in approved.tool_calls_executed
        assert approved.citations is not None and approved.citations.valid is True
        assert AI_ACT_ART50_NOTICE_ES in approved.answer

        # Re-deciding an already-approved request fails with conflict (409)
        with pytest.raises(ApprovalConflictError):
            await engine.resume_after_approval(
                run_id=paused.run_id,
                approval_id=approval_id,
                decision="approve",
                approver_principal=acme_op,
            )

        # 2. Rejection variant: archive_customer_account is NOT executed and customer stays active
        paused_archive = await engine.run_agent(
            acme_op,
            agent_id="operations_copilot",
            prompt="Archivar cuenta cust_acme_02 por solicitud de cliente",
        )
        assert paused_archive.status == "awaiting_approval"
        assert paused_archive.pending_approval is not None
        assert paused_archive.pending_approval.tool_name == "archive_customer_account"

        rejected = await engine.resume_after_approval(
            run_id=paused_archive.run_id,
            approval_id=paused_archive.pending_approval.approval_id,
            decision="reject",
            approver_principal=acme_op,
            reason="Customer renewed contract",
        )
        assert rejected.status == "completed"
        assert rejected.hitl_decision == "reject"
        assert "archive_customer_account" not in rejected.tool_calls_executed
        assert "denegada" in rejected.answer.lower()

        with backend.tenant_scoped_session("acme") as session:
            row = session.fetchone(
                "SELECT status FROM customers WHERE tenant_id = ? AND customer_id = ?",
                ("acme", "cust_acme_02"),
            )
            assert row is not None and row["status"] == "active"

        assert engine.audit_logger.verify_chain("acme").valid is True
    finally:
        engine.telemetry.shutdown()
        backend.close()


async def test_stream_run_emits_deterministic_sse_events_for_normal_and_hitl_runs() -> None:
    backend, _mock, engine = _build_runtime()
    try:
        acme_op = _make_principal("acme", Role.OPERATOR)

        events = [
            ev
            async for ev in engine.stream_run(
                acme_op,
                agent_id="research_analyst",
                prompt="Resume las ventas Q4 y la política SLA",
                token_chunk_size=32,
            )
        ]
        event_types = [ev.event for ev in events]
        assert event_types[0] == "run.started"
        assert event_types[1] == "plan.created"
        assert "tool.called" in event_types
        assert "token.delta" in event_types
        assert event_types[-2] == "citations.validated"
        assert event_types[-1] == "run.completed"

        # Streaming an HITL-paused run emits approval.requested without token.delta
        hitl_events = [
            ev
            async for ev in engine.stream_run(
                acme_op,
                agent_id="operations_copilot",
                prompt="Emitir nota de crédito de 150 EUR para cust_acme_01",
            )
        ]
        hitl_types = [ev.event for ev in hitl_events]
        assert hitl_types[0] == "run.started"
        assert hitl_types[1] == "plan.created"
        assert "approval.requested" in hitl_types
        assert hitl_types[-1] == "run.completed"
        assert hitl_events[-1].data["status"] == "awaiting_approval"
    finally:
        engine.telemetry.shutdown()
        backend.close()
