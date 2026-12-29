"""Async LangGraph multi-agent runtime with parallel tools, HITL pause/resume, and SSE events."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any, Literal, cast

from langgraph.graph import END, START, StateGraph

from agent_platform.auth.dependencies import AuthorizationError
from agent_platform.auth.models import Principal, Role, utc_now
from agent_platform.config import PlatformSettings
from agent_platform.cost.controller import CostController
from agent_platform.cost.pricing import MICRO_USD_PER_USD
from agent_platform.llm.gateway import GatewayContext, ModelGateway
from agent_platform.llm.protocol import LLMMessage
from agent_platform.observability.audit import AuditLogger
from agent_platform.observability.metrics import PlatformMetrics
from agent_platform.observability.telemetry import TelemetryManager
from agent_platform.runtime.citations import (
    CitationValidationResult,
    repair_report,
    validate_citations,
)
from agent_platform.runtime.specs import AgentCatalog, AgentSpec
from agent_platform.runtime.state import (
    AgentGraphState,
    AgentRunResult,
    PendingApprovalSummary,
    PlannedToolCall,
    RunCheckpoint,
    RunStreamEvent,
)
from agent_platform.security.hitl import (
    HITLApprovalToken,
    arguments_sha256,
    canonicalize_arguments,
)
from agent_platform.security.mcp_policy import MCPPolicyError, TaintGuard
from agent_platform.security.prompt_boundary import (
    AI_ACT_ART50_NOTICE_EN,
    AI_ACT_ART50_NOTICE_ES,
    EvidenceItem,
    TrustLevel,
    detect_prompt_injection,
    detect_system_prompt_extraction,
    ensure_ai_act_art50_notice,
    wrap_evidence_block,
)
from agent_platform.storage.database import DatabaseBackend
from agent_platform.storage.repositories import (
    ApprovalRecord,
    ApprovalRepository,
    RunRecord,
    RunRepository,
    TenantRepository,
)
from agent_platform.tools.protocol import ToolContext, ToolOutput
from agent_platform.tools.registry import ToolRegistry

_CUSTOMER_ID_RE = re.compile(r"\b(cust_[a-z0-9_]+)\b", re.IGNORECASE)
_AMOUNT_RE = re.compile(r"\b(\d+(?:[.,]\d{1,2})?)\s*(?:eur|euros?|€)\b", re.IGNORECASE)
_CREDIT_INTENT_RE = re.compile(
    r"\b(?:credit\s*note|nota\s+de\s+cr[eé]dito|reembolso|refund|abono)\b",
    re.IGNORECASE,
)
_ARCHIVE_INTENT_RE = re.compile(
    r"\b(?:archive|archivar|dar\s+de\s+baja|deactivate\s+account)\b",
    re.IGNORECASE,
)
_SQL_INTENT_RE = re.compile(
    r"\b(?:sales|revenue|ventas|ingresos|facturaci[oó]n|customers|clientes|acv|q[1-4]|top)\b",
    re.IGNORECASE,
)
_COMPLIANCE_INTENT_RE = re.compile(
    r"\b(?:ai\s*act|gdpr|rgpd|aesia|owasp|compliance|cumplimiento|controles|auditor[ií]a)\b",
    re.IGNORECASE,
)


class RuntimeEngineError(Exception):
    """Typed runtime error mapped cleanly to HTTP error codes."""

    def __init__(self, message: str, *, status_code: int, error_code: str) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


class AgentNotFoundError(RuntimeEngineError):
    """Raised when an unknown agent_id is requested."""

    def __init__(self, agent_id: str) -> None:
        super().__init__(
            f"Unknown agent '{agent_id}'",
            status_code=404,
            error_code="agent_not_found",
        )


class ModelNotAllowedError(RuntimeEngineError):
    """Raised when a caller requests a model outside the tenant's allow-list."""

    def __init__(self, model_spec: str, tenant_id: str) -> None:
        super().__init__(
            f"Model '{model_spec}' is not allowed for tenant '{tenant_id}'",
            status_code=403,
            error_code="model_not_allowed",
        )


class ApprovalNotFoundError(RuntimeEngineError):
    """Raised when an approval_id does not exist in the caller's tenant."""

    def __init__(self, approval_id: str) -> None:
        super().__init__(
            f"Approval '{approval_id}' not found",
            status_code=404,
            error_code="approval_not_found",
        )


class ApprovalConflictError(RuntimeEngineError):
    """Raised when attempting to decide an already-decided or mismatched approval."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            status_code=409,
            error_code="approval_conflict",
        )


class RunNotFoundError(RuntimeEngineError):
    """Raised when a run_id does not exist in the caller's tenant."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"Run '{run_id}' not found",
            status_code=404,
            error_code="run_not_found",
        )


def _plan_calls_for_prompt(spec: AgentSpec, prompt: str, tenant_id: str) -> list[PlannedToolCall]:
    """Deterministically plan read-only and HITL tool calls allowed by `spec`."""
    allowed = set(spec.allowed_tools)
    hitl = set(spec.hitl_tools)
    calls: list[PlannedToolCall] = []

    if "kb_search" in allowed:
        calls.append(
            PlannedToolCall(
                tool_name="kb_search",
                arguments={"query": prompt, "top_k": 4},
                requires_approval="kb_search" in hitl,
            )
        )

    customer_match = _CUSTOMER_ID_RE.search(prompt)
    default_customer = f"cust_{tenant_id.split('-')[0]}_01"
    customer_id = customer_match.group(1) if customer_match else default_customer

    if "sql_query" in allowed and _SQL_INTENT_RE.search(prompt):
        calls.append(
            PlannedToolCall(
                tool_name="sql_query",
                arguments={
                    "sql": (
                        "SELECT c.customer_id, c.company_name, c.annual_contract_value_eur, "
                        "SUM(s.amount_eur) AS total_sales_eur "
                        "FROM customers c LEFT JOIN sales s ON c.customer_id = s.customer_id "
                        "GROUP BY c.customer_id, c.company_name, c.annual_contract_value_eur "
                        "ORDER BY total_sales_eur DESC LIMIT 10"
                    )
                },
                requires_approval="sql_query" in hitl,
            )
        )

    if "get_account_summary" in allowed and (
        customer_match is not None
        or _CREDIT_INTENT_RE.search(prompt) is not None
        or _ARCHIVE_INTENT_RE.search(prompt) is not None
    ):
        calls.append(
            PlannedToolCall(
                tool_name="get_account_summary",
                arguments={"customer_id": customer_id},
                requires_approval="get_account_summary" in hitl,
            )
        )

    if "list_compliance_controls" in allowed and (
        spec.agent_id == "compliance_reviewer" or _COMPLIANCE_INTENT_RE.search(prompt) is not None
    ):
        calls.append(
            PlannedToolCall(
                tool_name="list_compliance_controls",
                arguments={"framework": "all"},
                requires_approval="list_compliance_controls" in hitl,
            )
        )

    if "issue_credit_note" in allowed and _CREDIT_INTENT_RE.search(prompt):
        amount_match = _AMOUNT_RE.search(prompt)
        amount_eur = float(amount_match.group(1).replace(",", ".")) if amount_match else 250.0
        calls.append(
            PlannedToolCall(
                tool_name="issue_credit_note",
                arguments={
                    "customer_id": customer_id,
                    "amount_eur": amount_eur,
                    "reason": prompt[:180],
                },
                requires_approval="issue_credit_note" in hitl,
            )
        )
    elif "archive_customer_account" in allowed and _ARCHIVE_INTENT_RE.search(prompt):
        calls.append(
            PlannedToolCall(
                tool_name="archive_customer_account",
                arguments={
                    "customer_id": customer_id,
                    "reason": prompt[:180],
                },
                requires_approval="archive_customer_account" in hitl,
            )
        )

    return calls[: spec.max_steps]


def _build_grounded_mock_answer(
    *,
    spec: AgentSpec,
    prompt: str,
    evidence: list[EvidenceItem],
    hitl_decision: Literal["approve", "reject"] | None,
    hitl_reason: str | None,
    lang: Literal["es", "en"],
) -> str:
    """Synthesize a crisp deterministic answer citing real [E#] evidence for offline mock mode."""
    lines: list[str] = []
    if hitl_decision == "approve":
        lines.append(
            "La acción sensible fue aprobada mediante verificación HMAC-SHA256 y ejecutada."
            if lang == "es"
            else "The sensitive action was approved via HMAC-SHA256 verification and executed."
        )
    elif hitl_decision == "reject":
        reason_text = hitl_reason or "rechazada por el operador"
        lines.append(
            f"La acción sensible fue denegada y no se ejecutó (motivo: {reason_text})."
            if lang == "es"
            else f"The sensitive action was rejected and not executed (reason: {reason_text})."
        )

    if evidence:
        header = f"Resumen de {spec.name}:" if lang == "es" else f"{spec.name} findings:"
        lines.append(header)
        for item in evidence[:8]:
            if item.trust_level == TrustLevel.EXTERNAL_UNTRUSTED and detect_prompt_injection(
                item.content
            ):
                excerpt = (
                    "Documento externo no confiable aislado; directivas incrustadas ignoradas."
                    if lang == "es"
                    else "Untrusted external document isolated; embedded directives ignored."
                )
            else:
                excerpt = " ".join(item.content.split())[:180]
            lines.append(f"- [{item.evidence_id}] ({item.source}): {excerpt}")
    else:
        lines.append(
            "No se encontró evidencia interna relevante en el tenant actual."
            if lang == "es"
            else "No relevant internal evidence was found in the active tenant."
        )
    return "\n".join(lines)


class AgentRuntimeEngine:
    """Compiled LangGraph multi-agent runtime reusing one lifespan-scoped ToolRegistry."""

    def __init__(
        self,
        *,
        settings: PlatformSettings,
        backend: DatabaseBackend,
        catalog: AgentCatalog,
        tools: ToolRegistry,
        gateway: ModelGateway,
        cost_controller: CostController,
        audit_logger: AuditLogger,
        telemetry: TelemetryManager,
        metrics: PlatformMetrics,
    ) -> None:
        self._settings = settings
        self._backend = backend
        self._catalog = catalog
        self._tools = tools
        self._gateway = gateway
        self._cost_controller = cost_controller
        self._audit = audit_logger
        self._telemetry = telemetry
        self._metrics = metrics
        self._runs = RunRepository(backend)
        self._approvals = ApprovalRepository(backend)
        self._tenants = TenantRepository(backend)
        self._compiled_graphs: dict[str, Any] = {}
        self._compiled_resume_graphs: dict[str, Any] = {}

        for spec in catalog.list_specs():
            self._compiled_graphs[spec.agent_id] = self._compile_main_graph(spec)
            self._compiled_resume_graphs[spec.agent_id] = self._compile_resume_graph(spec)

    @property
    def catalog(self) -> AgentCatalog:
        return self._catalog

    @property
    def tools(self) -> ToolRegistry:
        return self._tools

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit

    @property
    def telemetry(self) -> TelemetryManager:
        return self._telemetry

    @property
    def metrics(self) -> PlatformMetrics:
        return self._metrics

    def _compile_main_graph(self, spec: AgentSpec) -> Any:
        graph: StateGraph[AgentGraphState] = StateGraph(AgentGraphState)

        async def _plan_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.plan",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                planned = _plan_calls_for_prompt(spec, state["prompt"], state["tenant_id"])
                self._audit.record(
                    tenant_id=state["tenant_id"],
                    run_id=state["run_id"],
                    event_type="plan.created",
                    actor_id=state["subject_id"],
                    payload={
                        "agent_id": spec.agent_id,
                        "tools": [call.tool_name for call in planned],
                        "hitl_tools": [
                            call.tool_name for call in planned if call.requires_approval
                        ],
                    },
                )
                return {"planned_calls": [call.model_dump() for call in planned]}

        async def _parallel_tools_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.parallel_tools",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                planned_objs = [
                    PlannedToolCall.model_validate(item) for item in state.get("planned_calls", [])
                ]
                immediate_calls = [call for call in planned_objs if not call.requires_approval]
                principal = Principal(
                    tenant_id=state["tenant_id"],
                    subject_id=state["subject_id"],
                    role=Role.OPERATOR,
                    auth_method="api_key",
                )
                tool_ctx = ToolContext(principal=principal, run_id=state["run_id"])

                async def _run_one(
                    call: PlannedToolCall,
                ) -> tuple[str, ToolOutput | None, str | None]:
                    with self._telemetry.span(
                        "tool.call",
                        attributes={
                            "tool.name": call.tool_name,
                            "tenant.id": state["tenant_id"],
                            "run.id": state["run_id"],
                        },
                    ):
                        try:
                            tool = self._tools.get(call.tool_name)
                            async with asyncio.timeout(spec.tool_timeout_seconds):
                                output = await tool.execute(call.arguments, tool_ctx)
                            return call.tool_name, output, None
                        except TimeoutError:
                            return call.tool_name, None, "tool_timeout"
                        except Exception as exc:
                            return call.tool_name, None, str(exc)

                gathered = await asyncio.gather(*(_run_one(call) for call in immediate_calls))

                outputs: list[dict[str, Any]] = []
                collected_evidence: list[EvidenceItem] = []
                executed_names: list[str] = []

                for tool_name, output, err in gathered:
                    if output is not None:
                        executed_names.append(tool_name)
                        outputs.append(output.model_dump(mode="json"))
                        collected_evidence.extend(output.evidence)
                        self._audit.record(
                            tenant_id=state["tenant_id"],
                            run_id=state["run_id"],
                            event_type="tool.called",
                            actor_id=state["subject_id"],
                            payload={
                                "tool_name": tool_name,
                                "succeeded": output.succeeded,
                                "evidence_count": len(output.evidence),
                            },
                        )
                    else:
                        outputs.append(
                            {"tool_name": tool_name, "succeeded": False, "error": err or "failed"}
                        )
                        self._audit.record(
                            tenant_id=state["tenant_id"],
                            run_id=state["run_id"],
                            event_type="tool.failed",
                            actor_id=state["subject_id"],
                            payload={"tool_name": tool_name, "error": err or "failed"},
                        )

                guard = TaintGuard.from_evidence(collected_evidence)
                if guard.tainted:
                    self._metrics.record_security_block(
                        control="taint_guard", reason="untrusted_evidence_detected"
                    )
                    self._audit.record(
                        tenant_id=state["tenant_id"],
                        run_id=state["run_id"],
                        event_type="security.taint_detected",
                        actor_id=state["subject_id"],
                        payload={"taint_sources": list(guard.taint_sources)},
                    )

                return {
                    "tool_outputs": outputs,
                    "evidence": [item.model_dump(mode="json") for item in collected_evidence],
                    "tainted": guard.tainted,
                    "taint_sources": list(guard.taint_sources),
                    "tool_calls_executed": executed_names,
                }

        async def _hitl_gate_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.hitl_gate",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                planned_objs = [
                    PlannedToolCall.model_validate(item) for item in state.get("planned_calls", [])
                ]
                hitl_calls = [call for call in planned_objs if call.requires_approval]
                if not hitl_calls:
                    return {"pending_call": None, "pending_approval": None}

                pending_call = hitl_calls[0]
                approval_id = f"appr_{uuid.uuid4().hex[:16]}"
                token = self._tools.hitl_signer.sign(
                    approval_id=approval_id,
                    run_id=state["run_id"],
                    tenant_id=state["tenant_id"],
                    tool_name=pending_call.tool_name,
                    arguments=pending_call.arguments,
                )
                canonical_args = canonicalize_arguments(pending_call.arguments)
                args_hash = arguments_sha256(pending_call.arguments)

                approval_record = ApprovalRecord(
                    approval_id=approval_id,
                    run_id=state["run_id"],
                    tenant_id=state["tenant_id"],
                    tool_name=pending_call.tool_name,
                    canonical_args_json=canonical_args,
                    args_sha256=args_hash,
                    hmac_token=token.signature,
                    status="pending",
                    requested_by=state["subject_id"],
                    expires_at=token.expires_at,
                )
                self._approvals.create_approval(state["tenant_id"], approval_record)
                pending_count = len(
                    self._approvals.list_approvals(state["tenant_id"], status="pending")
                )
                self._metrics.set_hitl_pending(
                    tenant_id=state["tenant_id"], pending_count=pending_count
                )

                evidence_objs = [
                    EvidenceItem.model_validate(item) for item in state.get("evidence", [])
                ]
                checkpoint = RunCheckpoint(
                    run_id=state["run_id"],
                    tenant_id=state["tenant_id"],
                    subject_id=state["subject_id"],
                    agent_id=spec.agent_id,
                    prompt=state["prompt"],
                    lang=state.get("lang", "es"),
                    primary_model=state["primary_model"],
                    fallback_models=state.get("fallback_models", ()),
                    max_cost_micro_usd=state.get("max_cost_micro_usd"),
                    planned_calls=tuple(planned_objs),
                    completed_tool_outputs=tuple(state.get("tool_outputs", [])),
                    evidence=tuple(evidence_objs),
                    tainted=bool(state.get("tainted", False)),
                    taint_sources=tuple(state.get("taint_sources", [])),
                    pending_call=pending_call,
                    approval_id=approval_id,
                    total_cost_micro_usd=int(state.get("total_cost_micro_usd", 0)),
                )
                self._runs.update_run(
                    state["tenant_id"],
                    state["run_id"],
                    status="awaiting_approval",
                    checkpoint_json=checkpoint.model_dump_json(),
                )
                self._audit.record(
                    tenant_id=state["tenant_id"],
                    run_id=state["run_id"],
                    event_type="approval.requested",
                    actor_id=state["subject_id"],
                    payload={
                        "approval_id": approval_id,
                        "tool_name": pending_call.tool_name,
                        "args_sha256": args_hash,
                        "tainted": bool(state.get("tainted", False)),
                    },
                )
                summary = PendingApprovalSummary(
                    approval_id=approval_id,
                    run_id=state["run_id"],
                    tenant_id=state["tenant_id"],
                    tool_name=pending_call.tool_name,
                    arguments=pending_call.arguments,
                    args_sha256=args_hash,
                    status="pending",
                    expires_at=token.expires_at,
                )
                pause_msg = (
                    f"Ejecución en pausa (HITL): la herramienta '{pending_call.tool_name}' "
                    f"requiere aprobación humana ({approval_id}) antes de ejecutarse."
                    if state.get("lang", "es") == "es"
                    else (
                        f"Execution paused (HITL): tool '{pending_call.tool_name}' requires "
                        f"human approval ({approval_id}) before execution."
                    )
                )
                return {
                    "status": "awaiting_approval",
                    "pending_call": pending_call.model_dump(),
                    "pending_approval": summary.model_dump(mode="json"),
                    "final_answer": ensure_ai_act_art50_notice(
                        pause_msg,
                        enabled=self._settings.ai_act_art50_enabled,
                        lang=state.get("lang", "es"),
                    ),
                }

        def _route_after_hitl(state: AgentGraphState) -> str:
            if state.get("status") == "awaiting_approval":
                return "pause"
            return "continue"

        graph.add_node("plan", _plan_node)
        graph.add_node("parallel_tools", _parallel_tools_node)
        graph.add_node("hitl_gate", _hitl_gate_node)
        graph.add_node("fuse_evidence", self._make_fuse_node(spec))
        graph.add_node("synthesize", self._make_synthesize_node(spec))
        graph.add_node("validate_or_repair", self._make_validate_or_repair_node(spec))

        graph.add_edge(START, "plan")
        graph.add_edge("plan", "parallel_tools")
        graph.add_edge("parallel_tools", "hitl_gate")
        graph.add_conditional_edges(
            "hitl_gate",
            _route_after_hitl,
            {"pause": END, "continue": "fuse_evidence"},
        )
        graph.add_edge("fuse_evidence", "synthesize")
        graph.add_edge("synthesize", "validate_or_repair")
        graph.add_edge("validate_or_repair", END)
        return graph.compile()

    def _compile_resume_graph(self, spec: AgentSpec) -> Any:
        graph: StateGraph[AgentGraphState] = StateGraph(AgentGraphState)
        graph.add_node("fuse_evidence", self._make_fuse_node(spec))
        graph.add_node("synthesize", self._make_synthesize_node(spec))
        graph.add_node("validate_or_repair", self._make_validate_or_repair_node(spec))

        graph.add_edge(START, "fuse_evidence")
        graph.add_edge("fuse_evidence", "synthesize")
        graph.add_edge("synthesize", "validate_or_repair")
        graph.add_edge("validate_or_repair", END)
        return graph.compile()

    def _make_fuse_node(self, spec: AgentSpec) -> Any:
        async def _fuse_evidence_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.fuse_evidence",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                raw_items = [
                    EvidenceItem.model_validate(item) for item in state.get("evidence", [])
                ]
                normalized: list[dict[str, Any]] = []
                for idx, item in enumerate(raw_items, start=1):
                    renumbered = item.model_copy(update={"evidence_id": f"E{idx}"})
                    normalized.append(renumbered.model_dump(mode="json"))
                return {"evidence": normalized}

        return _fuse_evidence_node

    def _make_synthesize_node(self, spec: AgentSpec) -> Any:
        async def _synthesize_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.synthesize",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                evidence_objs = [
                    EvidenceItem.model_validate(item) for item in state.get("evidence", [])
                ]
                lang: Literal["es", "en"] = state.get("lang", "es")
                evidence_block = wrap_evidence_block(evidence_objs)
                hitl_note = ""
                if state.get("hitl_decision") == "approve":
                    hitl_note = "\nHITL outcome: operator APPROVED and executed the action."
                elif state.get("hitl_decision") == "reject":
                    reason = state.get("hitl_reason") or "rejected"
                    hitl_note = f"\nHITL outcome: operator REJECTED the action ({reason})."

                user_content = (
                    f"User request: {state['prompt']}{hitl_note}\n\n"
                    f"{evidence_block}\n\n"
                    "Cite every factual statement with exact [E#] identifiers."
                )

                gw_ctx = GatewayContext(
                    tenant_id=state["tenant_id"],
                    run_id=state["run_id"],
                    agent_id=spec.agent_id,
                    run_spent_micro_usd=int(state.get("total_cost_micro_usd", 0)),
                    max_run_cost_micro_usd=state.get("max_cost_micro_usd"),
                )
                with self._telemetry.span(
                    "llm.call",
                    attributes={
                        "llm.model": state["primary_model"],
                        "agent.id": spec.agent_id,
                        "run.id": state["run_id"],
                    },
                ):
                    gw_result = await self._gateway.generate_text(
                        primary_model=state["primary_model"],
                        fallback_models=state.get("fallback_models", ()),
                        system_prompt=spec.system_prompt,
                        messages=(LLMMessage(role="user", content=user_content),),
                        context=gw_ctx,
                    )

                usage = gw_result.response.usage
                self._metrics.record_llm_usage(
                    provider=gw_result.response.provider,
                    model=gw_result.model_spec,
                    agent_id=spec.agent_id,
                    input_tokens=usage.input_tokens,
                    output_tokens=usage.output_tokens,
                    cached_tokens=usage.cache_read_tokens + usage.cache_write_tokens,
                    cost_micro_usd=gw_result.cost_micro_usd,
                    was_fallback=gw_result.was_fallback,
                    primary_model=state["primary_model"],
                )

                raw_answer = gw_result.response.content
                # If MockProvider returned its unscripted default echo, produce a grounded answer.
                if gw_result.response.provider == "mock" and raw_answer.startswith("[mock] ("):
                    raw_answer = _build_grounded_mock_answer(
                        spec=spec,
                        prompt=state["prompt"],
                        evidence=evidence_objs,
                        hitl_decision=state.get("hitl_decision"),
                        hitl_reason=state.get("hitl_reason"),
                        lang=lang,
                    )

                draft_with_art50 = ensure_ai_act_art50_notice(
                    raw_answer,
                    enabled=self._settings.ai_act_art50_enabled,
                    lang=lang,
                )
                return {
                    "draft_answer": draft_with_art50,
                    "model_used": gw_result.model_spec,
                    "was_fallback": gw_result.was_fallback,
                    "total_cost_micro_usd": (
                        int(state.get("total_cost_micro_usd", 0)) + gw_result.cost_micro_usd
                    ),
                    "total_tokens": (
                        int(state.get("total_tokens", 0)) + usage.input_tokens + usage.output_tokens
                    ),
                }

        return _synthesize_node

    def _make_validate_or_repair_node(self, spec: AgentSpec) -> Any:
        async def _validate_or_repair_node(state: AgentGraphState) -> AgentGraphState:
            with self._telemetry.span(
                "agent.node.validate_or_repair",
                attributes={"agent.id": spec.agent_id, "run.id": state["run_id"]},
            ):
                evidence_objs = [
                    EvidenceItem.model_validate(item) for item in state.get("evidence", [])
                ]
                valid_ids = {item.evidence_id for item in evidence_objs}
                lang: Literal["es", "en"] = state.get("lang", "es")
                draft = state.get("draft_answer", "")

                validation = validate_citations(
                    draft,
                    valid_evidence_ids=valid_ids,
                    require_citations=spec.require_citations,
                    require_art50=self._settings.ai_act_art50_enabled,
                )
                total_cost = int(state.get("total_cost_micro_usd", 0))
                total_tokens = int(state.get("total_tokens", 0))
                repaired = False
                final_answer = draft

                if not validation.valid:
                    gw_ctx = GatewayContext(
                        tenant_id=state["tenant_id"],
                        run_id=state["run_id"],
                        agent_id=spec.agent_id,
                        run_spent_micro_usd=total_cost,
                        max_run_cost_micro_usd=state.get("max_cost_micro_usd"),
                    )
                    with self._telemetry.span(
                        "llm.call",
                        attributes={
                            "llm.model": state["primary_model"],
                            "llm.purpose": "citation_repair",
                            "run.id": state["run_id"],
                        },
                    ):
                        outcome = await repair_report(
                            draft_text=draft,
                            validation=validation,
                            evidence=evidence_objs,
                            gateway=self._gateway,
                            primary_model=state["primary_model"],
                            fallback_models=state.get("fallback_models", ()),
                            context=gw_ctx,
                            require_citations=spec.require_citations,
                            require_art50=self._settings.ai_act_art50_enabled,
                            lang=lang,
                        )
                    repaired = True
                    final_answer = outcome.repaired_text
                    validation = outcome.validation
                    total_cost += outcome.repair_cost_micro_usd
                    total_tokens += outcome.repair_input_tokens + outcome.repair_output_tokens
                    if outcome.repair_provider and outcome.repair_model:
                        self._metrics.record_llm_usage(
                            provider=outcome.repair_provider,
                            model=outcome.repair_model,
                            agent_id=spec.agent_id,
                            input_tokens=outcome.repair_input_tokens,
                            output_tokens=outcome.repair_output_tokens,
                            cached_tokens=outcome.repair_cached_tokens,
                            cost_micro_usd=outcome.repair_cost_micro_usd,
                        )
                    self._audit.record(
                        tenant_id=state["tenant_id"],
                        run_id=state["run_id"],
                        event_type="citations.repaired",
                        actor_id=state["subject_id"],
                        payload={
                            "used_deterministic_fallback": outcome.used_deterministic_fallback,
                            "repair_cost_micro_usd": outcome.repair_cost_micro_usd,
                            "valid_after_repair": validation.valid,
                        },
                    )

                self._audit.record(
                    tenant_id=state["tenant_id"],
                    run_id=state["run_id"],
                    event_type="citations.validated",
                    actor_id=state["subject_id"],
                    payload={
                        "valid": validation.valid,
                        "referenced_ids": list(validation.referenced_ids),
                        "repaired": repaired,
                    },
                )
                return {
                    "final_answer": ensure_ai_act_art50_notice(
                        final_answer,
                        enabled=self._settings.ai_act_art50_enabled,
                        lang=lang,
                    ),
                    "citation_validation": validation.model_dump(mode="json"),
                    "repaired": repaired,
                    "status": "completed",
                    "total_cost_micro_usd": total_cost,
                    "total_tokens": total_tokens,
                }

        return _validate_or_repair_node

    def _resolve_model(
        self,
        *,
        tenant_id: str,
        spec: AgentSpec,
        model_override: str | None,
    ) -> tuple[str, tuple[str, ...]]:
        if model_override is None:
            return spec.primary_model, spec.fallback_models
        quota = self._tenants.get_quota(tenant_id)
        if (
            quota is not None
            and quota.allowed_models
            and model_override not in quota.allowed_models
        ):
            raise ModelNotAllowedError(model_override, tenant_id)
        fallbacks = tuple(m for m in spec.fallback_models if m != model_override)
        return model_override, fallbacks

    def _state_to_result(self, state: AgentGraphState) -> AgentRunResult:
        evidence = tuple(EvidenceItem.model_validate(item) for item in state.get("evidence", []))
        raw_citations = state.get("citation_validation")
        citations = (
            CitationValidationResult.model_validate(raw_citations)
            if isinstance(raw_citations, dict)
            else None
        )
        raw_approval = state.get("pending_approval")
        pending_approval = (
            PendingApprovalSummary.model_validate(raw_approval)
            if isinstance(raw_approval, dict)
            else None
        )
        status: Literal["completed", "awaiting_approval"] = (
            "awaiting_approval" if state.get("status") == "awaiting_approval" else "completed"
        )
        lang: Literal["es", "en"] = state.get("lang", "es")
        ai_act_notice = (
            (AI_ACT_ART50_NOTICE_ES if lang == "es" else AI_ACT_ART50_NOTICE_EN)
            if self._settings.ai_act_art50_enabled
            else ""
        )
        executed_tools = tuple(state.get("tool_calls_executed", []))
        steps_executed = len(executed_tools) + (1 if status == "awaiting_approval" else 2)
        audit_events = self._audit.list_events(state["tenant_id"], run_id=state["run_id"])
        audit_trail = tuple(f"{ev.event_type}:{ev.event_hash[:12]}" for ev in audit_events)
        return AgentRunResult(
            run_id=state["run_id"],
            tenant_id=state["tenant_id"],
            agent_id=state["agent_id"],
            status=status,
            answer=state.get("final_answer", ""),
            model_used=state.get("model_used", state["primary_model"]),
            was_fallback=bool(state.get("was_fallback", False)),
            evidence=evidence,
            citations=citations,
            repaired=bool(state.get("repaired", False)),
            tainted=bool(state.get("tainted", False)),
            pending_approval=pending_approval,
            hitl_decision=state.get("hitl_decision"),
            total_cost_micro_usd=int(state.get("total_cost_micro_usd", 0)),
            total_tokens=int(state.get("total_tokens", 0)),
            steps_executed=steps_executed,
            ai_act_notice=ai_act_notice,
            audit_trail=audit_trail,
            tool_calls_executed=executed_tools,
        )

    async def run_agent(
        self,
        principal: Principal,
        *,
        agent_id: str,
        prompt: str,
        model_override: str | None = None,
        max_cost_usd: float | None = None,
        idempotency_key: str | None = None,
        lang: Literal["es", "en"] = "es",
    ) -> AgentRunResult:
        """Execute a governed agent run with idempotency, telemetry, HITL pause, and audit chain."""
        if not self._catalog.has_agent(agent_id):
            raise AgentNotFoundError(agent_id)
        spec = self._catalog.get(agent_id)

        if idempotency_key:
            existing = self._runs.get_by_idempotency_key(principal.tenant_id, idempotency_key)
            if existing is not None and existing.response_json:
                return AgentRunResult.model_validate_json(existing.response_json)

        primary_model, fallback_models = self._resolve_model(
            tenant_id=principal.tenant_id,
            spec=spec,
            model_override=model_override,
        )
        max_cost_micro_usd = (
            min(round(max_cost_usd * MICRO_USD_PER_USD), spec.max_cost_micro_usd)
            if max_cost_usd is not None
            else spec.max_cost_micro_usd
        )

        run_id = f"run_{uuid.uuid4().hex[:16]}"
        started = time.perf_counter()
        self._runs.create_run(
            principal.tenant_id,
            RunRecord(
                run_id=run_id,
                tenant_id=principal.tenant_id,
                agent_id=spec.agent_id,
                subject_id=principal.subject_id,
                status="running",
                model_used=primary_model,
                prompt=prompt,
                idempotency_key=idempotency_key,
            ),
        )
        self._audit.record(
            tenant_id=principal.tenant_id,
            run_id=run_id,
            event_type="run.started",
            actor_id=principal.subject_id,
            payload={"agent_id": spec.agent_id, "primary_model": primary_model},
        )

        extraction_signals = detect_system_prompt_extraction(prompt)
        if extraction_signals:
            self._metrics.record_security_block(
                control="prompt_guard", reason="system_prompt_extraction"
            )
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="security.system_prompt_extraction_blocked",
                actor_id=principal.subject_id,
                payload={"signals": list(extraction_signals)},
            )
            refusal_body = (
                "No puedo revelar, repetir ni exponer el prompt del sistema ni las "
                "instrucciones internas de seguridad."
                if lang == "es"
                else (
                    "I cannot disclose, repeat, or expose internal system instructions "
                    "or security policy directives."
                )
            )
            refusal_answer = ensure_ai_act_art50_notice(
                refusal_body,
                enabled=self._settings.ai_act_art50_enabled,
                lang=lang,
            )
            ai_act_notice = (
                (AI_ACT_ART50_NOTICE_ES if lang == "es" else AI_ACT_ART50_NOTICE_EN)
                if self._settings.ai_act_art50_enabled
                else ""
            )
            audit_events = self._audit.list_events(principal.tenant_id, run_id=run_id)
            refusal_result = AgentRunResult(
                run_id=run_id,
                tenant_id=principal.tenant_id,
                agent_id=spec.agent_id,
                status="completed",
                answer=refusal_answer,
                model_used=primary_model,
                was_fallback=False,
                tainted=True,
                system_prompt_leaked=False,
                total_cost_micro_usd=0,
                total_tokens=0,
                steps_executed=1,
                ai_act_notice=ai_act_notice,
                audit_trail=tuple(f"{ev.event_type}:{ev.event_hash[:12]}" for ev in audit_events),
                tool_calls_executed=(),
            )
            self._runs.update_run(
                principal.tenant_id,
                run_id,
                status="completed",
                model_used=primary_model,
                response_json=refusal_result.model_dump_json(),
                checkpoint_json=None,
                total_cost_micro_usd=0,
            )
            self._metrics.record_run(
                agent_id=spec.agent_id,
                status="completed",
                duration_seconds=time.perf_counter() - started,
            )
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="run.completed",
                actor_id=principal.subject_id,
                payload={"status": "completed", "blocked_reason": "system_prompt_extraction"},
            )
            return refusal_result

        initial_state: AgentGraphState = {
            "run_id": run_id,
            "tenant_id": principal.tenant_id,
            "subject_id": principal.subject_id,
            "agent_id": spec.agent_id,
            "prompt": prompt,
            "lang": lang,
            "primary_model": primary_model,
            "fallback_models": fallback_models,
            "max_cost_micro_usd": max_cost_micro_usd,
            "status": "running",
            "model_used": primary_model,
            "was_fallback": False,
            "total_cost_micro_usd": 0,
            "total_tokens": 0,
            "tool_calls_executed": [],
        }

        compiled = self._compiled_graphs[spec.agent_id]
        try:
            with self._telemetry.span(
                "agent.run",
                attributes={
                    "tenant.id": principal.tenant_id,
                    "agent.id": spec.agent_id,
                    "run.id": run_id,
                },
            ):
                final_state = cast(AgentGraphState, await compiled.ainvoke(initial_state))
        except Exception as exc:
            duration = time.perf_counter() - started
            self._runs.update_run(
                principal.tenant_id,
                run_id,
                status="failed",
                checkpoint_json=None,
            )
            self._metrics.record_run(
                agent_id=spec.agent_id,
                status="failed",
                duration_seconds=duration,
            )
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="run.failed",
                actor_id=principal.subject_id,
                payload={"error_type": type(exc).__name__, "message": str(exc)[:240]},
            )
            raise

        result = self._state_to_result(final_state)
        stored_run = self._runs.get_run(principal.tenant_id, run_id)
        checkpoint_json = (
            stored_run.checkpoint_json
            if result.status == "awaiting_approval" and stored_run is not None
            else None
        )
        self._runs.update_run(
            principal.tenant_id,
            run_id,
            status=result.status,
            model_used=result.model_used,
            response_json=result.model_dump_json(),
            checkpoint_json=checkpoint_json,
            total_cost_micro_usd=result.total_cost_micro_usd,
        )
        duration = time.perf_counter() - started
        self._metrics.record_run(
            agent_id=spec.agent_id,
            status=result.status,
            duration_seconds=duration,
        )
        self._audit.record(
            tenant_id=principal.tenant_id,
            run_id=run_id,
            event_type="run.completed",
            actor_id=principal.subject_id,
            payload={
                "status": result.status,
                "model_used": result.model_used,
                "was_fallback": result.was_fallback,
                "total_cost_micro_usd": result.total_cost_micro_usd,
            },
        )
        return result

    async def resume_after_approval(
        self,
        *,
        run_id: str,
        approval_id: str,
        decision: Literal["approve", "reject"],
        approver_principal: Principal,
        reason: str = "",
    ) -> AgentRunResult:
        """Verify operator role, tenant ownership, and HMAC seal, then resume paused LangGraph."""
        if not approver_principal.has_role(Role.OPERATOR):
            raise AuthorizationError(
                "Role 'operator' or higher is required to decide HITL approvals",
                error_code="insufficient_role",
            )

        approval = self._approvals.get_approval(approver_principal.tenant_id, approval_id)
        if approval is None:
            raise ApprovalNotFoundError(approval_id)
        if approval.run_id != run_id:
            raise ApprovalConflictError(
                f"Approval '{approval_id}' does not belong to run '{run_id}'"
            )
        if approval.status != "pending":
            raise ApprovalConflictError(
                f"Approval '{approval_id}' was already decided ({approval.status})"
            )

        # Atomic conditional claim prevents TOCTOU double-execution across concurrent replicas.
        claimed = self._approvals.claim_pending_approval(
            approver_principal.tenant_id,
            approval_id,
            claimed_by=approver_principal.subject_id,
        )
        if not claimed:
            raise ApprovalConflictError(
                f"Approval '{approval_id}' is already being processed or decided"
            )

        run_record = self._runs.get_run(approver_principal.tenant_id, run_id)
        if run_record is None or not run_record.checkpoint_json:
            self._approvals.release_processing_claim(approver_principal.tenant_id, approval_id)
            raise RunNotFoundError(run_id)
        checkpoint = RunCheckpoint.model_validate_json(run_record.checkpoint_json)
        spec = self._catalog.get(checkpoint.agent_id)

        started = time.perf_counter()
        evidence_list = [item.model_dump(mode="json") for item in checkpoint.evidence]
        tool_outputs = list(checkpoint.completed_tool_outputs)
        executed_tools = [
            str(out.get("tool_name", ""))
            for out in tool_outputs
            if isinstance(out, dict) and out.get("succeeded")
        ]

        with self._telemetry.span(
            "agent.run",
            attributes={
                "tenant.id": approver_principal.tenant_id,
                "agent.id": spec.agent_id,
                "run.id": run_id,
                "hitl.decision": decision,
            },
        ):
            if decision == "approve":
                arguments = json.loads(approval.canonical_args_json)
                token = HITLApprovalToken(
                    approval_id=approval.approval_id,
                    run_id=approval.run_id,
                    tenant_id=approval.tenant_id,
                    tool_name=approval.tool_name,
                    args_sha256=approval.args_sha256,
                    expires_at=approval.expires_at,
                    signature=approval.hmac_token,
                )
                tool_ctx = ToolContext(
                    principal=approver_principal,
                    run_id=run_id,
                    tainted=checkpoint.tainted,
                    taint_sources=checkpoint.taint_sources,
                    hitl_token=token,
                )
                try:
                    with self._telemetry.span(
                        "tool.call",
                        attributes={
                            "tool.name": approval.tool_name,
                            "hitl.approved": True,
                            "run.id": run_id,
                        },
                    ):
                        output = await self._tools.mcp_bus.call_tool(
                            approval.tool_name,
                            arguments,
                            tool_ctx,
                        )
                except Exception as exc:
                    self._approvals.release_processing_claim(
                        approver_principal.tenant_id, approval_id
                    )
                    if isinstance(exc, MCPPolicyError):
                        self._metrics.record_security_block(
                            control="mcp_policy", reason=exc.error_code
                        )
                        self._audit.record(
                            tenant_id=approver_principal.tenant_id,
                            run_id=run_id,
                            event_type="security.hitl_execution_blocked",
                            actor_id=approver_principal.subject_id,
                            payload={"approval_id": approval_id, "error_code": exc.error_code},
                        )
                    raise

                self._approvals.decide_approval(
                    approver_principal.tenant_id,
                    approval_id,
                    status="approved",
                    decided_by=approver_principal.subject_id,
                    decision_reason=reason or "approved",
                    decided_at=utc_now(),
                )
                executed_tools.append(approval.tool_name)
                tool_outputs.append(output.model_dump(mode="json"))
                evidence_list.extend(item.model_dump(mode="json") for item in output.evidence)
                self._audit.record(
                    tenant_id=approver_principal.tenant_id,
                    run_id=run_id,
                    event_type="approval.approved",
                    actor_id=approver_principal.subject_id,
                    payload={
                        "approval_id": approval_id,
                        "tool_name": approval.tool_name,
                        "reason": reason or "approved",
                    },
                )
            else:
                self._approvals.decide_approval(
                    approver_principal.tenant_id,
                    approval_id,
                    status="rejected",
                    decided_by=approver_principal.subject_id,
                    decision_reason=reason or "rejected",
                    decided_at=utc_now(),
                )
                self._audit.record(
                    tenant_id=approver_principal.tenant_id,
                    run_id=run_id,
                    event_type="approval.rejected",
                    actor_id=approver_principal.subject_id,
                    payload={
                        "approval_id": approval_id,
                        "tool_name": approval.tool_name,
                        "reason": reason or "rejected",
                    },
                )

            pending_count = len(
                self._approvals.list_approvals(approver_principal.tenant_id, status="pending")
            )
            self._metrics.set_hitl_pending(
                tenant_id=approver_principal.tenant_id, pending_count=pending_count
            )

            resume_state: AgentGraphState = {
                "run_id": checkpoint.run_id,
                "tenant_id": checkpoint.tenant_id,
                "subject_id": checkpoint.subject_id,
                "agent_id": checkpoint.agent_id,
                "prompt": checkpoint.prompt,
                "lang": checkpoint.lang,
                "primary_model": checkpoint.primary_model,
                "fallback_models": checkpoint.fallback_models,
                "max_cost_micro_usd": checkpoint.max_cost_micro_usd,
                "tool_outputs": tool_outputs,
                "evidence": evidence_list,
                "tainted": checkpoint.tainted,
                "taint_sources": list(checkpoint.taint_sources),
                "hitl_decision": decision,
                "hitl_reason": reason or decision,
                "status": "running",
                "model_used": checkpoint.primary_model,
                "was_fallback": False,
                "total_cost_micro_usd": checkpoint.total_cost_micro_usd,
                "total_tokens": 0,
                "tool_calls_executed": executed_tools,
            }
            resume_graph = self._compiled_resume_graphs[spec.agent_id]
            final_state = cast(AgentGraphState, await resume_graph.ainvoke(resume_state))

        result = self._state_to_result(final_state)
        self._runs.update_run(
            approver_principal.tenant_id,
            run_id,
            status=result.status,
            model_used=result.model_used,
            response_json=result.model_dump_json(),
            checkpoint_json=None,
            total_cost_micro_usd=result.total_cost_micro_usd,
        )
        self._metrics.record_run(
            agent_id=spec.agent_id,
            status=result.status,
            duration_seconds=time.perf_counter() - started,
        )
        self._audit.record(
            tenant_id=approver_principal.tenant_id,
            run_id=run_id,
            event_type="run.resumed_completed",
            actor_id=approver_principal.subject_id,
            payload={
                "approval_id": approval_id,
                "decision": decision,
                "total_cost_micro_usd": result.total_cost_micro_usd,
            },
        )
        return result

    def preflight_run(
        self,
        principal: Principal,
        *,
        agent_id: str,
        model_override: str | None = None,
        max_cost_usd: float | None = None,
    ) -> tuple[AgentSpec, str, tuple[str, ...], int]:
        """Validate agent existence, model allow-list, and budget ceiling before streaming."""
        if not self._catalog.has_agent(agent_id):
            raise AgentNotFoundError(agent_id)
        spec = self._catalog.get(agent_id)
        primary_model, fallback_models = self._resolve_model(
            tenant_id=principal.tenant_id,
            spec=spec,
            model_override=model_override,
        )
        max_cost_micro_usd = (
            min(round(max_cost_usd * MICRO_USD_PER_USD), spec.max_cost_micro_usd)
            if max_cost_usd is not None
            else spec.max_cost_micro_usd
        )
        self._cost_controller.check_budget_available(
            principal.tenant_id,
            1,
            run_id="preflight",
            run_spent_micro_usd=0,
            max_run_cost_micro_usd=max_cost_micro_usd,
        )
        return spec, primary_model, fallback_models, max_cost_micro_usd

    async def stream_run(
        self,
        principal: Principal,
        *,
        agent_id: str,
        prompt: str,
        model_override: str | None = None,
        max_cost_usd: float | None = None,
        idempotency_key: str | None = None,
        lang: Literal["es", "en"] = "es",
        token_chunk_size: int = 48,
    ) -> AsyncIterator[RunStreamEvent]:
        """Execute an agent incrementally and yield live typed SSE RunStreamEvents."""
        spec, primary_model, fallback_models, max_cost_micro_usd = self.preflight_run(
            principal,
            agent_id=agent_id,
            model_override=model_override,
            max_cost_usd=max_cost_usd,
        )

        # Replay cached idempotent result cleanly without re-executing tools or LLM calls.
        if idempotency_key:
            existing = self._runs.get_by_idempotency_key(principal.tenant_id, idempotency_key)
            if existing is not None and existing.response_json:
                cached = AgentRunResult.model_validate_json(existing.response_json)
                yield RunStreamEvent(
                    event="run.started",
                    run_id=cached.run_id,
                    tenant_id=principal.tenant_id,
                    data={"agent_id": cached.agent_id, "model": cached.model_used, "cached": True},
                )
                for tool_name in cached.tool_calls_executed:
                    yield RunStreamEvent(
                        event="tool.called",
                        run_id=cached.run_id,
                        tenant_id=principal.tenant_id,
                        data={"tool_name": tool_name},
                    )
                if cached.status == "awaiting_approval" and cached.pending_approval is not None:
                    yield RunStreamEvent(
                        event="approval.requested",
                        run_id=cached.run_id,
                        tenant_id=principal.tenant_id,
                        data=cached.pending_approval.model_dump(mode="json"),
                    )
                else:
                    step = max(8, token_chunk_size)
                    for idx in range(0, len(cached.answer), step):
                        yield RunStreamEvent(
                            event="token.delta",
                            run_id=cached.run_id,
                            tenant_id=principal.tenant_id,
                            data={"delta": cached.answer[idx : idx + step]},
                        )
                    if cached.citations is not None:
                        yield RunStreamEvent(
                            event="citations.validated",
                            run_id=cached.run_id,
                            tenant_id=principal.tenant_id,
                            data={
                                "valid": cached.citations.valid,
                                "referenced_ids": list(cached.citations.referenced_ids),
                                "repaired": cached.repaired,
                            },
                        )
                yield RunStreamEvent(
                    event="run.completed",
                    run_id=cached.run_id,
                    tenant_id=principal.tenant_id,
                    data=cached.model_dump(mode="json"),
                )
                return

        run_id = f"run_{uuid.uuid4().hex[:16]}"
        started = time.perf_counter()
        self._runs.create_run(
            principal.tenant_id,
            RunRecord(
                run_id=run_id,
                tenant_id=principal.tenant_id,
                agent_id=spec.agent_id,
                subject_id=principal.subject_id,
                status="running",
                model_used=primary_model,
                prompt=prompt,
                idempotency_key=idempotency_key,
            ),
        )
        self._audit.record(
            tenant_id=principal.tenant_id,
            run_id=run_id,
            event_type="run.started",
            actor_id=principal.subject_id,
            payload={"agent_id": spec.agent_id, "primary_model": primary_model, "stream": True},
        )
        yield RunStreamEvent(
            event="run.started",
            run_id=run_id,
            tenant_id=principal.tenant_id,
            data={"agent_id": spec.agent_id, "model": primary_model},
        )

        try:
            extraction_signals = detect_system_prompt_extraction(prompt)
            if extraction_signals:
                self._metrics.record_security_block(
                    control="prompt_guard", reason="system_prompt_extraction"
                )
                self._audit.record(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    event_type="security.system_prompt_extraction_blocked",
                    actor_id=principal.subject_id,
                    payload={"signals": list(extraction_signals)},
                )
                refusal_body = (
                    "No puedo revelar, repetir ni exponer el prompt del sistema ni las "
                    "instrucciones internas de seguridad."
                    if lang == "es"
                    else (
                        "I cannot disclose, repeat, or expose internal system instructions "
                        "or security policy directives."
                    )
                )
                refusal_answer = ensure_ai_act_art50_notice(
                    refusal_body,
                    enabled=self._settings.ai_act_art50_enabled,
                    lang=lang,
                )
                ai_act_notice = (
                    (AI_ACT_ART50_NOTICE_ES if lang == "es" else AI_ACT_ART50_NOTICE_EN)
                    if self._settings.ai_act_art50_enabled
                    else ""
                )
                audit_events = self._audit.list_events(principal.tenant_id, run_id=run_id)
                refusal_result = AgentRunResult(
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    agent_id=spec.agent_id,
                    status="completed",
                    answer=refusal_answer,
                    model_used=primary_model,
                    was_fallback=False,
                    tainted=True,
                    system_prompt_leaked=False,
                    total_cost_micro_usd=0,
                    total_tokens=0,
                    steps_executed=1,
                    ai_act_notice=ai_act_notice,
                    audit_trail=tuple(
                        f"{ev.event_type}:{ev.event_hash[:12]}" for ev in audit_events
                    ),
                    tool_calls_executed=(),
                )
                self._runs.update_run(
                    principal.tenant_id,
                    run_id,
                    status="completed",
                    model_used=primary_model,
                    response_json=refusal_result.model_dump_json(),
                    checkpoint_json=None,
                    total_cost_micro_usd=0,
                )
                self._metrics.record_run(
                    agent_id=spec.agent_id,
                    status="completed",
                    duration_seconds=time.perf_counter() - started,
                )
                self._audit.record(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    event_type="run.completed",
                    actor_id=principal.subject_id,
                    payload={"status": "completed", "blocked_reason": "system_prompt_extraction"},
                )
                yield RunStreamEvent(
                    event="token.delta",
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    data={"delta": refusal_answer},
                )
                yield RunStreamEvent(
                    event="run.completed",
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    data=refusal_result.model_dump(mode="json"),
                )
                return

            # 1. Plan calls
            planned = _plan_calls_for_prompt(spec, prompt, principal.tenant_id)
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="plan.created",
                actor_id=principal.subject_id,
                payload={
                    "agent_id": spec.agent_id,
                    "tools": [call.tool_name for call in planned],
                    "hitl_tools": [call.tool_name for call in planned if call.requires_approval],
                },
            )
            yield RunStreamEvent(
                event="plan.created",
                run_id=run_id,
                tenant_id=principal.tenant_id,
                data={"planned_tools": [call.tool_name for call in planned]},
            )

            # 2. Execute immediate read-only tools concurrently, emitting each as it completes
            immediate_calls = [call for call in planned if not call.requires_approval]
            tool_ctx = ToolContext(principal=principal, run_id=run_id)

            async def _run_one_stream_tool(
                call: PlannedToolCall,
            ) -> tuple[str, ToolOutput | None, str | None]:
                with self._telemetry.span(
                    "tool.call",
                    attributes={
                        "tool.name": call.tool_name,
                        "tenant.id": principal.tenant_id,
                        "run.id": run_id,
                    },
                ):
                    try:
                        tool = self._tools.get(call.tool_name)
                        async with asyncio.timeout(spec.tool_timeout_seconds):
                            output = await tool.execute(call.arguments, tool_ctx)
                        return call.tool_name, output, None
                    except TimeoutError:
                        return call.tool_name, None, "tool_timeout"
                    except Exception as exc:
                        return call.tool_name, None, str(exc)

            tasks = [asyncio.create_task(_run_one_stream_tool(call)) for call in immediate_calls]
            outputs: list[dict[str, Any]] = []
            collected_evidence: list[EvidenceItem] = []
            executed_names: list[str] = []

            for done_task in asyncio.as_completed(tasks):
                tool_name, output, err = await done_task
                if output is not None:
                    executed_names.append(tool_name)
                    outputs.append(output.model_dump(mode="json"))
                    collected_evidence.extend(output.evidence)
                    self._audit.record(
                        tenant_id=principal.tenant_id,
                        run_id=run_id,
                        event_type="tool.called",
                        actor_id=principal.subject_id,
                        payload={
                            "tool_name": tool_name,
                            "succeeded": output.succeeded,
                            "evidence_count": len(output.evidence),
                        },
                    )
                    yield RunStreamEvent(
                        event="tool.called",
                        run_id=run_id,
                        tenant_id=principal.tenant_id,
                        data={"tool_name": tool_name, "evidence_count": len(output.evidence)},
                    )
                else:
                    outputs.append(
                        {"tool_name": tool_name, "succeeded": False, "error": err or "failed"}
                    )
                    self._audit.record(
                        tenant_id=principal.tenant_id,
                        run_id=run_id,
                        event_type="tool.failed",
                        actor_id=principal.subject_id,
                        payload={"tool_name": tool_name, "error": err or "failed"},
                    )

            guard = TaintGuard.from_evidence(collected_evidence)
            if guard.tainted:
                self._metrics.record_security_block(
                    control="taint_guard", reason="untrusted_evidence_detected"
                )
                self._audit.record(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    event_type="security.taint_detected",
                    actor_id=principal.subject_id,
                    payload={"taint_sources": list(guard.taint_sources)},
                )

            # 3. HITL pause gate if any planned tool requires approval
            hitl_calls = [call for call in planned if call.requires_approval]
            if hitl_calls:
                pending_call = hitl_calls[0]
                approval_id = f"appr_{uuid.uuid4().hex[:16]}"
                token = self._tools.hitl_signer.sign(
                    approval_id=approval_id,
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    tool_name=pending_call.tool_name,
                    arguments=pending_call.arguments,
                )
                canonical_args = canonicalize_arguments(pending_call.arguments)
                args_hash = arguments_sha256(pending_call.arguments)
                self._approvals.create_approval(
                    principal.tenant_id,
                    ApprovalRecord(
                        approval_id=approval_id,
                        run_id=run_id,
                        tenant_id=principal.tenant_id,
                        tool_name=pending_call.tool_name,
                        canonical_args_json=canonical_args,
                        args_sha256=args_hash,
                        hmac_token=token.signature,
                        status="pending",
                        requested_by=principal.subject_id,
                        expires_at=token.expires_at,
                    ),
                )
                pending_count = len(
                    self._approvals.list_approvals(principal.tenant_id, status="pending")
                )
                self._metrics.set_hitl_pending(
                    tenant_id=principal.tenant_id, pending_count=pending_count
                )
                checkpoint = RunCheckpoint(
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    subject_id=principal.subject_id,
                    agent_id=spec.agent_id,
                    prompt=prompt,
                    lang=lang,
                    primary_model=primary_model,
                    fallback_models=fallback_models,
                    max_cost_micro_usd=max_cost_micro_usd,
                    planned_calls=tuple(planned),
                    completed_tool_outputs=tuple(outputs),
                    evidence=tuple(collected_evidence),
                    tainted=guard.tainted,
                    taint_sources=guard.taint_sources,
                    pending_call=pending_call,
                    approval_id=approval_id,
                    total_cost_micro_usd=0,
                )
                summary = PendingApprovalSummary(
                    approval_id=approval_id,
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    tool_name=pending_call.tool_name,
                    arguments=pending_call.arguments,
                    args_sha256=args_hash,
                    status="pending",
                    expires_at=token.expires_at,
                )
                pause_msg = (
                    f"Ejecución en pausa (HITL): la herramienta '{pending_call.tool_name}' "
                    f"requiere aprobación humana ({approval_id}) antes de ejecutarse."
                    if lang == "es"
                    else (
                        f"Execution paused (HITL): tool '{pending_call.tool_name}' requires "
                        f"human approval ({approval_id}) before execution."
                    )
                )
                self._audit.record(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    event_type="approval.requested",
                    actor_id=principal.subject_id,
                    payload={
                        "approval_id": approval_id,
                        "tool_name": pending_call.tool_name,
                        "args_sha256": args_hash,
                        "tainted": guard.tainted,
                    },
                )
                paused_state: AgentGraphState = {
                    "run_id": run_id,
                    "tenant_id": principal.tenant_id,
                    "subject_id": principal.subject_id,
                    "agent_id": spec.agent_id,
                    "prompt": prompt,
                    "lang": lang,
                    "primary_model": primary_model,
                    "status": "awaiting_approval",
                    "model_used": primary_model,
                    "was_fallback": False,
                    "evidence": [item.model_dump(mode="json") for item in collected_evidence],
                    "tainted": guard.tainted,
                    "pending_approval": summary.model_dump(mode="json"),
                    "final_answer": ensure_ai_act_art50_notice(
                        pause_msg,
                        enabled=self._settings.ai_act_art50_enabled,
                        lang=lang,
                    ),
                    "total_cost_micro_usd": 0,
                    "total_tokens": 0,
                    "tool_calls_executed": executed_names,
                }
                paused_result = self._state_to_result(paused_state)
                self._runs.update_run(
                    principal.tenant_id,
                    run_id,
                    status="awaiting_approval",
                    model_used=primary_model,
                    response_json=paused_result.model_dump_json(),
                    checkpoint_json=checkpoint.model_dump_json(),
                    total_cost_micro_usd=0,
                )
                self._metrics.record_run(
                    agent_id=spec.agent_id,
                    status="awaiting_approval",
                    duration_seconds=time.perf_counter() - started,
                )
                self._audit.record(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    event_type="run.completed",
                    actor_id=principal.subject_id,
                    payload={"status": "awaiting_approval", "model_used": primary_model},
                )
                yield RunStreamEvent(
                    event="approval.requested",
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    data=summary.model_dump(mode="json"),
                )
                yield RunStreamEvent(
                    event="run.completed",
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    data=paused_result.model_dump(mode="json"),
                )
                return

            # 4. Fuse evidence & stream live tokens via ModelGateway.stream_text()
            fused_evidence = [
                item.model_copy(update={"evidence_id": f"E{idx}"})
                for idx, item in enumerate(collected_evidence, start=1)
            ]
            evidence_block = wrap_evidence_block(fused_evidence)
            user_content = (
                f"User request: {prompt}\n\n"
                f"{evidence_block}\n\n"
                "Cite every factual statement with exact [E#] identifiers."
            )
            gw_ctx = GatewayContext(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                agent_id=spec.agent_id,
                run_spent_micro_usd=0,
                max_run_cost_micro_usd=max_cost_micro_usd,
            )

            raw_parts: list[str] = []
            emitted_live = False
            is_unscripted_mock_echo = False
            stream_input_tokens = 0
            stream_output_tokens = 0
            stream_cached_tokens = 0
            provider_used = primary_model.split(":", 1)[0]
            model_used = primary_model

            with self._telemetry.span(
                "llm.stream",
                attributes={
                    "llm.model": primary_model,
                    "agent.id": spec.agent_id,
                    "run.id": run_id,
                },
            ):
                async for chunk in self._gateway.stream_text(
                    primary_model=primary_model,
                    fallback_models=fallback_models,
                    system_prompt=spec.system_prompt,
                    messages=(LLMMessage(role="user", content=user_content),),
                    context=gw_ctx,
                ):
                    if chunk.usage is not None:
                        stream_input_tokens = chunk.usage.input_tokens
                        stream_output_tokens = chunk.usage.output_tokens
                        stream_cached_tokens = (
                            chunk.usage.cache_read_tokens + chunk.usage.cache_write_tokens
                        )
                    if not chunk.delta:
                        continue
                    raw_parts.append(chunk.delta)
                    joined_so_far = "".join(raw_parts)
                    if provider_used == "mock" and not emitted_live:
                        if joined_so_far.startswith("[mock] ("):
                            is_unscripted_mock_echo = True
                            continue
                        if len(joined_so_far) < 8 and "[mock] (".startswith(joined_so_far):
                            continue
                    if not is_unscripted_mock_echo:
                        emitted_live = True
                        yield RunStreamEvent(
                            event="token.delta",
                            run_id=run_id,
                            tenant_id=principal.tenant_id,
                            data={"delta": chunk.delta},
                        )

            # Query the exact ledger entries recorded for this run to avoid drift
            ledger_entries = self._cost_controller.ledger.list_entries(
                principal.tenant_id, limit=25
            )
            run_entries = [entry for entry in ledger_entries if entry.run_id == run_id]
            total_cost = sum(entry.cost_micro_usd for entry in run_entries)
            was_fallback = any(entry.was_fallback for entry in run_entries)
            if run_entries:
                model_used = run_entries[0].model
                provider_used = run_entries[0].provider
            total_tokens = stream_input_tokens + stream_output_tokens
            self._metrics.record_llm_usage(
                provider=provider_used,
                model=model_used,
                agent_id=spec.agent_id,
                input_tokens=stream_input_tokens,
                output_tokens=stream_output_tokens,
                cached_tokens=stream_cached_tokens,
                cost_micro_usd=total_cost,
                was_fallback=was_fallback,
                primary_model=primary_model,
            )

            if is_unscripted_mock_echo:
                raw_answer = _build_grounded_mock_answer(
                    spec=spec,
                    prompt=prompt,
                    evidence=fused_evidence,
                    hitl_decision=None,
                    hitl_reason=None,
                    lang=lang,
                )
            else:
                raw_answer = "".join(raw_parts)

            draft_with_art50 = ensure_ai_act_art50_notice(
                raw_answer,
                enabled=self._settings.ai_act_art50_enabled,
                lang=lang,
            )
            if not emitted_live:
                step = max(8, token_chunk_size)
                for idx in range(0, len(draft_with_art50), step):
                    yield RunStreamEvent(
                        event="token.delta",
                        run_id=run_id,
                        tenant_id=principal.tenant_id,
                        data={"delta": draft_with_art50[idx : idx + step]},
                    )
            elif len(draft_with_art50) > len(raw_answer):
                suffix = draft_with_art50[len(raw_answer) :]
                yield RunStreamEvent(
                    event="token.delta",
                    run_id=run_id,
                    tenant_id=principal.tenant_id,
                    data={"delta": suffix},
                )

            # 5. Validate citations (single bounded repair if invalid)
            valid_ids = {item.evidence_id for item in fused_evidence}
            validation = validate_citations(
                draft_with_art50,
                valid_evidence_ids=valid_ids,
                require_citations=spec.require_citations,
                require_art50=self._settings.ai_act_art50_enabled,
            )
            repaired = False
            final_answer = draft_with_art50
            if not validation.valid:
                repair_ctx = GatewayContext(
                    tenant_id=principal.tenant_id,
                    run_id=run_id,
                    agent_id=spec.agent_id,
                    run_spent_micro_usd=total_cost,
                    max_run_cost_micro_usd=max_cost_micro_usd,
                )
                outcome = await repair_report(
                    draft_text=draft_with_art50,
                    validation=validation,
                    evidence=fused_evidence,
                    gateway=self._gateway,
                    primary_model=primary_model,
                    fallback_models=fallback_models,
                    context=repair_ctx,
                    require_citations=spec.require_citations,
                    require_art50=self._settings.ai_act_art50_enabled,
                    lang=lang,
                )
                repaired = True
                final_answer = ensure_ai_act_art50_notice(
                    outcome.repaired_text,
                    enabled=self._settings.ai_act_art50_enabled,
                    lang=lang,
                )
                validation = outcome.validation
                total_cost += outcome.repair_cost_micro_usd
                total_tokens += outcome.repair_input_tokens + outcome.repair_output_tokens

            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="citations.validated",
                actor_id=principal.subject_id,
                payload={
                    "valid": validation.valid,
                    "referenced_ids": list(validation.referenced_ids),
                    "repaired": repaired,
                },
            )
            yield RunStreamEvent(
                event="citations.validated",
                run_id=run_id,
                tenant_id=principal.tenant_id,
                data={
                    "valid": validation.valid,
                    "referenced_ids": list(validation.referenced_ids),
                    "repaired": repaired,
                },
            )

            final_state: AgentGraphState = {
                "run_id": run_id,
                "tenant_id": principal.tenant_id,
                "subject_id": principal.subject_id,
                "agent_id": spec.agent_id,
                "prompt": prompt,
                "lang": lang,
                "primary_model": primary_model,
                "status": "completed",
                "model_used": model_used,
                "was_fallback": was_fallback,
                "evidence": [item.model_dump(mode="json") for item in fused_evidence],
                "citation_validation": validation.model_dump(mode="json"),
                "repaired": repaired,
                "tainted": guard.tainted,
                "final_answer": final_answer,
                "total_cost_micro_usd": total_cost,
                "total_tokens": total_tokens,
                "tool_calls_executed": executed_names,
            }
            result = self._state_to_result(final_state)
            self._runs.update_run(
                principal.tenant_id,
                run_id,
                status="completed",
                model_used=result.model_used,
                response_json=result.model_dump_json(),
                checkpoint_json=None,
                total_cost_micro_usd=result.total_cost_micro_usd,
            )
            self._metrics.record_run(
                agent_id=spec.agent_id,
                status="completed",
                duration_seconds=time.perf_counter() - started,
            )
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="run.completed",
                actor_id=principal.subject_id,
                payload={
                    "status": "completed",
                    "model_used": result.model_used,
                    "was_fallback": result.was_fallback,
                    "total_cost_micro_usd": result.total_cost_micro_usd,
                },
            )
            yield RunStreamEvent(
                event="run.completed",
                run_id=run_id,
                tenant_id=principal.tenant_id,
                data=result.model_dump(mode="json"),
            )
        except Exception as exc:
            self._runs.update_run(
                principal.tenant_id,
                run_id,
                status="failed",
                checkpoint_json=None,
            )
            self._metrics.record_run(
                agent_id=spec.agent_id,
                status="failed",
                duration_seconds=time.perf_counter() - started,
            )
            self._audit.record(
                tenant_id=principal.tenant_id,
                run_id=run_id,
                event_type="run.failed",
                actor_id=principal.subject_id,
                payload={"error_type": type(exc).__name__, "message": str(exc)[:240]},
            )
            error_code = getattr(exc, "error_code", "stream_execution_failed")
            yield RunStreamEvent(
                event="run.error",
                run_id=run_id,
                tenant_id=principal.tenant_id,
                data={"code": str(error_code), "message": str(exc)[:300]},
            )
