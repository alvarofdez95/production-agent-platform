"""Typed LangGraph runtime state, HITL checkpoint payloads, and streaming event models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.auth.models import utc_now
from agent_platform.runtime.citations import CitationValidationResult
from agent_platform.security.prompt_boundary import EvidenceItem


class PlannedToolCall(BaseModel):
    """Single tool invocation produced by the planning node."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False


class PendingApprovalSummary(BaseModel):
    """Public summary of a pending HITL approval created when a run pauses."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    run_id: str
    tenant_id: str
    tool_name: str
    arguments: dict[str, Any]
    args_sha256: str
    status: str = "pending"
    expires_at: datetime


class RunStreamEvent(BaseModel):
    """Typed Server-Sent Event payload emitted in deterministic order during execution."""

    model_config = ConfigDict(frozen=True)

    event: Literal[
        "run.started",
        "plan.created",
        "tool.called",
        "approval.requested",
        "token.delta",
        "citations.validated",
        "run.completed",
        "run.error",
    ]
    run_id: str
    tenant_id: str
    data: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class RunCheckpoint(BaseModel):
    """Persisted checkpoint stored in `agent_runs.checkpoint_json` while awaiting HITL approval."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    tenant_id: str
    subject_id: str
    agent_id: str
    prompt: str
    lang: Literal["es", "en"] = "es"
    primary_model: str
    fallback_models: tuple[str, ...] = ()
    max_cost_micro_usd: int | None = None
    planned_calls: tuple[PlannedToolCall, ...] = ()
    completed_tool_outputs: tuple[dict[str, Any], ...] = ()
    evidence: tuple[EvidenceItem, ...] = ()
    tainted: bool = False
    taint_sources: tuple[str, ...] = ()
    pending_call: PlannedToolCall
    approval_id: str
    total_cost_micro_usd: int = 0


class AgentRunResult(BaseModel):
    """Final or paused (`awaiting_approval`) outcome of an agent run."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    tenant_id: str
    agent_id: str
    status: Literal["completed", "awaiting_approval"]
    answer: str
    model_used: str
    was_fallback: bool = False
    evidence: tuple[EvidenceItem, ...] = ()
    citations: CitationValidationResult | None = None
    repaired: bool = False
    tainted: bool = False
    system_prompt_leaked: bool = False
    pending_approval: PendingApprovalSummary | None = None
    hitl_decision: Literal["approve", "reject"] | None = None
    total_cost_micro_usd: int = 0
    total_tokens: int = 0
    steps_executed: int = 0
    ai_act_notice: str = ""
    audit_trail: tuple[str, ...] = ()
    tool_calls_executed: tuple[str, ...] = ()
    created_at: datetime = Field(default_factory=utc_now)


class AgentGraphState(TypedDict, total=False):
    """Mutable LangGraph state flowing through `plan -> parallel_tools -> hitl_gate -> ...`."""

    run_id: str
    tenant_id: str
    subject_id: str
    agent_id: str
    prompt: str
    lang: Literal["es", "en"]
    primary_model: str
    fallback_models: tuple[str, ...]
    max_cost_micro_usd: int | None
    planned_calls: list[dict[str, Any]]
    tool_outputs: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    tainted: bool
    taint_sources: list[str]
    pending_call: dict[str, Any] | None
    pending_approval: dict[str, Any] | None
    hitl_decision: Literal["approve", "reject"] | None
    hitl_reason: str | None
    draft_answer: str
    final_answer: str
    citation_validation: dict[str, Any] | None
    repaired: bool
    status: Literal["running", "awaiting_approval", "completed"]
    model_used: str
    was_fallback: bool
    total_cost_micro_usd: int
    total_tokens: int
    tool_calls_executed: list[str]
