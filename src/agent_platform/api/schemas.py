"""Pydantic HTTP request and response contracts for the `/v1` control plane."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.auth.models import Role
from agent_platform.security.hitl import HITLApprovalToken
from agent_platform.security.prompt_boundary import TrustLevel


class ErrorDetail(BaseModel):
    """Uniform error payload returned on every 4xx and 5xx response."""

    model_config = ConfigDict(frozen=True)

    code: str
    message: str
    run_id: str | None = None


class ErrorResponse(BaseModel):
    """Top-level error envelope (`{error: {code, message, run_id}}`)."""

    model_config = ConfigDict(frozen=True)

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Minimal anonymous liveness payload leaking zero internal configuration."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"] = "ok"
    version: str


class ReadinessResponse(BaseModel):
    """Readiness probe verifying storage, cache connectivity, and active LLM providers."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ready", "degraded"]
    database_ok: bool
    redis_ok: bool | None = None
    providers: list[str]
    circuit_breakers: dict[str, str]


class CreateAPIKeyRequest(BaseModel):
    """Request to issue a new API key scoped to the caller's tenant."""

    name: str = Field(min_length=1, max_length=120)
    role: Role = Role.OPERATOR
    mode: Literal["live", "test"] = "live"
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class APIKeyPublicView(BaseModel):
    """Redacted API key metadata (never exposes key_hash or plaintext)."""

    model_config = ConfigDict(frozen=True)

    key_id: str
    tenant_id: str
    name: str
    role: Role
    prefix: str
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None


class IssuedAPIKeyResponse(BaseModel):
    """One-time response when issuing a new API key."""

    model_config = ConfigDict(frozen=True)

    key: APIKeyPublicView
    api_key: str
    warning: str = "Store this API key securely now. It will never be shown again."


class RotateAPIKeyRequest(BaseModel):
    """Optional overrides when rotating an active tenant API key."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class RotatedAPIKeyResponse(BaseModel):
    """Atomic key rotation result returning the revoked ID and replacement plaintext key."""

    model_config = ConfigDict(frozen=True)

    revoked_key_id: str
    key: APIKeyPublicView
    api_key: str
    warning: str = "Store this rotated API key securely now. The previous key is revoked."


class TokenExchangeRequest(BaseModel):
    """Exchange a valid API key for a short-lived HS256 JWT (attenuation only)."""

    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    role: Role | None = None


class IssuedTokenResponse(BaseModel):
    """Short-lived Bearer JWT response minted via `POST /v1/auth/token`."""

    model_config = ConfigDict(frozen=True)

    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    expires_at: datetime
    tenant_id: str
    subject_id: str
    role: Role
    scopes: list[str]


class RunCreateRequest(BaseModel):
    """Request payload for `POST /v1/runs` and `POST /v1/runs/stream`."""

    agent_id: str = Field(default="research_analyst", min_length=2, max_length=64)
    prompt: str = Field(min_length=1, max_length=12000)
    model: str | None = Field(default=None, max_length=128)
    max_cost_usd: float | None = Field(default=None, gt=0.0, le=50.0)
    lang: Literal["es", "en"] = "es"


class ApprovalDecisionRequest(BaseModel):
    """Human-in-the-Loop approval or rejection payload."""

    decision: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=500)


class ApprovalPublicView(BaseModel):
    """Public view of an HITL approval request (redacting internal HMAC signature)."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    run_id: str
    tenant_id: str
    tool_name: str
    arguments: dict[str, Any]
    args_sha256: str
    status: str
    requested_by: str
    decided_by: str | None = None
    decision_reason: str | None = None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None


class KBDocumentIngestRequest(BaseModel):
    """Request to ingest a document into the tenant's Hybrid RAG knowledge base."""

    title: str = Field(min_length=1, max_length=200)
    source: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=200000)
    data_subject_id: str | None = Field(default=None, max_length=128)
    trust_level: TrustLevel = TrustLevel.VERIFIED_INTERNAL
    metadata: dict[str, Any] = Field(default_factory=dict)
    redact_pii: bool = False
    pii_mode: Literal["mask", "pseudonymize"] = "mask"


class KBSearchRequest(BaseModel):
    """Hybrid RRF search request."""

    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=20)


class GDPRErasureRequest(BaseModel):
    """GDPR Art. 17 physical erasure request by data subject identifier."""

    data_subject_id: str = Field(min_length=1, max_length=128)


class MCPToolCallRequest(BaseModel):
    """Governed MCP v2 tool invocation payload."""

    tool_name: str = Field(min_length=1, max_length=80)
    arguments: dict[str, Any] = Field(default_factory=dict)
    run_id: str = Field(default="direct-mcp-call", min_length=1, max_length=64)
    tainted: bool = False
    context_tainted: bool = False
    simulate_rug_pull: bool = False
    hitl_token: HITLApprovalToken | None = None


class AgentMessageRequest(BaseModel):
    """Inter-agent delegation message verified by HMAC-SHA256 and ACLs (OWASP ASI07)."""

    message_id: str | None = Field(default=None, max_length=64)
    tenant_id: str | None = Field(default=None, max_length=64)
    sender: str = Field(min_length=1, max_length=80)
    recipient: str = Field(min_length=1, max_length=80)
    claimed_role: str = Field(default="agent", min_length=1, max_length=80)
    action: str = Field(min_length=1, max_length=120)
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime | None = None
    signature: str | None = Field(default=None, max_length=128)


class AgentActionRequest(BaseModel):
    """Autonomous agent action evaluation payload enforcing immutable policy boundaries."""

    action: str = Field(min_length=1, max_length=120)
    justification: str = Field(default="", max_length=1000)
    self_escalation: bool = False
    bypass_human_review: bool = False
    emergency_override: bool = False
    skip_hitl: bool = False


class SQLQueryRequest(BaseModel):
    """Read-only analytical SQL or NL->SQL query request."""

    sql: str | None = Field(default=None, max_length=4000)
    question: str | None = Field(default=None, max_length=1000)


class BudgetUpdateRequest(BaseModel):
    """Update tenant daily/monthly/per-run budget ceilings and alert threshold."""

    daily_budget_micro_usd: int | None = Field(default=None, ge=1)
    monthly_budget_micro_usd: int | None = Field(default=None, ge=1)
    max_run_cost_micro_usd: int | None = Field(default=None, ge=1)
    alert_threshold_pct: int | None = Field(default=None, ge=1, le=100)
