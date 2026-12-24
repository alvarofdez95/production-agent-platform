"""Domain models for tenants, roles, principals, quotas, and API keys."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TENANT_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def validate_tenant_id(tenant_id: str) -> str:
    """Validate that a tenant identifier uses safe lowercase URL/SQL characters."""
    normalized = tenant_id.strip()
    if not TENANT_ID_PATTERN.match(normalized):
        raise ValueError(
            "tenant_id must match ^[a-z0-9][a-z0-9_-]{1,62}$ (lowercase alphanumeric, '_' or '-')"
        )
    return normalized


class Role(StrEnum):
    """Hierarchical RBAC roles for tenant and platform operations."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    TENANT_ADMIN = "tenant_admin"
    PLATFORM_ADMIN = "platform_admin"


ROLE_LEVELS: dict[Role, int] = {
    Role.VIEWER: 10,
    Role.OPERATOR: 20,
    Role.TENANT_ADMIN: 30,
    Role.PLATFORM_ADMIN: 40,
}

_VIEWER_SCOPES = frozenset(
    {
        "agents:read",
        "approvals:read",
        "kb:read",
        "runs:read",
        "usage:read",
    }
)
_OPERATOR_SCOPES = _VIEWER_SCOPES | frozenset(
    {
        "approvals:decide",
        "kb:write",
        "runs:write",
        "tools:execute",
    }
)
_TENANT_ADMIN_SCOPES = _OPERATOR_SCOPES | frozenset(
    {
        "config:read",
        "gdpr:erase",
        "keys:manage",
        "usage:write",
    }
)
_PLATFORM_ADMIN_SCOPES = _TENANT_ADMIN_SCOPES | frozenset(
    {
        "platform:admin",
        "tenants:manage",
    }
)

ROLE_DEFAULT_SCOPES: dict[Role, frozenset[str]] = {
    Role.VIEWER: _VIEWER_SCOPES,
    Role.OPERATOR: _OPERATOR_SCOPES,
    Role.TENANT_ADMIN: _TENANT_ADMIN_SCOPES,
    Role.PLATFORM_ADMIN: _PLATFORM_ADMIN_SCOPES,
}


def has_required_role(actual: Role, required: Role) -> bool:
    """Return True when `actual` meets or exceeds the required hierarchical role."""
    return ROLE_LEVELS[actual] >= ROLE_LEVELS[required]


class TenantRecord(BaseModel):
    """Registered tenant metadata."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    name: str = Field(min_length=1, max_length=120)
    budget_tier: str = Field(default="standard", min_length=1, max_length=40)
    active: bool = True
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant_id(cls, value: str) -> str:
        return validate_tenant_id(value)


class TenantQuota(BaseModel):
    """Per-tenant budget caps, rate limits, and allowed LLM model catalog."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    daily_budget_micro_usd: int = Field(default=5_000_000, ge=1)
    monthly_budget_micro_usd: int = Field(default=50_000_000, ge=1)
    max_run_cost_micro_usd: int = Field(default=500_000, ge=1)
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    alert_threshold_pct: int = Field(default=80, ge=1, le=100)
    allowed_models: tuple[str, ...] = ("mock:deterministic-v1",)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant_id(cls, value: str) -> str:
        return validate_tenant_id(value)


class Principal(BaseModel):
    """Immutable authenticated caller resolved from API key or signed JWT."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    subject_id: str = Field(min_length=1, max_length=128)
    role: Role
    scopes: frozenset[str] = Field(default_factory=frozenset)
    auth_method: Literal["api_key", "jwt"]
    budget_tier: str = "standard"
    key_id: str | None = None

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant_id(cls, value: str) -> str:
        return validate_tenant_id(value)

    def has_role(self, required: Role) -> bool:
        """Check hierarchical role access."""
        return has_required_role(self.role, required)

    def has_scope(self, scope: str) -> bool:
        """Check whether the principal holds an explicit permission scope."""
        return scope in self.scopes

    def can_access_tenant(self, target_tenant_id: str) -> bool:
        """Check tenant boundary access (strict unless platform_admin)."""
        return self.tenant_id == target_tenant_id or self.role == Role.PLATFORM_ADMIN


class ParsedAPIKey(BaseModel):
    """Structured prefix metadata parsed from a raw platform API key."""

    model_config = ConfigDict(frozen=True)

    mode: Literal["live", "test"]
    key_id: str
    prefix: str


class APIKeyRecord(BaseModel):
    """Persisted API key record storing only a peppered HMAC-SHA256 digest."""

    model_config = ConfigDict(frozen=True)

    key_id: str = Field(min_length=8, max_length=32)
    tenant_id: str
    name: str = Field(min_length=1, max_length=120)
    role: Role
    prefix: str = Field(min_length=8, max_length=48)
    key_hash: str = Field(min_length=64, max_length=64)
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant_id(cls, value: str) -> str:
        return validate_tenant_id(value)

    def is_active(self, now: datetime | None = None) -> bool:
        """Return True if the key has neither been revoked nor expired."""
        current = now or utc_now()
        if self.revoked_at is not None:
            return False
        return not (self.expires_at is not None and current >= self.expires_at)


class IssuedAPIKey(BaseModel):
    """One-time return wrapper combining stored record and plaintext secret."""

    model_config = ConfigDict(frozen=True)

    record: APIKeyRecord
    plaintext_key: str
