"""Authentication service and FastAPI dependencies for multi-tenant RBAC."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from datetime import datetime
from typing import Annotated, Any, Protocol

from fastapi import Depends, Header, Request

from agent_platform.auth.jwt import JWTError, claims_to_principal, verify_jwt
from agent_platform.auth.keys import parse_api_key, verify_api_key
from agent_platform.auth.models import (
    ROLE_DEFAULT_SCOPES,
    APIKeyRecord,
    Principal,
    Role,
    TenantQuota,
    TenantRecord,
    utc_now,
)
from agent_platform.auth.rate_limit import RateLimitDecision, RateLimiter
from agent_platform.config import PlatformSettings


class AuthError(Exception):
    """Typed authentication/authorization error mapped cleanly to HTTP errors."""

    def __init__(self, *, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message


class AuthenticationError(AuthError):
    """Raised when credentials are missing, malformed, revoked, or expired."""

    def __init__(self, message: str, *, error_code: str = "unauthorized") -> None:
        super().__init__(status_code=401, error_code=error_code, message=message)


class AuthorizationError(AuthError):
    """Raised when a principal lacks the required role or tenant access."""

    def __init__(self, message: str, *, error_code: str = "forbidden") -> None:
        super().__init__(status_code=403, error_code=error_code, message=message)


class RateLimitExceededError(AuthError):
    """Raised when a tenant exceeds its sliding-window request limit."""

    def __init__(self, message: str, *, retry_after_seconds: int) -> None:
        super().__init__(status_code=429, error_code="rate_limit_exceeded", message=message)
        self.retry_after_seconds = retry_after_seconds


class APIKeyStoreProtocol(Protocol):
    """Storage interface required by Authenticator without coupling to DB backends."""

    def get_api_key_for_auth(self, key_id: str) -> APIKeyRecord | None: ...

    def get_tenant(self, tenant_id: str) -> TenantRecord | None: ...

    def get_tenant_quota(self, tenant_id: str) -> TenantQuota | None: ...

    def touch_api_key_last_used(self, key_id: str, used_at: datetime) -> None: ...


class Authenticator:
    """Resolves Principal from API key or JWT and enforces RBAC and rate limits."""

    def __init__(
        self,
        *,
        settings: PlatformSettings,
        store: APIKeyStoreProtocol,
        rate_limiter: RateLimiter,
    ) -> None:
        self._settings = settings
        self._store = store
        self._rate_limiter = rate_limiter

    def authenticate(
        self,
        *,
        api_key: str | None = None,
        authorization: str | None = None,
        now: datetime | None = None,
    ) -> Principal:
        """Authenticate caller using X-API-Key or Authorization Bearer header."""
        current = now or utc_now()
        token = self._extract_credential(api_key=api_key, authorization=authorization)
        if token is None:
            raise AuthenticationError("Missing API key or Bearer token")

        if token.startswith("pap_"):
            return self._authenticate_api_key(token, now=current)
        return self._authenticate_jwt(token, now=current)

    def _extract_credential(self, *, api_key: str | None, authorization: str | None) -> str | None:
        if api_key and api_key.strip():
            return api_key.strip()
        if authorization and authorization.strip():
            scheme, _, value = authorization.strip().partition(" ")
            if scheme.lower() != "bearer" or not value.strip():
                raise AuthenticationError(
                    "Authorization header must use Bearer scheme",
                    error_code="invalid_authorization_header",
                )
            return value.strip()
        return None

    def _authenticate_api_key(self, raw_key: str, *, now: datetime) -> Principal:
        parsed = parse_api_key(raw_key)
        if parsed is None:
            raise AuthenticationError("Malformed API key", error_code="invalid_api_key")

        record = self._store.get_api_key_for_auth(parsed.key_id)
        if record is None or not verify_api_key(
            raw_key,
            record,
            pepper=self._settings.auth_api_key_pepper.get_secret_value(),
            now=now,
        ):
            raise AuthenticationError(
                "Invalid, expired, or revoked API key",
                error_code="invalid_api_key",
            )

        tenant = self._require_active_tenant(record.tenant_id)
        self._store.touch_api_key_last_used(record.key_id, now)
        return Principal(
            tenant_id=tenant.tenant_id,
            subject_id=f"apikey:{record.key_id}",
            role=record.role,
            scopes=ROLE_DEFAULT_SCOPES[record.role],
            auth_method="api_key",
            budget_tier=tenant.budget_tier,
            key_id=record.key_id,
        )

    def _authenticate_jwt(self, token: str, *, now: datetime) -> Principal:
        try:
            claims = verify_jwt(
                token,
                secret=self._settings.auth_jwt_secret.get_secret_value(),
                issuer=self._settings.auth_jwt_issuer,
                audience=self._settings.auth_jwt_audience,
                now=now,
            )
        except JWTError as exc:
            raise AuthenticationError(str(exc), error_code=exc.code) from exc

        tenant = self._require_active_tenant(claims.tenant_id)
        principal = claims_to_principal(claims)
        return principal.model_copy(update={"budget_tier": tenant.budget_tier})

    def _require_active_tenant(self, tenant_id: str) -> TenantRecord:
        tenant = self._store.get_tenant(tenant_id)
        if tenant is None or not tenant.active:
            raise AuthenticationError("Tenant is inactive or unknown", error_code="tenant_inactive")
        return tenant

    @staticmethod
    def authorize_role(principal: Principal, required_role: Role) -> Principal:
        """Ensure principal holds at least `required_role`."""
        if not principal.has_role(required_role):
            raise AuthorizationError(
                f"Role '{required_role.value}' is required for this operation",
                error_code="insufficient_role",
            )
        return principal

    @staticmethod
    def authorize_tenant_access(principal: Principal, target_tenant_id: str) -> Principal:
        """Ensure principal cannot cross tenant boundaries unless platform_admin."""
        if not principal.can_access_tenant(target_tenant_id):
            raise AuthorizationError(
                "Cross-tenant access denied",
                error_code="cross_tenant_forbidden",
            )
        return principal

    async def enforce_rate_limit(
        self, principal: Principal, *, bucket: str = "api"
    ) -> RateLimitDecision:
        """Apply per-tenant sliding-window rate limits."""
        quota = self._store.get_tenant_quota(principal.tenant_id)
        limit = (
            quota.rate_limit_requests
            if quota is not None
            else self._settings.default_rate_limit_requests
        )
        window = (
            quota.rate_limit_window_seconds
            if quota is not None
            else self._settings.default_rate_limit_window_seconds
        )
        decision = await self._rate_limiter.check(
            f"{principal.tenant_id}:{bucket}",
            limit=limit,
            window_seconds=window,
        )
        if not decision.allowed:
            raise RateLimitExceededError(
                f"Rate limit exceeded for tenant '{principal.tenant_id}'",
                retry_after_seconds=decision.retry_after_seconds,
            )
        return decision


def get_authenticator(request: Request) -> Authenticator:
    """Retrieve the application-scoped Authenticator from FastAPI state."""
    authenticator = getattr(request.app.state, "authenticator", None)
    if not isinstance(authenticator, Authenticator):
        raise RuntimeError("Authenticator is not configured on FastAPI application state")
    return authenticator


async def require_principal(
    request: Request,
    authenticator: Annotated[Authenticator, Depends(get_authenticator)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Principal:
    """FastAPI dependency resolving the authenticated Principal and enforcing rate limits."""
    principal = authenticator.authenticate(api_key=x_api_key, authorization=authorization)
    decision = await authenticator.enforce_rate_limit(principal)
    request.state.rate_limit_decision = decision
    return principal


def require_role(
    minimum_role: Role,
) -> Callable[..., Coroutine[Any, Any, Principal]]:
    """Build a FastAPI dependency that enforces a minimum hierarchical RBAC role."""

    async def _dependency(
        principal: Annotated[Principal, Depends(require_principal)],
    ) -> Principal:
        return Authenticator.authorize_role(principal, minimum_role)

    return _dependency


def extract_idempotency_key(
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> str | None:
    """Extract and validate an optional Idempotency-Key HTTP header."""
    if idempotency_key is None:
        return None
    cleaned = idempotency_key.strip()
    if not cleaned:
        return None
    if len(cleaned) > 128:
        raise AuthError(
            status_code=400,
            error_code="invalid_idempotency_key",
            message="Idempotency-Key must be at most 128 characters",
        )
    return cleaned
