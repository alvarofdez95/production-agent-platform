"""Unit tests for API keys, HS256 JWTs, RBAC matrix, rate limiting, and Authenticator."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from agent_platform.auth import (
    ROLE_DEFAULT_SCOPES,
    AuthenticationError,
    Authenticator,
    AuthError,
    AuthorizationError,
    InMemorySlidingWindowRateLimiter,
    JWTExpiredError,
    JWTInvalidSignatureError,
    JWTInvalidTokenError,
    Principal,
    RateLimitExceededError,
    RedisSlidingWindowRateLimiter,
    Role,
    TenantQuota,
    TenantRecord,
    claims_to_principal,
    extract_idempotency_key,
    generate_api_key,
    has_required_role,
    hash_api_key,
    issue_jwt,
    parse_api_key,
    require_principal,
    require_role,
    validate_tenant_id,
    verify_api_key,
    verify_jwt,
)
from agent_platform.config import PlatformSettings
from agent_platform.storage import (
    APIKeyRepository,
    SQLiteBackend,
    StorageAuthStore,
    TenantRepository,
)


class _FakeClock:
    def __init__(self, current: float = 1000.0) -> None:
        self.current = current

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


class _FakeAsyncRedis:
    """In-memory subset of async Redis sorted-set commands for unit testing."""

    def __init__(self) -> None:
        self._zsets: dict[str, dict[str, float]] = {}
        self.expirations: dict[str, int] = {}

    async def zremrangebyscore(self, name: str, min: float | str, max: float | str) -> int:
        zset = self._zsets.setdefault(name, {})
        max_score = float(max)
        to_remove = [member for member, score in zset.items() if score <= max_score]
        for member in to_remove:
            del zset[member]
        return len(to_remove)

    async def zcard(self, name: str) -> int:
        return len(self._zsets.get(name, {}))

    async def zrange(
        self, name: str, start: int, end: int, *, withscores: bool = False
    ) -> list[tuple[bytes | str, float]]:
        items = sorted(self._zsets.get(name, {}).items(), key=lambda pair: pair[1])
        sliced = items[start : end + 1]
        if withscores:
            return [(member, score) for member, score in sliced]
        return [(member, 0.0) for member, _ in sliced]

    async def zadd(self, name: str, mapping: dict[str, float]) -> int:
        zset = self._zsets.setdefault(name, {})
        zset.update(mapping)
        return len(mapping)

    async def expire(self, name: str, time: int) -> bool:
        self.expirations[name] = time
        return True


def test_api_key_generation_verification_expiry_and_revocation() -> None:
    pepper = "unit-test-pepper-value"
    base_time = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    issued = generate_api_key(
        tenant_id="acme",
        name="ci-operator",
        role=Role.OPERATOR,
        pepper=pepper,
        mode="test",
        created_at=base_time,
        expires_at=base_time + timedelta(hours=1),
    )

    assert issued.plaintext_key.startswith(f"pap_test_{issued.record.key_id}_")
    assert issued.plaintext_key != issued.record.key_hash
    assert len(issued.record.key_hash) == 64

    parsed = parse_api_key(issued.plaintext_key)
    assert parsed is not None
    assert parsed.mode == "test"
    assert parsed.key_id == issued.record.key_id
    assert parse_api_key("invalid_key") is None
    assert parse_api_key("pap_staging_1234567890ab_deadbeef") is None
    assert parse_api_key("pap_live_short_bad") is None

    assert verify_api_key(issued.plaintext_key, issued.record, pepper=pepper, now=base_time) is True
    assert (
        verify_api_key(issued.plaintext_key, issued.record, pepper="wrong-pepper", now=base_time)
        is False
    )

    tampered = issued.plaintext_key[:-1] + ("0" if issued.plaintext_key[-1] != "0" else "1")
    assert verify_api_key(tampered, issued.record, pepper=pepper, now=base_time) is False

    # Expired key must fail
    expired_time = base_time + timedelta(hours=2)
    assert (
        verify_api_key(issued.plaintext_key, issued.record, pepper=pepper, now=expired_time)
        is False
    )

    # Revoked key must fail
    revoked_record = issued.record.model_copy(
        update={"revoked_at": base_time + timedelta(minutes=5)}
    )
    assert (
        verify_api_key(issued.plaintext_key, revoked_record, pepper=pepper, now=base_time) is False
    )

    with pytest.raises(ValueError, match="pepper"):
        hash_api_key("pap_test", pepper="")


def test_jwt_hs256_lifecycle_tampering_expiry_and_alg_none() -> None:
    secret = "test-jwt-secret-key-at-least-32-bytes-long"
    issuer = "production-agent-platform"
    audience = "agent-platform-api"
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)

    token = issue_jwt(
        subject_id="user:alice",
        tenant_id="acme",
        role=Role.TENANT_ADMIN,
        secret=secret,
        issuer=issuer,
        audience=audience,
        ttl_seconds=600,
        now=now,
    )

    claims = verify_jwt(
        token,
        secret=secret,
        issuer=issuer,
        audience=audience,
        now=now + timedelta(seconds=10),
    )
    assert claims.sub == "user:alice"
    assert claims.tenant_id == "acme"
    assert claims.role == Role.TENANT_ADMIN
    principal = claims_to_principal(claims)
    assert principal.auth_method == "jwt"
    assert principal.has_scope("keys:manage")

    # Expired token
    with pytest.raises(JWTExpiredError):
        verify_jwt(
            token,
            secret=secret,
            issuer=issuer,
            audience=audience,
            now=now + timedelta(seconds=601),
        )

    # Tampered payload must fail signature check
    header_seg, payload_seg, sig_seg = token.split(".")
    decoded_payload = json.loads(
        base64.urlsafe_b64decode(payload_seg + "=" * (-len(payload_seg) % 4))
    )
    decoded_payload["role"] = Role.PLATFORM_ADMIN.value
    decoded_payload["tenant_id"] = "beta-corp"
    forged_payload = (
        base64.urlsafe_b64encode(json.dumps(decoded_payload).encode()).rstrip(b"=").decode()
    )
    with pytest.raises(JWTInvalidSignatureError):
        verify_jwt(
            f"{header_seg}.{forged_payload}.{sig_seg}",
            secret=secret,
            issuer=issuer,
            audience=audience,
            now=now,
        )

    # Wrong signing secret
    with pytest.raises(JWTInvalidSignatureError):
        verify_jwt(token, secret="another-secret", issuer=issuer, audience=audience, now=now)

    # alg: none downgrade attack must be rejected
    none_header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    with pytest.raises(JWTInvalidTokenError, match="Unsupported JWT algorithm"):
        verify_jwt(
            f"{none_header}.{payload_seg}.{sig_seg}",
            secret=secret,
            issuer=issuer,
            audience=audience,
            now=now,
        )

    # Issuer / audience mismatch and malformed tokens
    with pytest.raises(JWTInvalidTokenError, match="issuer"):
        verify_jwt(token, secret=secret, issuer="other-iss", audience=audience, now=now)
    with pytest.raises(JWTInvalidTokenError, match="audience"):
        verify_jwt(token, secret=secret, issuer=issuer, audience="other-aud", now=now)
    with pytest.raises(JWTInvalidTokenError, match="three non-empty"):
        verify_jwt("not.a.valid.jwt.token", secret=secret, issuer=issuer, audience=audience)


def test_role_hierarchy_matrix_and_tenant_access() -> None:
    ordered_roles = [Role.VIEWER, Role.OPERATOR, Role.TENANT_ADMIN, Role.PLATFORM_ADMIN]
    for i, actual in enumerate(ordered_roles):
        for j, required in enumerate(ordered_roles):
            assert has_required_role(actual, required) is (i >= j)

    viewer = Principal(
        tenant_id="acme",
        subject_id="u1",
        role=Role.VIEWER,
        scopes=ROLE_DEFAULT_SCOPES[Role.VIEWER],
        auth_method="jwt",
    )
    admin = Principal(
        tenant_id="acme",
        subject_id="u2",
        role=Role.TENANT_ADMIN,
        scopes=ROLE_DEFAULT_SCOPES[Role.TENANT_ADMIN],
        auth_method="jwt",
    )
    platform_admin = Principal(
        tenant_id="platform",
        subject_id="u3",
        role=Role.PLATFORM_ADMIN,
        scopes=ROLE_DEFAULT_SCOPES[Role.PLATFORM_ADMIN],
        auth_method="jwt",
    )

    assert viewer.can_access_tenant("acme") is True
    assert viewer.can_access_tenant("beta-corp") is False
    assert admin.can_access_tenant("beta-corp") is False
    assert platform_admin.can_access_tenant("beta-corp") is True
    assert viewer.has_scope("runs:read") is True
    assert viewer.has_scope("runs:write") is False

    with pytest.raises(ValueError, match="tenant_id"):
        validate_tenant_id("ACME; DROP TABLE tenants;")


async def test_in_memory_and_redis_sliding_window_rate_limiters() -> None:
    clock = _FakeClock(100.0)
    limiter = InMemorySlidingWindowRateLimiter(clock=clock)

    d1 = await limiter.check("acme:api", limit=2, window_seconds=10)
    d2 = await limiter.check("acme:api", limit=2, window_seconds=10)
    d3 = await limiter.check("acme:api", limit=2, window_seconds=10)
    other_tenant = await limiter.check("beta-corp:api", limit=2, window_seconds=10)

    assert d1.allowed is True and d1.remaining == 1
    assert d2.allowed is True and d2.remaining == 0
    assert d3.allowed is False and d3.retry_after_seconds == 10
    assert other_tenant.allowed is True

    clock.advance(10.1)
    d4 = await limiter.check("acme:api", limit=2, window_seconds=10)
    assert d4.allowed is True and d4.remaining == 1

    await limiter.clear()
    with pytest.raises(ValueError, match="positive"):
        await limiter.check("acme:api", limit=0, window_seconds=10)

    # Redis adapter with fake async Redis client
    redis_client = _FakeAsyncRedis()
    redis_limiter = RedisSlidingWindowRateLimiter(redis_client, clock=clock)
    r1 = await redis_limiter.check("acme:api", limit=1, window_seconds=30)
    r2 = await redis_limiter.check("acme:api", limit=1, window_seconds=30)
    assert r1.allowed is True and r1.remaining == 0
    assert r2.allowed is False and r2.retry_after_seconds == 30
    clock.advance(31.0)
    r3 = await redis_limiter.check("acme:api", limit=1, window_seconds=30)
    assert r3.allowed is True


async def test_authenticator_and_fastapi_dependencies_end_to_end() -> None:
    settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        tenants = TenantRepository(backend)
        keys = APIKeyRepository(backend)
        tenants.create_tenant(
            TenantRecord(tenant_id="acme", name="Acme", budget_tier="enterprise"),
            quota=TenantQuota(
                tenant_id="acme", rate_limit_requests=2, rate_limit_window_seconds=60
            ),
        )
        tenants.create_tenant(
            TenantRecord(tenant_id="disabled-co", name="Disabled", active=False),
        )

        issued_op = generate_api_key(
            tenant_id="acme",
            name="op-key",
            role=Role.OPERATOR,
            pepper=settings.auth_api_key_pepper.get_secret_value(),
            mode="live",
        )
        keys.store_key(issued_op.record)

        issued_disabled = generate_api_key(
            tenant_id="disabled-co",
            name="disabled-key",
            role=Role.OPERATOR,
            pepper=settings.auth_api_key_pepper.get_secret_value(),
        )
        keys.store_key(issued_disabled.record)

        clock = _FakeClock(500.0)
        authenticator = Authenticator(
            settings=settings,
            store=StorageAuthStore(backend),
            rate_limiter=InMemorySlidingWindowRateLimiter(clock=clock),
        )

        # Authenticate with X-API-Key and Bearer pap_ key
        principal = authenticator.authenticate(api_key=issued_op.plaintext_key)
        assert principal.tenant_id == "acme"
        assert principal.role == Role.OPERATOR
        assert principal.budget_tier == "enterprise"

        refreshed = keys.get_by_key_id_for_auth(issued_op.record.key_id)
        assert refreshed is not None and refreshed.last_used_at is not None

        bearer_principal = authenticator.authenticate(
            authorization=f"Bearer {issued_op.plaintext_key}"
        )
        assert bearer_principal.tenant_id == "acme"

        # Authenticate with JWT
        jwt_token = issue_jwt(
            subject_id="viewer-1",
            tenant_id="acme",
            role=Role.VIEWER,
            secret=settings.auth_jwt_secret.get_secret_value(),
            issuer=settings.auth_jwt_issuer,
            audience=settings.auth_jwt_audience,
        )
        jwt_principal = authenticator.authenticate(authorization=f"Bearer {jwt_token}")
        assert jwt_principal.tenant_id == "acme"
        assert jwt_principal.role == Role.VIEWER

        # Inactive tenant, invalid header, missing credentials
        with pytest.raises(AuthenticationError, match="inactive"):
            authenticator.authenticate(api_key=issued_disabled.plaintext_key)
        with pytest.raises(AuthenticationError, match="Bearer"):
            authenticator.authenticate(authorization="Basic abc")
        with pytest.raises(AuthenticationError, match="Missing"):
            authenticator.authenticate()

        # Role & tenant enforcement helpers
        with pytest.raises(AuthorizationError, match="Role"):
            Authenticator.authorize_role(jwt_principal, Role.OPERATOR)
        with pytest.raises(AuthorizationError, match="Cross-tenant"):
            Authenticator.authorize_tenant_access(principal, "beta-corp")

        # FastAPI dependency integration + rate limit 429
        app = FastAPI()
        app.state.authenticator = authenticator

        @app.exception_handler(AuthError)
        async def _handle_auth_error(_request: object, exc: AuthError) -> JSONResponse:
            headers = {}
            if isinstance(exc, RateLimitExceededError):
                headers["Retry-After"] = str(exc.retry_after_seconds)
            return JSONResponse(
                status_code=exc.status_code,
                content={"error": {"code": exc.error_code, "message": exc.message}},
                headers=headers,
            )

        @app.get("/test/me")
        async def _me(
            caller: Annotated[Principal, Depends(require_principal)],
            idem: Annotated[str | None, Depends(extract_idempotency_key)],
        ) -> dict[str, object]:
            return {"tenant_id": caller.tenant_id, "role": caller.role.value, "idem": idem}

        @app.post("/test/admin")
        async def _admin(
            caller: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        ) -> dict[str, str]:
            return {"tenant_id": caller.tenant_id}

        client = TestClient(app)
        resp1 = client.get(
            "/test/me",
            headers={"X-API-Key": issued_op.plaintext_key, "Idempotency-Key": "req-1"},
        )
        assert resp1.status_code == 200
        assert resp1.json() == {"tenant_id": "acme", "role": "operator", "idem": "req-1"}

        resp2 = client.post("/test/admin", headers={"X-API-Key": issued_op.plaintext_key})
        assert resp2.status_code == 403

        # 3rd request within window hits rate limit (limit=2)
        resp3 = client.get("/test/me", headers={"X-API-Key": issued_op.plaintext_key})
        assert resp3.status_code == 429
        assert "Retry-After" in resp3.headers

        # Overly long idempotency key fails with 400
        clock.advance(61.0)
        resp4 = client.get(
            "/test/me",
            headers={"X-API-Key": issued_op.plaintext_key, "Idempotency-Key": "x" * 129},
        )
        assert resp4.status_code == 400

        # Revoked key is rejected immediately
        assert keys.revoke_key("acme", issued_op.record.key_id) is True
        resp5 = client.get("/test/me", headers={"X-API-Key": issued_op.plaintext_key})
        assert resp5.status_code == 401
    finally:
        backend.close()
