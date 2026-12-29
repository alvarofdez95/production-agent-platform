"""Tests for S1: atomic Valkey Lua rate limit, atomic HITL claims, chunked limits, and /metrics."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_platform.api import create_app
from agent_platform.auth import (
    RedisSlidingWindowRateLimiter,
    Role,
    TenantQuota,
    TenantRecord,
    generate_api_key,
)
from agent_platform.config import PlatformSettings
from agent_platform.storage import (
    APIKeyRepository,
    CreditNoteRepository,
    RunRepository,
    SQLiteBackend,
    TenantRepository,
)


class _LuaFakeRedis:
    """Fake async Redis supporting atomic Lua `eval`, `ping`, and `aclose`."""

    def __init__(self, *, healthy: bool = True) -> None:
        self._zsets: dict[str, dict[str, float]] = {}
        self.healthy = healthy
        self.closed = False
        self.eval_calls = 0

    async def eval(self, _script: str, _numkeys: int, *args: str) -> list[Any]:
        self.eval_calls += 1
        key = args[0]
        now = float(args[1])
        cutoff = float(args[2])
        limit = int(args[3])
        member = args[5]

        zset = self._zsets.setdefault(key, {})
        for m in [k for k, v in zset.items() if v <= cutoff]:
            del zset[m]
        if len(zset) >= limit:
            oldest = min(zset.values()) if zset else now
            return [0, len(zset), str(oldest)]
        zset[member] = now
        return [1, len(zset), str(now)]

    async def zremrangebyscore(self, name: str, min: float | str, max: float | str) -> int:
        return 0

    async def zcard(self, name: str) -> int:
        return 0

    async def zrange(
        self, name: str, start: int, end: int, *, withscores: bool = False
    ) -> list[tuple[bytes | str, float]]:
        return []

    async def zadd(self, name: str, mapping: dict[str, float]) -> int:
        return 0

    async def expire(self, name: str, time: int) -> bool:
        return True

    async def ping(self) -> bool:
        return self.healthy

    async def aclose(self) -> None:
        self.closed = True


async def test_redis_rate_limiter_atomic_lua_script_and_ping_close() -> None:
    fake = _LuaFakeRedis(healthy=True)
    now = 2000.0
    limiter = RedisSlidingWindowRateLimiter(fake, clock=lambda: now)

    d1, d2, d3 = await asyncio.gather(
        limiter.check("acme:api", limit=2, window_seconds=30),
        limiter.check("acme:api", limit=2, window_seconds=30),
        limiter.check("acme:api", limit=2, window_seconds=30),
    )
    assert fake.eval_calls == 3
    allowed_count = sum(1 for d in (d1, d2, d3) if d.allowed)
    assert allowed_count == 2
    assert await limiter.ping() is True
    fake.healthy = False
    assert await limiter.ping() is False
    await limiter.close()
    assert fake.closed is True


def test_http_rate_limit_headers_chunked_413_ready_redis_and_metrics_auth() -> None:
    settings = PlatformSettings(  # type: ignore[call-arg]
        _env_file=None,
        metrics_auth_token="scrape-secret-token-xyz",  # type: ignore[arg-type]
    )
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    tenants = TenantRepository(backend)
    keys = APIKeyRepository(backend)
    tenants.create_tenant(
        TenantRecord(tenant_id="acme", name="Acme"),
        quota=TenantQuota(
            tenant_id="acme",
            daily_budget_micro_usd=5_000_000,
            monthly_budget_micro_usd=50_000_000,
            max_run_cost_micro_usd=500_000,
            rate_limit_requests=5,
            rate_limit_window_seconds=60,
            allowed_models=("mock:deterministic-v1",),
        ),
    )
    issued = generate_api_key(
        tenant_id="acme",
        name="admin",
        role=Role.TENANT_ADMIN,
        pepper=settings.auth_api_key_pepper.get_secret_value(),
        mode="test",
    )
    keys.store_key(issued.record)

    fake_redis = _LuaFakeRedis(healthy=True)
    redis_limiter = RedisSlidingWindowRateLimiter(fake_redis)
    app = create_app(
        settings=settings,
        backend=backend,
        rate_limiter=redis_limiter,
        seed_demo_data=True,
    )

    try:
        with TestClient(app) as client:
            # /ready reports redis_ok=True when healthy, 503 degraded when Redis fails!
            ready_ok = client.get("/ready")
            assert ready_ok.status_code == 200
            assert ready_ok.json()["redis_ok"] is True

            fake_redis.healthy = False
            ready_deg = client.get("/ready")
            assert ready_deg.status_code == 503
            assert ready_deg.json()["status"] == "degraded"
            assert ready_deg.json()["redis_ok"] is False
            fake_redis.healthy = True

            # Authenticated requests emit standard X-RateLimit-* headers.
            me = client.get("/v1/me", headers={"X-API-Key": issued.plaintext_key})
            assert me.status_code == 200
            assert me.headers["X-RateLimit-Limit"] == "5"
            assert me.headers["X-RateLimit-Remaining"] == "4"
            assert int(me.headers["X-RateLimit-Reset"]) >= 1

            # /metrics requires token when METRICS_AUTH_TOKEN is configured.
            assert client.get("/metrics").status_code == 401
            assert client.get("/metrics", headers={"X-Metrics-Token": "wrong"}).status_code == 401
            m_ok = client.get(
                "/metrics",
                headers={"Authorization": "Bearer scrape-secret-token-xyz"},
            )
            assert m_ok.status_code == 200
            assert "agent_runs_total" in m_ok.text
    finally:
        backend.close()


async def test_chunked_oversized_body_rejected_with_413_and_failed_run_marked_failed() -> None:
    settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    tenants = TenantRepository(backend)
    keys = APIKeyRepository(backend)
    tenants.create_tenant(
        TenantRecord(tenant_id="acme", name="Acme"),
        quota=TenantQuota(
            tenant_id="acme",
            daily_budget_micro_usd=10,  # tiny budget forces QuotaExceededError mid-run
            monthly_budget_micro_usd=100,
            max_run_cost_micro_usd=10,
            rate_limit_requests=100,
            rate_limit_window_seconds=60,
            allowed_models=("mock:deterministic-v1",),
        ),
    )
    issued = generate_api_key(
        tenant_id="acme",
        name="op",
        role=Role.OPERATOR,
        pepper=settings.auth_api_key_pepper.get_secret_value(),
        mode="test",
    )
    keys.store_key(issued.record)

    app = create_app(settings=settings, backend=backend, seed_demo_data=True)
    try:
        with TestClient(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:

                async def _big_stream() -> AsyncIterator[bytes]:
                    chunk = b"a" * (256 * 1024)
                    for _ in range(5):
                        yield chunk

                resp_413 = await client.post(
                    "/v1/runs",
                    headers={"X-API-Key": issued.plaintext_key},
                    content=_big_stream(),
                )
                assert resp_413.status_code == 413
                assert resp_413.json()["error"]["code"] == "payload_too_large"

                # Budget overrun inside run marks agent_runs.status = 'failed' (not stuck running)
                resp_429 = await client.post(
                    "/v1/runs",
                    headers={"X-API-Key": issued.plaintext_key},
                    json={"agent_id": "research_analyst", "prompt": "Analyze Q4 sales"},
                )
                assert resp_429.status_code == 429
                runs = RunRepository(backend).list_runs("acme")
                assert len(runs) == 1
                assert runs[0].status == "failed"
    finally:
        backend.close()


async def test_atomic_hitl_approval_prevents_concurrent_double_spend_and_persists_credit_note() -> (
    None
):
    settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    tenants = TenantRepository(backend)
    keys = APIKeyRepository(backend)
    tenants.create_tenant(
        TenantRecord(tenant_id="acme", name="Acme"),
        quota=TenantQuota(
            tenant_id="acme",
            daily_budget_micro_usd=5_000_000,
            monthly_budget_micro_usd=50_000_000,
            max_run_cost_micro_usd=500_000,
            rate_limit_requests=100,
            rate_limit_window_seconds=60,
            allowed_models=("mock:deterministic-v1",),
        ),
    )
    issued = generate_api_key(
        tenant_id="acme",
        name="op",
        role=Role.OPERATOR,
        pepper=settings.auth_api_key_pepper.get_secret_value(),
        mode="test",
    )
    keys.store_key(issued.record)

    app = create_app(settings=settings, backend=backend, seed_demo_data=True)
    try:
        with TestClient(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                run_resp = await client.post(
                    "/v1/runs",
                    headers={"X-API-Key": issued.plaintext_key},
                    json={
                        "agent_id": "operations_copilot",
                        "prompt": (
                            "Issue a credit note of 120 EUR for cust_acme_01 due to SLA delay"
                        ),
                    },
                )
                assert run_resp.status_code == 200
                approval_id = run_resp.json()["pending_approval"]["approval_id"]

                # Two simultaneous approvals race: strictly ONE succeeds (200), ONE gets 409!
                r1, r2 = await asyncio.gather(
                    client.post(
                        f"/v1/approvals/{approval_id}/decide",
                        headers={"X-API-Key": issued.plaintext_key},
                        json={"decision": "approve", "reason": "racer-1"},
                    ),
                    client.post(
                        f"/v1/approvals/{approval_id}/decide",
                        headers={"X-API-Key": issued.plaintext_key},
                        json={"decision": "approve", "reason": "racer-2"},
                    ),
                )
                statuses = sorted([r1.status_code, r2.status_code])
                assert statuses == [200, 409]

                # Exactly ONE credit note persisted in SQL database (not in-memory list!).
                notes = CreditNoteRepository(backend).list_credit_notes("acme")
                assert len(notes) == 1
                assert notes[0].amount_eur == pytest.approx(120.0)
                assert notes[0].approved_by_token == approval_id
    finally:
        backend.close()
