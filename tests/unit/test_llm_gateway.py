"""Unit tests for ModelGateway circuit breaker, failover, streaming, and cost ledger recording."""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from agent_platform.auth import TenantQuota, TenantRecord
from agent_platform.config import PlatformSettings
from agent_platform.cost import (
    CostController,
    QuotaExceededError,
    RunBudgetExceededError,
    load_default_pricing_catalog,
)
from agent_platform.llm import (
    CircuitBreakerConfig,
    CircuitState,
    GatewayContext,
    LLMAllProvidersFailedError,
    LLMMessage,
    LLMRateLimitError,
    LLMServiceUnavailableError,
    LLMStructuredOutputError,
    MockProvider,
    ModelGateway,
    ProviderCircuitBreaker,
    build_default_gateway,
)
from agent_platform.storage import CostLedgerRepository, SQLiteBackend, TenantRepository


class _PlanModel(BaseModel):
    action: str
    priority: int


class _FakeClock:
    def __init__(self, current: float = 100.0) -> None:
        self.current = current

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


async def _noop_sleep(_seconds: float) -> None:
    return None


def _setup_controller(
    *, daily_budget: int = 5_000_000, max_run: int = 500_000
) -> tuple[SQLiteBackend, CostController, CostLedgerRepository]:
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    tenants = TenantRepository(backend)
    ledger = CostLedgerRepository(backend)
    tenants.create_tenant(
        TenantRecord(tenant_id="acme", name="Acme"),
        quota=TenantQuota(
            tenant_id="acme",
            daily_budget_micro_usd=daily_budget,
            monthly_budget_micro_usd=max(daily_budget * 10, 50_000_000),
            max_run_cost_micro_usd=max_run,
        ),
    )
    controller = CostController(
        tenants=tenants,
        ledger=ledger,
        pricing=load_default_pricing_catalog(),
    )
    return backend, controller, ledger


def _breaker_state(breaker: ProviderCircuitBreaker) -> CircuitState:
    return breaker.state


def test_circuit_breaker_state_transitions() -> None:
    clock = _FakeClock(10.0)
    breaker = ProviderCircuitBreaker(
        CircuitBreakerConfig(failure_threshold=2, recovery_timeout_seconds=30.0),
        clock=clock,
    )
    assert _breaker_state(breaker) == CircuitState.CLOSED
    assert breaker.allow_request() is True

    assert breaker.record_failure() == CircuitState.CLOSED
    assert breaker.record_failure() == CircuitState.OPEN
    assert breaker.allow_request() is False

    # After timeout, transitions to half_open allowing a single probe
    clock.advance(31.0)
    assert _breaker_state(breaker) == CircuitState.HALF_OPEN
    assert breaker.allow_request() is True
    assert breaker.allow_request() is False  # second concurrent probe blocked

    # Probe failure re-opens circuit
    assert breaker.record_failure() == CircuitState.OPEN

    # After another recovery window, probe success closes circuit
    clock.advance(31.0)
    assert breaker.allow_request() is True
    breaker.record_success()
    assert _breaker_state(breaker) == CircuitState.CLOSED
    assert breaker.consecutive_failures == 0


async def test_gateway_circuit_breaker_opens_and_fails_over_with_ledger_flag() -> None:
    backend, controller, ledger = _setup_controller()
    try:
        clock = _FakeClock(100.0)
        primary = MockProvider(provider_name="anthropic")
        secondary = MockProvider(provider_name="openai")
        primary.set_always_error(
            LLMServiceUnavailableError(
                "503 upstream", provider="anthropic", model="claude-sonnet-4-6"
            )
        )
        secondary.enqueue_response("Fallback reply #1")
        secondary.enqueue_response("Fallback reply #2")

        gateway = ModelGateway(
            providers={"anthropic": primary, "openai": secondary},
            cost_controller=controller,
            circuit_config=CircuitBreakerConfig(failure_threshold=2, recovery_timeout_seconds=60.0),
            max_retries_per_provider=1,
            backoff_base_seconds=0.01,
            clock=clock,
            sleeper=_noop_sleep,
        )

        ctx = GatewayContext(tenant_id="acme", run_id="run-1", agent_id="research_analyst")
        messages = (LLMMessage(role="user", content="Generate market summary"),)

        # Call 1: primary fails twice (initial + 1 retry) -> opens circuit -> falls back to openai
        res1 = await gateway.generate_text(
            primary_model="anthropic:claude-sonnet-4-6",
            fallback_models=("openai:gpt-4.1-mini",),
            messages=messages,
            context=ctx,
        )
        assert res1.was_fallback is True
        assert res1.model_spec == "openai:gpt-4.1-mini"
        assert res1.response.content == "Fallback reply #1"
        assert primary.call_count == 2
        assert gateway.circuit_snapshot()["anthropic"] == CircuitState.OPEN.value

        # Call 2: primary circuit is OPEN -> skipped immediately without calling primary again!
        res2 = await gateway.generate_text(
            primary_model="anthropic:claude-sonnet-4-6",
            fallback_models=("openai:gpt-4.1-mini",),
            messages=messages,
            context=ctx.model_copy(update={"run_id": "run-2"}),
        )
        assert res2.was_fallback is True
        assert primary.call_count == 2  # untouched while circuit open
        assert any(a.error_code == "llm_circuit_open" for a in res2.attempts)

        # Ledger recorded both fallback calls with was_fallback=True
        entries = ledger.list_entries("acme")
        assert len(entries) == 2
        assert all(entry.was_fallback is True for entry in entries)
        assert all(entry.model == "openai:gpt-4.1-mini" for entry in entries)

        # Recovery after timeout: primary recovers and closes circuit
        clock.advance(61.0)
        primary.set_always_error(None)
        primary.enqueue_response("Primary recovered")
        res3 = await gateway.generate_text(
            primary_model="anthropic:claude-sonnet-4-6",
            fallback_models=("openai:gpt-4.1-mini",),
            messages=messages,
            context=ctx.model_copy(update={"run_id": "run-3"}),
        )
        assert res3.was_fallback is False
        assert res3.response.content == "Primary recovered"
        assert gateway.circuit_snapshot()["anthropic"] == CircuitState.CLOSED.value
    finally:
        backend.close()


async def test_gateway_structured_failover_timeout_and_all_failed() -> None:
    backend, controller, _ledger = _setup_controller()
    try:
        primary = MockProvider(provider_name="anthropic")
        secondary = MockProvider(provider_name="openai")
        primary.enqueue_error(
            LLMRateLimitError("429 throttled", provider="anthropic", model="claude-sonnet-4-6")
        )
        primary.enqueue_error(
            LLMStructuredOutputError("bad json", provider="anthropic", model="claude-sonnet-4-6")
        )
        secondary.enqueue_response({"action": "query_kb", "priority": 1})

        gateway = ModelGateway(
            providers={"anthropic": primary, "openai": secondary},
            cost_controller=controller,
            max_retries_per_provider=1,
            sleeper=_noop_sleep,
        )
        ctx = GatewayContext(tenant_id="acme", run_id="run-struct", agent_id="operations_copilot")
        messages = (LLMMessage(role="user", content="Plan next step"),)

        res = await gateway.generate_structured(
            primary_model="anthropic:claude-sonnet-4-6",
            fallback_models=("openai:gpt-4.1-mini",),
            messages=messages,
            response_model=_PlanModel,
            context=ctx,
        )
        assert res.was_fallback is True
        assert res.response.parsed == _PlanModel(action="query_kb", priority=1)

        # Timeout on slow provider fails over to fast backup
        slow = MockProvider(provider_name="bedrock", simulated_delay_seconds=0.2)
        fast = MockProvider(provider_name="mock")
        fast.enqueue_response("Fast backup")
        timeout_gateway = ModelGateway(
            providers={"bedrock": slow, "mock": fast},
            cost_controller=controller,
            timeout_seconds=0.02,
            max_retries_per_provider=0,
            sleeper=_noop_sleep,
        )
        timeout_res = await timeout_gateway.generate_text(
            primary_model="bedrock:eu.anthropic.claude-sonnet-4-6",
            fallback_models=("mock:deterministic-v1",),
            messages=messages,
            context=ctx,
        )
        assert timeout_res.was_fallback is True
        assert timeout_res.attempts[0].error_code == "llm_timeout"

        # All providers failing raises LLMAllProvidersFailedError
        broken = MockProvider(provider_name="mock")
        broken.set_always_error(
            LLMServiceUnavailableError("down", provider="mock", model="deterministic-v1")
        )
        broken_gw = ModelGateway(
            providers={"mock": broken},
            cost_controller=controller,
            max_retries_per_provider=0,
            sleeper=_noop_sleep,
        )
        with pytest.raises(LLMAllProvidersFailedError) as all_failed:
            await broken_gw.generate_text(
                primary_model="mock:deterministic-v1",
                fallback_models=("unregistered:model",),
                messages=messages,
                context=ctx,
            )
        assert len(all_failed.value.attempts) == 2
    finally:
        backend.close()


async def test_gateway_streaming_failover_and_preflight_budget_enforcement() -> None:
    backend, controller, ledger = _setup_controller(daily_budget=5_000, max_run=4_000)
    try:
        primary = MockProvider(provider_name="anthropic")
        secondary = MockProvider(provider_name="mock", chunk_size=4)
        primary.enqueue_error(
            LLMRateLimitError("429 stream", provider="anthropic", model="claude-sonnet-4-6")
        )
        secondary.enqueue_response("Streamed OK!")

        gateway = ModelGateway(
            providers={"anthropic": primary, "mock": secondary},
            cost_controller=controller,
            sleeper=_noop_sleep,
        )
        ctx = GatewayContext(
            tenant_id="acme",
            run_id="run-stream",
            agent_id="research_analyst",
            estimated_output_tokens=20,
        )
        messages = (LLMMessage(role="user", content="Stream please"),)

        chunks = [
            chunk
            async for chunk in gateway.stream_text(
                primary_model="anthropic:claude-sonnet-4-6",
                fallback_models=("mock:deterministic-v1",),
                messages=messages,
                context=ctx,
            )
        ]
        assert "".join(c.delta for c in chunks) == "Streamed OK!"
        assert chunks[-1].done is True
        entries = ledger.list_entries("acme")
        assert len(entries) == 1
        assert entries[0].was_fallback is True

        # Pre-flight budget rejection happens BEFORE calling any provider
        before_calls = secondary.call_count
        with pytest.raises(RunBudgetExceededError):
            await gateway.generate_text(
                primary_model="anthropic:claude-sonnet-4-6",
                messages=messages,
                context=ctx.model_copy(update={"estimated_output_tokens": 500}),
            )
        assert secondary.call_count == before_calls

        # Exhaust daily quota (while staying within max_run_cost_micro_usd) -> QuotaExceededError
        controller.record_usage(
            tenant_id="acme",
            run_id="run-prior",
            agent_id="research_analyst",
            provider="anthropic",
            model="claude-sonnet-4-6",
            input_tokens=1_000,
            output_tokens=120,  # 3_000 + 1_800 = 4_800 micro-USD
        )
        before_quota_calls = primary.call_count
        with pytest.raises(QuotaExceededError):
            await gateway.generate_text(
                primary_model="anthropic:claude-sonnet-4-6",
                messages=messages,
                context=ctx.model_copy(update={"estimated_output_tokens": 20}),
            )
        assert primary.call_count == before_quota_calls

        # Streaming when circuit is open or all providers fail
        broken_stream = MockProvider(provider_name="mock")
        broken_stream.set_always_error(
            LLMServiceUnavailableError("stream down", provider="mock", model="deterministic-v1")
        )
        stream_gw = ModelGateway(
            providers={"mock": broken_stream},
            cost_controller=controller,
            circuit_config=CircuitBreakerConfig(failure_threshold=1),
        )
        controller.update_budget(
            "acme",
            daily_budget_micro_usd=500_000,
            monthly_budget_micro_usd=5_000_000,
            max_run_cost_micro_usd=100_000,
        )
        with pytest.raises(LLMAllProvidersFailedError):
            _ = [
                c
                async for c in stream_gw.stream_text(
                    primary_model="mock:deterministic-v1",
                    fallback_models=("missing:model",),
                    messages=messages,
                    context=ctx,
                )
            ]
        # Second attempt hits open circuit immediately
        with pytest.raises(LLMAllProvidersFailedError) as open_exc:
            _ = [
                c
                async for c in stream_gw.stream_text(
                    primary_model="mock:deterministic-v1",
                    messages=messages,
                    context=ctx,
                )
            ]
        assert open_exc.value.attempts[0].error_code == "llm_circuit_open"

        # Factory registers configured providers cleanly
        settings = PlatformSettings(  # type: ignore[call-arg]
            _env_file=None,
            anthropic_api_key="test-anth-key",  # type: ignore[arg-type]
            openai_api_key="test-oai-key",  # type: ignore[arg-type]
            aws_bedrock_enabled=True,
        )
        built = build_default_gateway(settings=settings, cost_controller=controller)
        assert set(built.registered_providers()) == {"anthropic", "bedrock", "mock", "openai"}
    finally:
        backend.close()
