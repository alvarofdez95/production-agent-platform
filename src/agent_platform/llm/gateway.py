"""Multi-model LLM gateway with circuit breaker, bounded retries, failover, and cost accounting."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.config import PlatformSettings
from agent_platform.cost.controller import BudgetAlert, CostController
from agent_platform.llm.anthropic_provider import AnthropicProvider
from agent_platform.llm.bedrock_provider import BedrockConverseProvider
from agent_platform.llm.mock_provider import MockProvider
from agent_platform.llm.openai_provider import OpenAICompatibleProvider
from agent_platform.llm.protocol import (
    LLMAllProvidersFailedError,
    LLMCircuitOpenError,
    LLMMessage,
    LLMProviderError,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
    LLMUsage,
    ModelProvider,
    ProviderAttempt,
    StreamChunk,
    StructuredLLMResponse,
    T,
    parse_model_spec,
)


class CircuitState(StrEnum):
    """Per-provider circuit breaker states."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreakerConfig(BaseModel):
    """Configuration thresholds for per-provider circuit breakers."""

    model_config = ConfigDict(frozen=True)

    failure_threshold: int = Field(default=3, ge=1, le=20)
    recovery_timeout_seconds: float = Field(default=30.0, gt=0.0)


class ProviderCircuitBreaker:
    """In-memory circuit breaker state machine (`closed` -> `open` -> `half_open`)."""

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config or CircuitBreakerConfig()
        self._clock: Callable[[], float] = clock or time.monotonic
        self._state: CircuitState = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False

    @property
    def state(self) -> CircuitState:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._config.recovery_timeout_seconds
        ):
            return CircuitState.HALF_OPEN
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    def allow_request(self) -> bool:
        """Return True if a call is allowed through the breaker right now."""
        current_state = self.state
        if current_state == CircuitState.CLOSED:
            return True
        if current_state == CircuitState.HALF_OPEN:
            if self._half_open_probe_in_flight:
                return False
            self._state = CircuitState.HALF_OPEN
            self._half_open_probe_in_flight = True
            return True
        return False

    def record_success(self) -> None:
        """Close the circuit and reset consecutive failures after a successful call."""
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at = None
        self._half_open_probe_in_flight = False

    def record_failure(self) -> CircuitState:
        """Record a provider failure and open the circuit once threshold is met."""
        if self._state == CircuitState.HALF_OPEN:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()
            self._half_open_probe_in_flight = False
            self._consecutive_failures += 1
            return self._state

        self._consecutive_failures += 1
        if self._consecutive_failures >= self._config.failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()
        return self._state


class GatewayContext(BaseModel):
    """Per-call tenant and run metadata used for budget checks and ledger accounting."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    run_id: str
    agent_id: str = "default"
    run_spent_micro_usd: int = Field(default=0, ge=0)
    max_run_cost_micro_usd: int | None = Field(default=None, ge=1)
    estimated_output_tokens: int | None = Field(default=None, ge=1)


class GatewayTextResult(BaseModel):
    """Text response enriched with failover telemetry and exact ledger cost."""

    model_config = ConfigDict(frozen=True)

    response: LLMResponse
    model_spec: str
    was_fallback: bool
    cost_micro_usd: int
    cost_usd: str
    cost_eur: str
    attempts: tuple[ProviderAttempt, ...]
    budget_alerts: tuple[BudgetAlert, ...] = ()


class GatewayStructuredResult[ModelT: BaseModel](BaseModel):
    """Structured Pydantic response enriched with failover telemetry and exact ledger cost."""

    model_config = ConfigDict(frozen=True)

    response: StructuredLLMResponse[ModelT]
    model_spec: str
    was_fallback: bool
    cost_micro_usd: int
    cost_usd: str
    cost_eur: str
    attempts: tuple[ProviderAttempt, ...]
    budget_alerts: tuple[BudgetAlert, ...] = ()


def _estimate_prompt_tokens(messages: Sequence[LLMMessage], system_prompt: str | None) -> int:
    total_chars = len(system_prompt) if system_prompt else 0
    for msg in messages:
        total_chars += len(msg.content)
    return max(1, (total_chars + 3) // 4)


class ModelGateway:
    """Resilient multi-model LLM router with circuit breaker, failover, and cost governance."""

    def __init__(
        self,
        *,
        providers: dict[str, ModelProvider],
        cost_controller: CostController,
        circuit_config: CircuitBreakerConfig | None = None,
        timeout_seconds: float = 30.0,
        max_retries_per_provider: int = 1,
        backoff_base_seconds: float = 0.05,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        if not providers:
            raise ValueError("ModelGateway requires at least one registered provider")
        self._providers = dict(providers)
        self._cost_controller = cost_controller
        self._circuit_config = circuit_config or CircuitBreakerConfig()
        self._timeout_seconds = timeout_seconds
        self._max_retries = max(0, max_retries_per_provider)
        self._backoff_base = max(0.0, backoff_base_seconds)
        self._clock: Callable[[], float] = clock or time.monotonic
        self._sleeper: Callable[[float], Awaitable[None]] = sleeper or asyncio.sleep
        self._breakers: dict[str, ProviderCircuitBreaker] = {
            name: ProviderCircuitBreaker(self._circuit_config, clock=self._clock)
            for name in self._providers
        }

    def registered_providers(self) -> tuple[str, ...]:
        """Return names of all registered LLM providers."""
        return tuple(sorted(self._providers))

    def circuit_snapshot(self) -> dict[str, str]:
        """Return the current state of every provider circuit breaker."""
        return {name: breaker.state.value for name, breaker in sorted(self._breakers.items())}

    def _preflight_budget(
        self,
        *,
        primary_model: str,
        messages: Sequence[LLMMessage],
        system_prompt: str | None,
        max_tokens: int,
        context: GatewayContext,
    ) -> None:
        est_input = _estimate_prompt_tokens(messages, system_prompt)
        est_output = context.estimated_output_tokens or min(max_tokens, 256)
        estimated_cost = self._cost_controller.pricing.estimate_cost_micro_usd(
            model_spec=primary_model,
            estimated_input_tokens=est_input,
            estimated_output_tokens=est_output,
        )
        self._cost_controller.check_budget_available(
            context.tenant_id,
            estimated_cost,
            run_id=context.run_id,
            run_spent_micro_usd=context.run_spent_micro_usd,
            max_run_cost_micro_usd=context.max_run_cost_micro_usd,
        )

    async def _invoke_with_resilience[ResultT](
        self,
        *,
        provider_name: str,
        model_name: str,
        model_spec: str,
        attempts: list[ProviderAttempt],
        operation: Callable[[ModelProvider], Awaitable[ResultT]],
    ) -> ResultT | None:
        provider = self._providers.get(provider_name)
        if provider is None:
            attempts.append(
                ProviderAttempt(
                    provider=provider_name,
                    model_spec=model_spec,
                    attempt_number=1,
                    succeeded=False,
                    error_code="llm_provider_unregistered",
                    error_message=f"Provider '{provider_name}' is not registered",
                )
            )
            return None

        breaker = self._breakers[provider_name]
        if not breaker.allow_request():
            err = LLMCircuitOpenError(provider=provider_name, model=model_name)
            attempts.append(
                ProviderAttempt(
                    provider=provider_name,
                    model_spec=model_spec,
                    attempt_number=1,
                    succeeded=False,
                    error_code=err.error_code,
                    error_message=err.message,
                )
            )
            return None

        total_tries = self._max_retries + 1
        for attempt_idx in range(1, total_tries + 1):
            started = self._clock()
            try:
                async with asyncio.timeout(self._timeout_seconds):
                    result = await operation(provider)
                elapsed_ms = max(0, int((self._clock() - started) * 1000))
                breaker.record_success()
                attempts.append(
                    ProviderAttempt(
                        provider=provider_name,
                        model_spec=model_spec,
                        attempt_number=attempt_idx,
                        succeeded=True,
                        latency_ms=elapsed_ms,
                    )
                )
                return result
            except TimeoutError:
                err_obj: LLMProviderError = LLMTimeoutError(
                    f"Call to {model_spec} exceeded {self._timeout_seconds}s timeout",
                    provider=provider_name,
                    model=model_name,
                )
            except LLMProviderError as exc:
                err_obj = exc

            elapsed_ms = max(0, int((self._clock() - started) * 1000))
            if err_obj.retryable or err_obj.error_code == "llm_auth_failed":
                breaker.record_failure()
            attempts.append(
                ProviderAttempt(
                    provider=provider_name,
                    model_spec=model_spec,
                    attempt_number=attempt_idx,
                    succeeded=False,
                    error_code=err_obj.error_code,
                    error_message=err_obj.message,
                    latency_ms=elapsed_ms,
                )
            )
            if not err_obj.retryable or attempt_idx >= total_tries or not breaker.allow_request():
                return None

            delay = self._backoff_base * (2 ** (attempt_idx - 1))
            if delay > 0:
                await self._sleeper(delay)

        return None

    async def generate_text(
        self,
        *,
        primary_model: str,
        messages: Sequence[LLMMessage],
        context: GatewayContext,
        fallback_models: Sequence[str] = (),
        system_prompt: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
    ) -> GatewayTextResult:
        """Generate text with pre-flight budget check, circuit breaker, failover, and accounting."""
        self._preflight_budget(
            primary_model=primary_model,
            messages=messages,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            context=context,
        )

        candidates = (primary_model, *fallback_models)
        attempts: list[ProviderAttempt] = []

        for idx, model_spec in enumerate(candidates):
            provider_name, model_name = parse_model_spec(model_spec)
            request = LLMRequest(
                model=model_name,
                messages=tuple(messages),
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )

            async def _call(provider: ModelProvider, req: LLMRequest = request) -> LLMResponse:
                return await provider.generate_text(req)

            outcome = await self._invoke_with_resilience(
                provider_name=provider_name,
                model_name=model_name,
                model_spec=model_spec,
                attempts=attempts,
                operation=_call,
            )
            if outcome is not None:
                was_fallback = idx > 0
                recorded = self._cost_controller.record_usage(
                    tenant_id=context.tenant_id,
                    run_id=context.run_id,
                    agent_id=context.agent_id,
                    provider=provider_name,
                    model=model_spec,
                    input_tokens=outcome.usage.input_tokens,
                    output_tokens=outcome.usage.output_tokens,
                    cache_read_tokens=outcome.usage.cache_read_tokens,
                    cache_write_tokens=outcome.usage.cache_write_tokens,
                    latency_ms=outcome.usage.latency_ms,
                    was_fallback=was_fallback,
                )
                return GatewayTextResult(
                    response=outcome,
                    model_spec=model_spec,
                    was_fallback=was_fallback,
                    cost_micro_usd=recorded.cost_micro_usd,
                    cost_usd=recorded.cost_usd,
                    cost_eur=recorded.cost_eur,
                    attempts=tuple(attempts),
                    budget_alerts=recorded.alerts,
                )

        raise LLMAllProvidersFailedError(attempts=tuple(attempts))

    async def generate_structured(
        self,
        *,
        primary_model: str,
        messages: Sequence[LLMMessage],
        response_model: type[T],
        context: GatewayContext,
        fallback_models: Sequence[str] = (),
        system_prompt: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
    ) -> GatewayStructuredResult[T]:
        """Generate Pydantic-validated structured output with failover preserving schema safety."""
        self._preflight_budget(
            primary_model=primary_model,
            messages=messages,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            context=context,
        )

        candidates = (primary_model, *fallback_models)
        attempts: list[ProviderAttempt] = []

        for idx, model_spec in enumerate(candidates):
            provider_name, model_name = parse_model_spec(model_spec)
            request = LLMRequest(
                model=model_name,
                messages=tuple(messages),
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )

            async def _call(
                provider: ModelProvider, req: LLMRequest = request
            ) -> StructuredLLMResponse[T]:
                return await provider.generate_structured(req, response_model)

            outcome = await self._invoke_with_resilience(
                provider_name=provider_name,
                model_name=model_name,
                model_spec=model_spec,
                attempts=attempts,
                operation=_call,
            )
            if outcome is not None:
                was_fallback = idx > 0
                recorded = self._cost_controller.record_usage(
                    tenant_id=context.tenant_id,
                    run_id=context.run_id,
                    agent_id=context.agent_id,
                    provider=provider_name,
                    model=model_spec,
                    input_tokens=outcome.usage.input_tokens,
                    output_tokens=outcome.usage.output_tokens,
                    cache_read_tokens=outcome.usage.cache_read_tokens,
                    cache_write_tokens=outcome.usage.cache_write_tokens,
                    latency_ms=outcome.usage.latency_ms,
                    was_fallback=was_fallback,
                )
                return GatewayStructuredResult[T](
                    response=outcome,
                    model_spec=model_spec,
                    was_fallback=was_fallback,
                    cost_micro_usd=recorded.cost_micro_usd,
                    cost_usd=recorded.cost_usd,
                    cost_eur=recorded.cost_eur,
                    attempts=tuple(attempts),
                    budget_alerts=recorded.alerts,
                )

        raise LLMAllProvidersFailedError(attempts=tuple(attempts))

    async def stream_text(
        self,
        *,
        primary_model: str,
        messages: Sequence[LLMMessage],
        context: GatewayContext,
        fallback_models: Sequence[str] = (),
        system_prompt: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
    ) -> AsyncIterator[StreamChunk]:
        """Stream chunks asynchronously with pre-first-chunk failover and final cost accounting."""
        self._preflight_budget(
            primary_model=primary_model,
            messages=messages,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            context=context,
        )

        candidates = (primary_model, *fallback_models)
        attempts: list[ProviderAttempt] = []

        for idx, model_spec in enumerate(candidates):
            provider_name, model_name = parse_model_spec(model_spec)
            provider = self._providers.get(provider_name)
            if provider is None:
                attempts.append(
                    ProviderAttempt(
                        provider=provider_name,
                        model_spec=model_spec,
                        attempt_number=1,
                        succeeded=False,
                        error_code="llm_provider_unregistered",
                        error_message=f"Provider '{provider_name}' is not registered",
                    )
                )
                continue

            breaker = self._breakers[provider_name]
            if not breaker.allow_request():
                attempts.append(
                    ProviderAttempt(
                        provider=provider_name,
                        model_spec=model_spec,
                        attempt_number=1,
                        succeeded=False,
                        error_code="llm_circuit_open",
                        error_message=f"Circuit breaker open for '{provider_name}'",
                    )
                )
                continue

            request = LLMRequest(
                model=model_name,
                messages=tuple(messages),
                system_prompt=system_prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )

            emitted_any = False
            final_usage = LLMUsage()
            started = self._clock()
            try:
                async with asyncio.timeout(self._timeout_seconds):
                    async for chunk in provider.stream_text(request):
                        emitted_any = True
                        if chunk.usage is not None:
                            final_usage = chunk.usage
                        yield chunk

                breaker.record_success()
                self._cost_controller.record_usage(
                    tenant_id=context.tenant_id,
                    run_id=context.run_id,
                    agent_id=context.agent_id,
                    provider=provider_name,
                    model=model_spec,
                    input_tokens=final_usage.input_tokens,
                    output_tokens=final_usage.output_tokens,
                    cache_read_tokens=final_usage.cache_read_tokens,
                    cache_write_tokens=final_usage.cache_write_tokens,
                    latency_ms=final_usage.latency_ms,
                    was_fallback=idx > 0,
                )
                return
            except TimeoutError as exc:
                err_obj: LLMProviderError = LLMTimeoutError(
                    f"Stream to {model_spec} exceeded {self._timeout_seconds}s timeout",
                    provider=provider_name,
                    model=model_name,
                )
                breaker.record_failure()
                attempts.append(
                    ProviderAttempt(
                        provider=provider_name,
                        model_spec=model_spec,
                        attempt_number=1,
                        succeeded=False,
                        error_code=err_obj.error_code,
                        error_message=err_obj.message,
                        latency_ms=max(0, int((self._clock() - started) * 1000)),
                    )
                )
                if emitted_any:
                    raise err_obj from exc
            except LLMProviderError as exc:
                if exc.retryable or exc.error_code == "llm_auth_failed":
                    breaker.record_failure()
                attempts.append(
                    ProviderAttempt(
                        provider=provider_name,
                        model_spec=model_spec,
                        attempt_number=1,
                        succeeded=False,
                        error_code=exc.error_code,
                        error_message=exc.message,
                        latency_ms=max(0, int((self._clock() - started) * 1000)),
                    )
                )
                if emitted_any:
                    raise

        raise LLMAllProvidersFailedError(attempts=tuple(attempts))


def build_default_gateway(
    *,
    settings: PlatformSettings,
    cost_controller: CostController,
    mock_provider: MockProvider | None = None,
) -> ModelGateway:
    """Build a ModelGateway registering Mock plus every configured real LLM provider."""
    providers: dict[str, ModelProvider] = {
        "mock": mock_provider or MockProvider(),
    }
    if (
        settings.anthropic_api_key is not None
        and settings.anthropic_api_key.get_secret_value().strip()
    ):
        providers["anthropic"] = AnthropicProvider(
            api_key=settings.anthropic_api_key.get_secret_value(),
            timeout_seconds=settings.llm_timeout_seconds,
        )
    if settings.openai_api_key is not None and settings.openai_api_key.get_secret_value().strip():
        providers["openai"] = OpenAICompatibleProvider(
            api_key=settings.openai_api_key.get_secret_value(),
            base_url=settings.openai_base_url or "https://api.openai.com/v1",
            timeout_seconds=settings.llm_timeout_seconds,
        )
    if settings.aws_bedrock_enabled:
        providers["bedrock"] = BedrockConverseProvider(region_name=settings.aws_region)

    return ModelGateway(
        providers=providers,
        cost_controller=cost_controller,
        timeout_seconds=settings.llm_timeout_seconds,
    )
