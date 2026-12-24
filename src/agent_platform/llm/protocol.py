"""Unified ModelProvider protocol, request/response models, and typed LLM errors."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Literal, Protocol, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T", bound=BaseModel)


class LLMMessage(BaseModel):
    """Single message in a multi-turn conversation."""

    model_config = ConfigDict(frozen=True)

    role: Literal["system", "user", "assistant", "tool"]
    content: str


class LLMUsage(BaseModel):
    """Normalized token usage where `input_tokens` excludes cached prompt tokens."""

    model_config = ConfigDict(frozen=True)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_read_tokens: int = Field(default=0, ge=0)
    cache_write_tokens: int = Field(default=0, ge=0)
    latency_ms: int = Field(default=0, ge=0)


class LLMRequest(BaseModel):
    """Normalized model invocation payload across all LLM providers."""

    model_config = ConfigDict(frozen=True)

    model: str = Field(min_length=1)
    messages: tuple[LLMMessage, ...] = Field(min_length=1)
    system_prompt: str | None = None
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=1, le=65536)
    metadata: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    """Text response returned by a ModelProvider."""

    model_config = ConfigDict(frozen=True)

    provider: str
    model: str
    content: str
    usage: LLMUsage
    finish_reason: str = "stop"


class StructuredLLMResponse[ModelT: BaseModel](BaseModel):
    """Pydantic-validated structured output returned by a ModelProvider."""

    model_config = ConfigDict(frozen=True)

    provider: str
    model: str
    parsed: ModelT
    usage: LLMUsage
    raw_text: str = ""


class StreamChunk(BaseModel):
    """Incremental chunk yielded during async text streaming."""

    model_config = ConfigDict(frozen=True)

    delta: str
    done: bool = False
    provider: str = ""
    model: str = ""
    usage: LLMUsage | None = None


class ProviderAttempt(BaseModel):
    """Audit record of a single provider attempt inside ModelGateway."""

    model_config = ConfigDict(frozen=True)

    provider: str
    model_spec: str
    attempt_number: int
    succeeded: bool
    error_code: str | None = None
    error_message: str | None = None
    latency_ms: int = 0


class LLMProviderError(Exception):
    """Base error raised by LLM provider adapters or gateway failover."""

    def __init__(
        self,
        message: str,
        *,
        provider: str,
        model: str,
        status_code: int | None = None,
        retryable: bool = False,
        error_code: str = "llm_provider_error",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.provider = provider
        self.model = model
        self.status_code = status_code
        self.retryable = retryable
        self.error_code = error_code


class LLMRateLimitError(LLMProviderError):
    """Raised when an upstream LLM provider returns HTTP 429 or throttling."""

    def __init__(self, message: str, *, provider: str, model: str) -> None:
        super().__init__(
            message,
            provider=provider,
            model=model,
            status_code=429,
            retryable=True,
            error_code="llm_rate_limited",
        )


class LLMTimeoutError(LLMProviderError):
    """Raised when an upstream LLM call exceeds its timeout."""

    def __init__(self, message: str, *, provider: str, model: str) -> None:
        super().__init__(
            message,
            provider=provider,
            model=model,
            status_code=504,
            retryable=True,
            error_code="llm_timeout",
        )


class LLMServiceUnavailableError(LLMProviderError):
    """Raised when an upstream LLM provider returns a 5xx server failure."""

    def __init__(self, message: str, *, provider: str, model: str, status_code: int = 503) -> None:
        super().__init__(
            message,
            provider=provider,
            model=model,
            status_code=status_code,
            retryable=True,
            error_code="llm_unavailable",
        )


class LLMAuthenticationError(LLMProviderError):
    """Raised on upstream authentication or permission rejection (401/403)."""

    def __init__(self, message: str, *, provider: str, model: str, status_code: int = 401) -> None:
        super().__init__(
            message,
            provider=provider,
            model=model,
            status_code=status_code,
            retryable=False,
            error_code="llm_auth_failed",
        )


class LLMStructuredOutputError(LLMProviderError):
    """Raised when provider output fails JSON parsing or Pydantic validation."""

    def __init__(self, message: str, *, provider: str, model: str) -> None:
        super().__init__(
            message,
            provider=provider,
            model=model,
            status_code=502,
            retryable=False,
            error_code="llm_structured_output_invalid",
        )


class LLMCircuitOpenError(LLMProviderError):
    """Raised when a provider circuit breaker is open."""

    def __init__(self, *, provider: str, model: str) -> None:
        super().__init__(
            f"Circuit breaker is open for provider '{provider}'",
            provider=provider,
            model=model,
            status_code=503,
            retryable=False,
            error_code="llm_circuit_open",
        )


class LLMAllProvidersFailedError(LLMProviderError):
    """Raised when primary and all fallback models fail."""

    def __init__(self, *, attempts: tuple[ProviderAttempt, ...]) -> None:
        self.attempts = attempts
        last_provider = attempts[-1].provider if attempts else "unknown"
        last_model = attempts[-1].model_spec if attempts else "unknown"
        summary = "; ".join(
            f"{item.model_spec} ({item.error_code or 'error'})" for item in attempts
        )
        super().__init__(
            f"All configured LLM models failed: {summary}",
            provider=last_provider,
            model=last_model,
            status_code=502,
            retryable=False,
            error_code="llm_all_providers_failed",
        )


def parse_model_spec(model_spec: str) -> tuple[str, str]:
    """Split `<provider>:<model_name>` preserving extra colons in Bedrock model IDs."""
    cleaned = model_spec.strip()
    provider, sep, model_name = cleaned.partition(":")
    if not sep or not provider.strip() or not model_name.strip():
        raise ValueError(f"Model spec '{model_spec}' must follow '<provider>:<model_name>' format")
    return provider.strip().lower(), model_name.strip()


class ModelProvider(Protocol):
    """Async multi-model adapter contract implemented by every LLM backend."""

    @property
    def provider_name(self) -> str: ...

    async def generate_text(self, request: LLMRequest) -> LLMResponse: ...

    async def generate_structured(
        self, request: LLMRequest, response_model: type[T]
    ) -> StructuredLLMResponse[T]: ...

    def stream_text(self, request: LLMRequest) -> AsyncIterator[StreamChunk]: ...
