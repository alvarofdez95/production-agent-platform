"""Multi-model LLM provider adapters and resilient ModelGateway."""

from __future__ import annotations

from agent_platform.llm.anthropic_provider import AnthropicProvider
from agent_platform.llm.bedrock_provider import (
    BedrockConverseProvider,
    BedrockRuntimeClientProtocol,
)
from agent_platform.llm.gateway import (
    CircuitBreakerConfig,
    CircuitState,
    GatewayContext,
    GatewayStructuredResult,
    GatewayTextResult,
    ModelGateway,
    ProviderCircuitBreaker,
    build_default_gateway,
)
from agent_platform.llm.mock_provider import MockProvider
from agent_platform.llm.openai_provider import OpenAICompatibleProvider
from agent_platform.llm.protocol import (
    LLMAllProvidersFailedError,
    LLMAuthenticationError,
    LLMCircuitOpenError,
    LLMMessage,
    LLMProviderError,
    LLMRateLimitError,
    LLMRequest,
    LLMResponse,
    LLMServiceUnavailableError,
    LLMStructuredOutputError,
    LLMTimeoutError,
    LLMUsage,
    ModelProvider,
    ProviderAttempt,
    StreamChunk,
    StructuredLLMResponse,
    parse_model_spec,
)

__all__ = [
    "AnthropicProvider",
    "BedrockConverseProvider",
    "BedrockRuntimeClientProtocol",
    "CircuitBreakerConfig",
    "CircuitState",
    "GatewayContext",
    "GatewayStructuredResult",
    "GatewayTextResult",
    "LLMAllProvidersFailedError",
    "LLMAuthenticationError",
    "LLMCircuitOpenError",
    "LLMMessage",
    "LLMProviderError",
    "LLMRateLimitError",
    "LLMRequest",
    "LLMResponse",
    "LLMServiceUnavailableError",
    "LLMStructuredOutputError",
    "LLMTimeoutError",
    "LLMUsage",
    "MockProvider",
    "ModelGateway",
    "ModelProvider",
    "OpenAICompatibleProvider",
    "ProviderAttempt",
    "ProviderCircuitBreaker",
    "StreamChunk",
    "StructuredLLMResponse",
    "build_default_gateway",
    "parse_model_spec",
]
