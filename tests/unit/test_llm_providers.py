"""Unit tests for Anthropic, OpenAI-compatible, AWS Bedrock Converse, and Mock providers."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from agent_platform.llm import (
    AnthropicProvider,
    BedrockConverseProvider,
    LLMAuthenticationError,
    LLMMessage,
    LLMProviderError,
    LLMRateLimitError,
    LLMRequest,
    LLMServiceUnavailableError,
    LLMStructuredOutputError,
    LLMTimeoutError,
    MockProvider,
    OpenAICompatibleProvider,
    parse_model_spec,
)


class _AnalysisOutput(BaseModel):
    summary: str
    confidence: int
    tags: list[str]


class _FakeBedrockError(Exception):
    def __init__(self, code: str, message: str = "bedrock error") -> None:
        super().__init__(message)
        self.response = {"Error": {"Code": code, "Message": message}}


class _FakeBedrockClient:
    def __init__(
        self,
        *,
        converse_response: dict[str, Any] | None = None,
        stream_events: list[dict[str, Any]] | None = None,
        error: Exception | None = None,
    ) -> None:
        self._converse_response = converse_response or {}
        self._stream_events = stream_events or []
        self._error = error
        self.last_kwargs: dict[str, Any] = {}

    def converse(self, **kwargs: Any) -> dict[str, Any]:
        self.last_kwargs = kwargs
        if self._error is not None:
            raise self._error
        return self._converse_response

    def converse_stream(self, **kwargs: Any) -> dict[str, Any]:
        self.last_kwargs = kwargs
        if self._error is not None:
            raise self._error
        return {"stream": list(self._stream_events)}


def test_parse_model_spec_handles_bedrock_colons_and_invalid_specs() -> None:
    assert parse_model_spec("anthropic:claude-sonnet-4-6") == ("anthropic", "claude-sonnet-4-6")
    assert parse_model_spec("bedrock:amazon.nova-pro-v1:0") == ("bedrock", "amazon.nova-pro-v1:0")
    with pytest.raises(ValueError, match="<provider>:<model_name>"):
        parse_model_spec("missing-colon")


async def test_anthropic_provider_text_structured_streaming_and_errors() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == "test-anthropic-token"
        body = json.loads(request.content.decode("utf-8"))

        if body.get("stream"):
            sse = "\n".join(
                [
                    (
                        'data: {"type":"message_start","message":{"usage":'
                        '{"input_tokens":120,"cache_read_input_tokens":40,'
                        '"cache_creation_input_tokens":10}}}'
                    ),
                    (
                        'data: {"type":"content_block_delta",'
                        '"delta":{"type":"text_delta","text":"Hello "}}'
                    ),
                    (
                        'data: {"type":"content_block_delta",'
                        '"delta":{"type":"text_delta","text":"Claude"}}'
                    ),
                    'data: {"type":"message_delta","usage":{"output_tokens":18}}',
                    'data: {"type":"message_stop"}',
                ]
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})

        if "tools" in body:
            if body["model"] == "bad-schema":
                return httpx.Response(
                    200,
                    json={
                        "model": "bad-schema",
                        "content": [{"type": "text", "text": "no tool use"}],
                        "usage": {"input_tokens": 10, "output_tokens": 5},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "model": "claude-sonnet-4-6",
                    "content": [
                        {
                            "type": "tool_use",
                            "name": "structured_output",
                            "input": {
                                "summary": "Quarterly revenue grew 14%",
                                "confidence": 92,
                                "tags": ["finance", "q4"],
                            },
                        }
                    ],
                    "usage": {
                        "input_tokens": 200,
                        "output_tokens": 60,
                        "cache_read_input_tokens": 500,
                        "cache_creation_input_tokens": 100,
                    },
                },
            )

        if body["model"] == "rate-limit":
            return httpx.Response(429, text="rate limit")
        if body["model"] == "auth-err":
            return httpx.Response(401, text="invalid key")
        if body["model"] == "server-err":
            return httpx.Response(503, text="overloaded")

        return httpx.Response(
            200,
            json={
                "model": "claude-sonnet-4-6",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "Anthropic answer."}],
                "usage": {
                    "input_tokens": 150,
                    "output_tokens": 35,
                    "cache_read_input_tokens": 300,
                    "cache_creation_input_tokens": 50,
                },
            },
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = AnthropicProvider(api_key="test-anthropic-token", http_client=client)
        req = LLMRequest(
            model="claude-sonnet-4-6",
            system_prompt="Be concise.",
            messages=(LLMMessage(role="user", content="Summarize Q4"),),
        )

        text_res = await provider.generate_text(req)
        assert text_res.provider == "anthropic"
        assert text_res.content == "Anthropic answer."
        assert text_res.usage.input_tokens == 150
        assert text_res.usage.cache_read_tokens == 300
        assert text_res.usage.cache_write_tokens == 50

        struct_res = await provider.generate_structured(req, _AnalysisOutput)
        assert struct_res.parsed.confidence == 92
        assert struct_res.parsed.tags == ["finance", "q4"]

        chunks = [chunk async for chunk in provider.stream_text(req)]
        assert "".join(c.delta for c in chunks) == "Hello Claude"
        assert chunks[-1].done is True
        assert chunks[-1].usage is not None
        assert chunks[-1].usage.input_tokens == 120
        assert chunks[-1].usage.output_tokens == 18
        assert chunks[-1].usage.cache_read_tokens == 40

        with pytest.raises(LLMRateLimitError):
            await provider.generate_text(req.model_copy(update={"model": "rate-limit"}))
        with pytest.raises(LLMAuthenticationError):
            await provider.generate_text(req.model_copy(update={"model": "auth-err"}))
        with pytest.raises(LLMServiceUnavailableError):
            await provider.generate_text(req.model_copy(update={"model": "server-err"}))
        with pytest.raises(LLMStructuredOutputError):
            await provider.generate_structured(
                req.model_copy(update={"model": "bad-schema"}),
                _AnalysisOutput,
            )
        with pytest.raises(ValueError, match="non-empty"):
            AnthropicProvider(api_key=" ")


async def test_openai_provider_text_structured_streaming_cache_normalization_and_errors() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer test-openai-token"
        body = json.loads(request.content.decode("utf-8"))

        if body.get("stream"):
            sse = "\n".join(
                [
                    'data: {"choices":[{"delta":{"content":"Hi "}}]}',
                    'data: {"choices":[{"delta":{"content":"GPT"}}]}',
                    (
                        'data: {"choices":[],"usage":{"prompt_tokens":100,'
                        '"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":40}}}'
                    ),
                    "data: [DONE]",
                ]
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})

        if "response_format" in body:
            schema = body["response_format"]["json_schema"]["schema"]
            assert schema["additionalProperties"] is False
            content = (
                "not-json"
                if body["model"] == "bad-json"
                else json.dumps(
                    {"summary": "OpenAI structured result", "confidence": 88, "tags": ["ops"]}
                )
            )
            return httpx.Response(
                200,
                json={
                    "model": "gpt-4.1-mini",
                    "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 90, "completion_tokens": 25},
                },
            )

        if body["model"] == "rate-limit":
            return httpx.Response(429, text="too many requests")
        if body["model"] == "timeout":
            raise httpx.ReadTimeout("simulated timeout")

        return httpx.Response(
            200,
            json={
                "model": "gpt-4.1-mini",
                "choices": [{"message": {"content": "OpenAI answer."}, "finish_reason": "stop"}],
                "usage": {
                    "prompt_tokens": 500,
                    "completion_tokens": 80,
                    "prompt_tokens_details": {"cached_tokens": 200},
                },
            },
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(api_key="test-openai-token", http_client=client)
        req = LLMRequest(
            model="gpt-4.1-mini",
            system_prompt="System prompt",
            messages=(LLMMessage(role="user", content="Ping"),),
        )

        text_res = await provider.generate_text(req)
        assert text_res.content == "OpenAI answer."
        # Normalized: 500 total prompt - 200 cached = 300 uncached input tokens
        assert text_res.usage.input_tokens == 300
        assert text_res.usage.cache_read_tokens == 200
        assert text_res.usage.output_tokens == 80

        struct_res = await provider.generate_structured(req, _AnalysisOutput)
        assert struct_res.parsed.summary == "OpenAI structured result"
        assert struct_res.parsed.confidence == 88

        chunks = [chunk async for chunk in provider.stream_text(req)]
        assert "".join(c.delta for c in chunks) == "Hi GPT"
        assert chunks[-1].done is True
        assert chunks[-1].usage is not None
        assert chunks[-1].usage.input_tokens == 60
        assert chunks[-1].usage.cache_read_tokens == 40
        assert chunks[-1].usage.output_tokens == 20

        with pytest.raises(LLMRateLimitError):
            await provider.generate_text(req.model_copy(update={"model": "rate-limit"}))
        with pytest.raises(LLMTimeoutError):
            await provider.generate_text(req.model_copy(update={"model": "timeout"}))
        with pytest.raises(LLMStructuredOutputError):
            await provider.generate_structured(
                req.model_copy(update={"model": "bad-json"}),
                _AnalysisOutput,
            )


async def test_bedrock_converse_provider_text_structured_streaming_and_errors() -> None:
    req = LLMRequest(
        model="eu.anthropic.claude-sonnet-4-6",
        system_prompt="Operate in EU.",
        messages=(LLMMessage(role="user", content="Check GDPR readiness"),),
    )

    text_client = _FakeBedrockClient(
        converse_response={
            "output": {"message": {"content": [{"text": "EU Bedrock response"}]}},
            "stopReason": "end_turn",
            "usage": {
                "inputTokens": 210,
                "outputTokens": 45,
                "cacheReadInputTokens": 90,
                "cacheWriteInputTokens": 15,
            },
        }
    )
    provider = BedrockConverseProvider(region_name="eu-west-1", bedrock_client=text_client)
    assert provider.region_name == "eu-west-1"
    res = await provider.generate_text(req)
    assert res.provider == "bedrock"
    assert res.content == "EU Bedrock response"
    assert res.usage.input_tokens == 210
    assert res.usage.cache_read_tokens == 90
    assert text_client.last_kwargs["modelId"] == "eu.anthropic.claude-sonnet-4-6"

    struct_client = _FakeBedrockClient(
        converse_response={
            "output": {
                "message": {
                    "content": [
                        {
                            "toolUse": {
                                "name": "structured_output",
                                "input": {
                                    "summary": "GDPR compliant",
                                    "confidence": 96,
                                    "tags": ["gdpr", "eu"],
                                },
                            }
                        }
                    ]
                }
            },
            "usage": {"inputTokens": 120, "outputTokens": 30},
        }
    )
    struct_provider = BedrockConverseProvider(region_name="eu-west-1", bedrock_client=struct_client)
    struct_res = await struct_provider.generate_structured(req, _AnalysisOutput)
    assert struct_res.parsed.confidence == 96
    assert "toolConfig" in struct_client.last_kwargs

    stream_client = _FakeBedrockClient(
        stream_events=[
            {"contentBlockDelta": {"delta": {"text": "Bedrock "}}},
            {"contentBlockDelta": {"delta": {"text": "EU stream"}}},
            {"metadata": {"usage": {"inputTokens": 70, "outputTokens": 12}}},
        ]
    )
    stream_provider = BedrockConverseProvider(region_name="eu-west-1", bedrock_client=stream_client)
    chunks = [chunk async for chunk in stream_provider.stream_text(req)]
    assert "".join(c.delta for c in chunks) == "Bedrock EU stream"
    assert chunks[-1].done is True
    assert chunks[-1].usage is not None
    assert chunks[-1].usage.input_tokens == 70

    # Bedrock error mapping
    for code, expected_cls in (
        ("ThrottlingException", LLMRateLimitError),
        ("ModelTimeoutException", LLMTimeoutError),
        ("AccessDeniedException", LLMAuthenticationError),
        ("ServiceUnavailableException", LLMServiceUnavailableError),
        ("ValidationException", LLMProviderError),
    ):
        err_provider = BedrockConverseProvider(
            region_name="eu-west-1",
            bedrock_client=_FakeBedrockClient(error=_FakeBedrockError(code)),
        )
        with pytest.raises(expected_cls):
            await err_provider.generate_text(req)


async def test_mock_provider_deterministic_structured_and_streaming() -> None:
    mock = MockProvider(chunk_size=5, cache_read_tokens=20)
    req = LLMRequest(
        model="deterministic-v1",
        messages=(LLMMessage(role="user", content="hello world"),),
    )

    text_res = await mock.generate_text(req)
    assert text_res.content == "[mock] (deterministic-v1): hello world"
    assert text_res.usage.cache_read_tokens == 20

    # Automatic structured schema synthesis
    auto_struct = await mock.generate_structured(req, _AnalysisOutput)
    assert isinstance(auto_struct.parsed, _AnalysisOutput)

    # Scripted structured JSON and invalid JSON error
    mock.enqueue_response({"summary": "Scripted", "confidence": 100, "tags": ["ok"]})
    scripted_struct = await mock.generate_structured(req, _AnalysisOutput)
    assert scripted_struct.parsed.summary == "Scripted"

    mock.enqueue_response("{broken json")
    with pytest.raises(LLMStructuredOutputError):
        await mock.generate_structured(req, _AnalysisOutput)

    # Chunk-by-chunk streaming
    mock.enqueue_response("abcdefghijk")
    chunks = [chunk async for chunk in mock.stream_text(req)]
    assert [c.delta for c in chunks[:-1]] == ["abcde", "fghij", "k"]
    assert chunks[-1].done is True
    assert chunks[-1].usage is not None
