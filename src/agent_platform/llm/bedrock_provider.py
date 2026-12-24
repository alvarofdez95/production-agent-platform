"""Async AWS Bedrock Converse API adapter (EU data residency default: eu-west-1)."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Iterable
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError

from agent_platform.llm.protocol import (
    LLMAuthenticationError,
    LLMProviderError,
    LLMRateLimitError,
    LLMRequest,
    LLMResponse,
    LLMServiceUnavailableError,
    LLMStructuredOutputError,
    LLMTimeoutError,
    LLMUsage,
    StreamChunk,
    StructuredLLMResponse,
    T,
)


class BedrockRuntimeClientProtocol(Protocol):
    """Minimal boto3 `bedrock-runtime` client contract supporting unit-test injection."""

    def converse(self, **kwargs: Any) -> dict[str, Any]: ...

    def converse_stream(self, **kwargs: Any) -> dict[str, Any]: ...


class BedrockConverseProvider:
    """Async adapter for AWS Bedrock Converse and ConverseStream APIs."""

    def __init__(
        self,
        *,
        region_name: str = "eu-west-1",
        bedrock_client: BedrockRuntimeClientProtocol | None = None,
    ) -> None:
        if not region_name.strip():
            raise ValueError("AWS Bedrock region_name must be non-empty")
        self._region_name = region_name.strip()
        self._client = bedrock_client

    @property
    def provider_name(self) -> str:
        return "bedrock"

    @property
    def region_name(self) -> str:
        return self._region_name

    def _get_client(self) -> BedrockRuntimeClientProtocol:
        if self._client is not None:
            return self._client
        try:
            import boto3
        except ImportError as exc:  # pragma: no cover - optional aws extra
            raise RuntimeError(
                "boto3 is required for AWS Bedrock provider. Install with `uv sync --extra aws`."
            ) from exc
        client: BedrockRuntimeClientProtocol = boto3.client(
            "bedrock-runtime",
            region_name=self._region_name,
        )
        self._client = client
        return client

    @staticmethod
    def _build_converse_kwargs(
        request: LLMRequest,
        *,
        response_model: type[BaseModel] | None = None,
    ) -> dict[str, Any]:
        system_blocks: list[dict[str, str]] = []
        if request.system_prompt:
            system_blocks.append({"text": request.system_prompt})
        messages: list[dict[str, Any]] = []
        for msg in request.messages:
            if msg.role == "system":
                system_blocks.append({"text": msg.content})
            else:
                role = "assistant" if msg.role == "assistant" else "user"
                messages.append({"role": role, "content": [{"text": msg.content}]})

        kwargs: dict[str, Any] = {
            "modelId": request.model,
            "messages": messages,
            "inferenceConfig": {
                "maxTokens": request.max_tokens,
                "temperature": request.temperature,
            },
        }
        if system_blocks:
            kwargs["system"] = system_blocks
        if response_model is not None:
            kwargs["toolConfig"] = {
                "tools": [
                    {
                        "toolSpec": {
                            "name": "structured_output",
                            "description": (
                                f"Emit a JSON object matching {response_model.__name__}."
                            ),
                            "inputSchema": {"json": response_model.model_json_schema()},
                        }
                    }
                ],
                "toolChoice": {"tool": {"name": "structured_output"}},
            }
        return kwargs

    @staticmethod
    def _parse_usage(raw_usage: dict[str, Any], *, latency_ms: int) -> LLMUsage:
        return LLMUsage(
            input_tokens=int(raw_usage.get("inputTokens", 0)),
            output_tokens=int(raw_usage.get("outputTokens", 0)),
            cache_read_tokens=int(raw_usage.get("cacheReadInputTokens", 0)),
            cache_write_tokens=int(raw_usage.get("cacheWriteInputTokens", 0)),
            latency_ms=latency_ms,
        )

    def _translate_exception(self, exc: Exception, *, model: str) -> LLMProviderError:
        if isinstance(exc, LLMProviderError):
            return exc
        response_meta = getattr(exc, "response", None)
        error_code = ""
        if isinstance(response_meta, dict):
            error_code = str(response_meta.get("Error", {}).get("Code", ""))
        if not error_code:
            error_code = type(exc).__name__

        if error_code in {"ThrottlingException", "TooManyRequestsException"}:
            return LLMRateLimitError(
                f"AWS Bedrock throttled request ({error_code}): {exc}",
                provider=self.provider_name,
                model=model,
            )
        if error_code in {"ModelTimeoutException", "ReadTimeoutError", "TimeoutError"}:
            return LLMTimeoutError(
                f"AWS Bedrock request timed out ({error_code}): {exc}",
                provider=self.provider_name,
                model=model,
            )
        if error_code in {"AccessDeniedException", "UnrecognizedClientException"}:
            return LLMAuthenticationError(
                f"AWS Bedrock authorization error ({error_code}): {exc}",
                provider=self.provider_name,
                model=model,
                status_code=403,
            )
        if error_code in {"ServiceUnavailableException", "InternalServerException"}:
            return LLMServiceUnavailableError(
                f"AWS Bedrock service unavailable ({error_code}): {exc}",
                provider=self.provider_name,
                model=model,
            )
        return LLMProviderError(
            f"AWS Bedrock invocation error ({error_code}): {exc}",
            provider=self.provider_name,
            model=model,
            status_code=502,
            retryable=False,
        )

    async def generate_text(self, request: LLMRequest) -> LLMResponse:
        """Call AWS Bedrock Converse API off the event loop and normalize text and usage."""
        started = time.perf_counter()
        client = self._get_client()
        kwargs = self._build_converse_kwargs(request)
        try:
            raw = await asyncio.to_thread(client.converse, **kwargs)
        except Exception as exc:
            raise self._translate_exception(exc, model=request.model) from exc

        latency_ms = int((time.perf_counter() - started) * 1000)
        content_blocks = raw.get("output", {}).get("message", {}).get("content", [])
        text = "".join(
            str(block["text"])
            for block in content_blocks
            if isinstance(block, dict) and "text" in block
        )
        usage = self._parse_usage(raw.get("usage", {}), latency_ms=latency_ms)
        return LLMResponse(
            provider=self.provider_name,
            model=request.model,
            content=text,
            usage=usage,
            finish_reason=str(raw.get("stopReason", "end_turn")),
        )

    async def generate_structured(
        self, request: LLMRequest, response_model: type[T]
    ) -> StructuredLLMResponse[T]:
        """Call AWS Bedrock Converse with forced toolChoice and validate JSON against Pydantic."""
        started = time.perf_counter()
        client = self._get_client()
        kwargs = self._build_converse_kwargs(request, response_model=response_model)
        try:
            raw = await asyncio.to_thread(client.converse, **kwargs)
        except Exception as exc:
            raise self._translate_exception(exc, model=request.model) from exc

        latency_ms = int((time.perf_counter() - started) * 1000)
        content_blocks = raw.get("output", {}).get("message", {}).get("content", [])
        tool_input: Any = None
        for block in content_blocks:
            tool_use = block.get("toolUse") if isinstance(block, dict) else None
            if isinstance(tool_use, dict) and tool_use.get("name") == "structured_output":
                tool_input = tool_use.get("input")
                break

        if not isinstance(tool_input, dict):
            raise LLMStructuredOutputError(
                "AWS Bedrock response missing structured_output toolUse block",
                provider=self.provider_name,
                model=request.model,
            )

        try:
            parsed = response_model.model_validate(tool_input)
        except ValidationError as exc:
            raise LLMStructuredOutputError(
                f"AWS Bedrock structured output failed schema validation: {exc}",
                provider=self.provider_name,
                model=request.model,
            ) from exc

        usage = self._parse_usage(raw.get("usage", {}), latency_ms=latency_ms)
        return StructuredLLMResponse[T](
            provider=self.provider_name,
            model=request.model,
            parsed=parsed,
            usage=usage,
            raw_text=json.dumps(tool_input, sort_keys=True),
        )

    async def stream_text(self, request: LLMRequest) -> AsyncIterator[StreamChunk]:
        """Stream AWS Bedrock ConverseStream events into StreamChunk deltas."""
        started = time.perf_counter()
        client = self._get_client()
        kwargs = self._build_converse_kwargs(request)
        try:
            raw = await asyncio.to_thread(client.converse_stream, **kwargs)
        except Exception as exc:
            raise self._translate_exception(exc, model=request.model) from exc

        stream_events: Iterable[dict[str, Any]] = raw.get("stream", ())
        final_usage = LLMUsage()
        try:
            for event in stream_events:
                if "contentBlockDelta" in event:
                    delta = event["contentBlockDelta"].get("delta", {})
                    text = delta.get("text")
                    if isinstance(text, str) and text:
                        yield StreamChunk(
                            delta=text,
                            done=False,
                            provider=self.provider_name,
                            model=request.model,
                        )
                elif "metadata" in event:
                    raw_usage = event["metadata"].get("usage", {})
                    if isinstance(raw_usage, dict):
                        latency_ms = int((time.perf_counter() - started) * 1000)
                        final_usage = self._parse_usage(raw_usage, latency_ms=latency_ms)
        except Exception as exc:
            raise self._translate_exception(exc, model=request.model) from exc

        latency_ms = int((time.perf_counter() - started) * 1000)
        yield StreamChunk(
            delta="",
            done=True,
            provider=self.provider_name,
            model=request.model,
            usage=final_usage.model_copy(update={"latency_ms": latency_ms}),
        )
