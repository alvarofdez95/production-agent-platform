"""Async Anthropic Claude Messages API adapter with tool_use structured output and streaming."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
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

_DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
_ANTHROPIC_VERSION = "2023-06-01"


class AnthropicProvider:
    """Async adapter for Anthropic Claude Messages API using httpx."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = _DEFAULT_ANTHROPIC_BASE_URL,
        timeout_seconds: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("Anthropic api_key must be non-empty")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._external_client = http_client

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self._api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "content-type": "application/json",
        }

    def _build_payload(
        self,
        request: LLMRequest,
        *,
        stream: bool = False,
        response_model: type[BaseModel] | None = None,
    ) -> dict[str, Any]:
        system_parts: list[str] = []
        if request.system_prompt:
            system_parts.append(request.system_prompt)
        messages: list[dict[str, Any]] = []
        for msg in request.messages:
            if msg.role == "system":
                system_parts.append(msg.content)
            else:
                role = "assistant" if msg.role == "assistant" else "user"
                messages.append({"role": role, "content": msg.content})

        payload: dict[str, Any] = {
            "model": request.model,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "messages": messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if stream:
            payload["stream"] = True
        if response_model is not None:
            payload["tools"] = [
                {
                    "name": "structured_output",
                    "description": f"Return a JSON object matching {response_model.__name__}.",
                    "input_schema": response_model.model_json_schema(),
                }
            ]
            payload["tool_choice"] = {"type": "tool", "name": "structured_output"}
        return payload

    def _raise_for_status(self, response: httpx.Response, *, model: str) -> None:
        status = response.status_code
        if status < 400:
            return
        detail = response.text[:300]
        if status == 429:
            raise LLMRateLimitError(
                f"Anthropic rate limited request: {detail}",
                provider=self.provider_name,
                model=model,
            )
        if status in {401, 403}:
            raise LLMAuthenticationError(
                f"Anthropic authentication failed ({status}): {detail}",
                provider=self.provider_name,
                model=model,
                status_code=status,
            )
        if status >= 500:
            raise LLMServiceUnavailableError(
                f"Anthropic server error ({status}): {detail}",
                provider=self.provider_name,
                model=model,
                status_code=status,
            )
        raise LLMProviderError(
            f"Anthropic request failed ({status}): {detail}",
            provider=self.provider_name,
            model=model,
            status_code=status,
            retryable=False,
        )

    @staticmethod
    def _parse_usage(raw_usage: dict[str, Any], *, latency_ms: int) -> LLMUsage:
        return LLMUsage(
            input_tokens=int(raw_usage.get("input_tokens", 0)),
            output_tokens=int(raw_usage.get("output_tokens", 0)),
            cache_read_tokens=int(raw_usage.get("cache_read_input_tokens", 0)),
            cache_write_tokens=int(raw_usage.get("cache_creation_input_tokens", 0)),
            latency_ms=latency_ms,
        )

    async def _post_messages(self, payload: dict[str, Any], *, model: str) -> dict[str, Any]:
        url = f"{self._base_url}/v1/messages"
        try:
            if self._external_client is not None:
                response = await self._external_client.post(
                    url, headers=self._headers(), json=payload
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                    response = await client.post(url, headers=self._headers(), json=payload)
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(
                f"Anthropic request timed out: {exc}",
                provider=self.provider_name,
                model=model,
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMServiceUnavailableError(
                f"Anthropic transport error: {exc}",
                provider=self.provider_name,
                model=model,
            ) from exc

        self._raise_for_status(response, model=model)
        data = response.json()
        if not isinstance(data, dict):
            raise LLMProviderError(
                "Anthropic returned non-object JSON payload",
                provider=self.provider_name,
                model=model,
                status_code=502,
            )
        return data

    async def generate_text(self, request: LLMRequest) -> LLMResponse:
        """Invoke Anthropic Messages API and return normalized text and cache token usage."""
        started = time.perf_counter()
        data = await self._post_messages(self._build_payload(request), model=request.model)
        latency_ms = int((time.perf_counter() - started) * 1000)

        blocks = data.get("content", [])
        text_parts = [
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        usage = self._parse_usage(data.get("usage", {}), latency_ms=latency_ms)
        return LLMResponse(
            provider=self.provider_name,
            model=str(data.get("model", request.model)),
            content="".join(text_parts),
            usage=usage,
            finish_reason=str(data.get("stop_reason", "stop")),
        )

    async def generate_structured(
        self, request: LLMRequest, response_model: type[T]
    ) -> StructuredLLMResponse[T]:
        """Invoke Anthropic tool_use structured output and validate against response_model."""
        started = time.perf_counter()
        payload = self._build_payload(request, response_model=response_model)
        data = await self._post_messages(payload, model=request.model)
        latency_ms = int((time.perf_counter() - started) * 1000)

        tool_input: Any = None
        for block in data.get("content", []):
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_use"
                and block.get("name") == "structured_output"
            ):
                tool_input = block.get("input")
                break

        if not isinstance(tool_input, dict):
            raise LLMStructuredOutputError(
                "Anthropic response missing structured_output tool_use block",
                provider=self.provider_name,
                model=request.model,
            )

        try:
            parsed = response_model.model_validate(tool_input)
        except ValidationError as exc:
            raise LLMStructuredOutputError(
                f"Anthropic structured_output failed schema validation: {exc}",
                provider=self.provider_name,
                model=request.model,
            ) from exc

        usage = self._parse_usage(data.get("usage", {}), latency_ms=latency_ms)
        return StructuredLLMResponse[T](
            provider=self.provider_name,
            model=str(data.get("model", request.model)),
            parsed=parsed,
            usage=usage,
            raw_text=json.dumps(tool_input, sort_keys=True),
        )

    async def stream_text(self, request: LLMRequest) -> AsyncIterator[StreamChunk]:
        """Stream Anthropic SSE events into incremental StreamChunk objects."""
        started = time.perf_counter()
        url = f"{self._base_url}/v1/messages"
        payload = self._build_payload(request, stream=True)

        async def _consume(client: httpx.AsyncClient) -> AsyncIterator[StreamChunk]:
            input_tokens = 0
            output_tokens = 0
            cache_read = 0
            cache_write = 0

            try:
                async with client.stream(
                    "POST", url, headers=self._headers(), json=payload
                ) as response:
                    if response.status_code >= 400:
                        await response.aread()
                        self._raise_for_status(response, model=request.model)

                    async for raw_line in response.aiter_lines():
                        line = raw_line.strip()
                        if not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if not data_str or data_str == "[DONE]":
                            continue
                        event = json.loads(data_str)
                        event_type = event.get("type")
                        if event_type == "message_start":
                            msg_usage = event.get("message", {}).get("usage", {})
                            input_tokens = int(msg_usage.get("input_tokens", 0))
                            cache_read = int(msg_usage.get("cache_read_input_tokens", 0))
                            cache_write = int(msg_usage.get("cache_creation_input_tokens", 0))
                        elif event_type == "content_block_delta":
                            delta_obj = event.get("delta", {})
                            if delta_obj.get("type") == "text_delta":
                                text = str(delta_obj.get("text", ""))
                                if text:
                                    yield StreamChunk(
                                        delta=text,
                                        done=False,
                                        provider=self.provider_name,
                                        model=request.model,
                                    )
                        elif event_type == "message_delta":
                            delta_usage = event.get("usage", {})
                            if "output_tokens" in delta_usage:
                                output_tokens = int(delta_usage["output_tokens"])
            except httpx.TimeoutException as exc:
                raise LLMTimeoutError(
                    f"Anthropic stream timed out: {exc}",
                    provider=self.provider_name,
                    model=request.model,
                ) from exc
            except httpx.HTTPError as exc:
                raise LLMServiceUnavailableError(
                    f"Anthropic stream transport error: {exc}",
                    provider=self.provider_name,
                    model=request.model,
                ) from exc

            latency_ms = int((time.perf_counter() - started) * 1000)
            yield StreamChunk(
                delta="",
                done=True,
                provider=self.provider_name,
                model=request.model,
                usage=LLMUsage(
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_read_tokens=cache_read,
                    cache_write_tokens=cache_write,
                    latency_ms=latency_ms,
                ),
            )

        if self._external_client is not None:
            async for chunk in _consume(self._external_client):
                yield chunk
        else:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                async for chunk in _consume(client):
                    yield chunk
