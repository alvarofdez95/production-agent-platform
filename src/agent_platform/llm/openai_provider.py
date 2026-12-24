"""Async OpenAI and OpenAI-compatible (Azure, vLLM, Ollama) provider adapter."""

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

_DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"


def _strictify_json_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Recursively ensure `additionalProperties: false` on object nodes for strict JSON schema."""
    copy = dict(schema)
    if copy.get("type") == "object" and "additionalProperties" not in copy:
        copy["additionalProperties"] = False
    if isinstance(copy.get("properties"), dict):
        copy["properties"] = {
            key: _strictify_json_schema(val) if isinstance(val, dict) else val
            for key, val in copy["properties"].items()
        }
    if isinstance(copy.get("$defs"), dict):
        copy["$defs"] = {
            key: _strictify_json_schema(val) if isinstance(val, dict) else val
            for key, val in copy["$defs"].items()
        }
    if isinstance(copy.get("items"), dict):
        copy["items"] = _strictify_json_schema(copy["items"])
    return copy


class OpenAICompatibleProvider:
    """Async adapter for OpenAI Chat Completions and OpenAI-compatible endpoints."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = _DEFAULT_OPENAI_BASE_URL,
        provider_name: str = "openai",
        timeout_seconds: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("OpenAI api_key must be non-empty")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._provider_name = provider_name
        self._timeout_seconds = timeout_seconds
        self._external_client = http_client

    @property
    def provider_name(self) -> str:
        return self._provider_name

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

    def _build_payload(
        self,
        request: LLMRequest,
        *,
        stream: bool = False,
        response_model: type[BaseModel] | None = None,
    ) -> dict[str, Any]:
        messages: list[dict[str, str]] = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        for msg in request.messages:
            messages.append({"role": msg.role, "content": msg.content})

        payload: dict[str, Any] = {
            "model": request.model,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if stream:
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}
        if response_model is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": response_model.__name__,
                    "strict": True,
                    "schema": _strictify_json_schema(response_model.model_json_schema()),
                },
            }
        return payload

    def _raise_for_status(self, response: httpx.Response, *, model: str) -> None:
        status = response.status_code
        if status < 400:
            return
        detail = response.text[:300]
        if status == 429:
            raise LLMRateLimitError(
                f"OpenAI rate limited request: {detail}",
                provider=self.provider_name,
                model=model,
            )
        if status in {401, 403}:
            raise LLMAuthenticationError(
                f"OpenAI authentication failed ({status}): {detail}",
                provider=self.provider_name,
                model=model,
                status_code=status,
            )
        if status >= 500:
            raise LLMServiceUnavailableError(
                f"OpenAI server error ({status}): {detail}",
                provider=self.provider_name,
                model=model,
                status_code=status,
            )
        raise LLMProviderError(
            f"OpenAI request failed ({status}): {detail}",
            provider=self.provider_name,
            model=model,
            status_code=status,
            retryable=False,
        )

    @staticmethod
    def _parse_usage(raw_usage: dict[str, Any], *, latency_ms: int) -> LLMUsage:
        prompt_tokens = int(raw_usage.get("prompt_tokens", 0))
        details = raw_usage.get("prompt_tokens_details") or {}
        cached_tokens = int(details.get("cached_tokens", 0)) if isinstance(details, dict) else 0
        uncached_input = max(0, prompt_tokens - cached_tokens)
        return LLMUsage(
            input_tokens=uncached_input,
            output_tokens=int(raw_usage.get("completion_tokens", 0)),
            cache_read_tokens=cached_tokens,
            cache_write_tokens=0,
            latency_ms=latency_ms,
        )

    async def _post_chat(self, payload: dict[str, Any], *, model: str) -> dict[str, Any]:
        url = f"{self._base_url}/chat/completions"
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
                f"OpenAI request timed out: {exc}",
                provider=self.provider_name,
                model=model,
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMServiceUnavailableError(
                f"OpenAI transport error: {exc}",
                provider=self.provider_name,
                model=model,
            ) from exc

        self._raise_for_status(response, model=model)
        data = response.json()
        if not isinstance(data, dict):
            raise LLMProviderError(
                "OpenAI returned non-object JSON payload",
                provider=self.provider_name,
                model=model,
                status_code=502,
            )
        return data

    async def generate_text(self, request: LLMRequest) -> LLMResponse:
        """Invoke Chat Completions API and return normalized response and cached token breakdown."""
        started = time.perf_counter()
        data = await self._post_chat(self._build_payload(request), model=request.model)
        latency_ms = int((time.perf_counter() - started) * 1000)

        choices = data.get("choices", [])
        if not choices or not isinstance(choices[0], dict):
            raise LLMProviderError(
                "OpenAI response contained no choices",
                provider=self.provider_name,
                model=request.model,
                status_code=502,
            )
        first = choices[0]
        content = str(first.get("message", {}).get("content", ""))
        usage = self._parse_usage(data.get("usage", {}), latency_ms=latency_ms)
        return LLMResponse(
            provider=self.provider_name,
            model=str(data.get("model", request.model)),
            content=content,
            usage=usage,
            finish_reason=str(first.get("finish_reason", "stop")),
        )

    async def generate_structured(
        self, request: LLMRequest, response_model: type[T]
    ) -> StructuredLLMResponse[T]:
        """Invoke Chat Completions with strict JSON schema and validate with Pydantic."""
        started = time.perf_counter()
        payload = self._build_payload(request, response_model=response_model)
        data = await self._post_chat(payload, model=request.model)
        latency_ms = int((time.perf_counter() - started) * 1000)

        choices = data.get("choices", [])
        if not choices or not isinstance(choices[0], dict):
            raise LLMStructuredOutputError(
                "OpenAI structured response contained no choices",
                provider=self.provider_name,
                model=request.model,
            )
        raw_text = str(choices[0].get("message", {}).get("content", ""))
        try:
            parsed_json = json.loads(raw_text)
            parsed = response_model.model_validate(parsed_json)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise LLMStructuredOutputError(
                f"OpenAI structured response failed validation: {exc}",
                provider=self.provider_name,
                model=request.model,
            ) from exc

        usage = self._parse_usage(data.get("usage", {}), latency_ms=latency_ms)
        return StructuredLLMResponse[T](
            provider=self.provider_name,
            model=str(data.get("model", request.model)),
            parsed=parsed,
            usage=usage,
            raw_text=raw_text,
        )

    async def stream_text(self, request: LLMRequest) -> AsyncIterator[StreamChunk]:
        """Stream OpenAI Chat Completions SSE chunks and final token usage."""
        started = time.perf_counter()
        url = f"{self._base_url}/chat/completions"
        payload = self._build_payload(request, stream=True)

        async def _consume(client: httpx.AsyncClient) -> AsyncIterator[StreamChunk]:
            final_usage = LLMUsage()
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
                        if isinstance(event.get("usage"), dict):
                            latency_ms = int((time.perf_counter() - started) * 1000)
                            final_usage = self._parse_usage(event["usage"], latency_ms=latency_ms)
                        choices = event.get("choices", [])
                        if choices and isinstance(choices[0], dict):
                            delta = choices[0].get("delta", {})
                            content = delta.get("content")
                            if isinstance(content, str) and content:
                                yield StreamChunk(
                                    delta=content,
                                    done=False,
                                    provider=self.provider_name,
                                    model=request.model,
                                )
            except httpx.TimeoutException as exc:
                raise LLMTimeoutError(
                    f"OpenAI stream timed out: {exc}",
                    provider=self.provider_name,
                    model=request.model,
                ) from exc
            except httpx.HTTPError as exc:
                raise LLMServiceUnavailableError(
                    f"OpenAI stream transport error: {exc}",
                    provider=self.provider_name,
                    model=request.model,
                ) from exc

            latency_ms = int((time.perf_counter() - started) * 1000)
            yield StreamChunk(
                delta="",
                done=True,
                provider=self.provider_name,
                model=request.model,
                usage=final_usage.model_copy(update={"latency_ms": latency_ms}),
            )

        if self._external_client is not None:
            async for chunk in _consume(self._external_client):
                yield chunk
        else:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                async for chunk in _consume(client):
                    yield chunk
