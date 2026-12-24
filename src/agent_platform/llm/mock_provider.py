"""Deterministic programmable MockProvider for offline runs, CI, and resilience tests."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from collections.abc import AsyncIterator, Callable
from typing import Any

from pydantic import BaseModel, ValidationError

from agent_platform.llm.protocol import (
    LLMRequest,
    LLMResponse,
    LLMStructuredOutputError,
    LLMUsage,
    StreamChunk,
    StructuredLLMResponse,
    T,
)


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text.strip()) + 3) // 4)


def _synthesize_sample_for_schema(schema: dict[str, Any], root: dict[str, Any]) -> Any:
    if "$ref" in schema:
        ref_name = str(schema["$ref"]).rsplit("/", 1)[-1]
        target = root.get("$defs", {}).get(ref_name, {})
        return _synthesize_sample_for_schema(target, root)
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]
    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        for branch in schema["anyOf"]:
            if isinstance(branch, dict) and branch.get("type") != "null":
                return _synthesize_sample_for_schema(branch, root)
        return None

    schema_type = schema.get("type")
    if schema_type == "object":
        props = schema.get("properties", {})
        return {
            key: _synthesize_sample_for_schema(prop_schema, root)
            for key, prop_schema in props.items()
            if isinstance(prop_schema, dict)
        }
    if schema_type == "array":
        items = schema.get("items")
        if isinstance(items, dict):
            return [_synthesize_sample_for_schema(items, root)]
        return []
    if schema_type == "integer":
        return int(schema.get("minimum", 1))
    if schema_type == "number":
        return float(schema.get("minimum", 1.0))
    if schema_type == "boolean":
        return True
    return "deterministic-mock-value"


class MockProvider:
    """Deterministic LLM provider with fault injection for offline demos and tests."""

    def __init__(
        self,
        *,
        provider_name: str = "mock",
        default_response_prefix: str = "[mock]",
        chunk_size: int = 16,
        cache_read_tokens: int = 0,
        simulated_delay_seconds: float = 0.0,
        structured_responder: Callable[[LLMRequest, type[BaseModel]], dict[str, Any]] | None = None,
    ) -> None:
        self._provider_name = provider_name
        self._default_prefix = default_response_prefix
        self._chunk_size = max(1, chunk_size)
        self._cache_read_tokens = max(0, cache_read_tokens)
        self._simulated_delay_seconds = max(0.0, simulated_delay_seconds)
        self._structured_responder = structured_responder
        self._queue: deque[str | dict[str, Any] | Exception] = deque()
        self._always_error: Exception | None = None
        self._call_count = 0

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def call_count(self) -> int:
        return self._call_count

    def enqueue_response(self, item: str | dict[str, Any]) -> None:
        """Queue a deterministic text or dict response for the next call."""
        self._queue.append(item)

    def enqueue_error(self, error: Exception) -> None:
        """Queue a failure (for example LLMRateLimitError or LLMServiceUnavailableError)."""
        self._queue.append(error)

    def set_always_error(self, error: Exception | None) -> None:
        """Force every call to raise `error` until cleared with `None`."""
        self._always_error = error

    def _compute_input_tokens(self, request: LLMRequest) -> int:
        total = _estimate_tokens(request.system_prompt) if request.system_prompt else 0
        for msg in request.messages:
            total += _estimate_tokens(msg.content)
        return total

    def _pop_next_or_default(self, request: LLMRequest) -> str | dict[str, Any]:
        self._call_count += 1
        if self._always_error is not None:
            raise self._always_error
        if self._queue:
            item = self._queue.popleft()
            if isinstance(item, Exception):
                raise item
            return item
        last_user = request.messages[-1].content.strip()
        return f"{self._default_prefix} ({request.model}): {last_user}"

    async def generate_text(self, request: LLMRequest) -> LLMResponse:
        """Return deterministic text or raise injected fault."""
        if self._simulated_delay_seconds > 0:
            await asyncio.sleep(self._simulated_delay_seconds)
        item = self._pop_next_or_default(request)
        text = json.dumps(item, sort_keys=True) if isinstance(item, dict) else item
        usage = LLMUsage(
            input_tokens=self._compute_input_tokens(request),
            output_tokens=_estimate_tokens(text),
            cache_read_tokens=self._cache_read_tokens,
            latency_ms=max(1, int(self._simulated_delay_seconds * 1000)),
        )
        return LLMResponse(
            provider=self.provider_name,
            model=request.model,
            content=text,
            usage=usage,
        )

    async def generate_structured(
        self, request: LLMRequest, response_model: type[T]
    ) -> StructuredLLMResponse[T]:
        """Return validated structured output from queued payload, callback, or schema."""
        if self._simulated_delay_seconds > 0:
            await asyncio.sleep(self._simulated_delay_seconds)

        self._call_count += 1
        if self._always_error is not None:
            raise self._always_error

        raw_payload: Any
        if self._queue:
            queued = self._queue.popleft()
            if isinstance(queued, Exception):
                raise queued
            if isinstance(queued, str):
                try:
                    raw_payload = json.loads(queued)
                except json.JSONDecodeError as exc:
                    raise LLMStructuredOutputError(
                        f"Mock structured response was invalid JSON: {exc}",
                        provider=self.provider_name,
                        model=request.model,
                    ) from exc
            else:
                raw_payload = queued
        elif self._structured_responder is not None:
            raw_payload = self._structured_responder(request, response_model)
        else:
            schema = response_model.model_json_schema()
            raw_payload = _synthesize_sample_for_schema(schema, schema)

        try:
            parsed = response_model.model_validate(raw_payload)
        except ValidationError as exc:
            raise LLMStructuredOutputError(
                f"Mock structured response failed schema validation: {exc}",
                provider=self.provider_name,
                model=request.model,
            ) from exc

        raw_text = parsed.model_dump_json()
        usage = LLMUsage(
            input_tokens=self._compute_input_tokens(request),
            output_tokens=_estimate_tokens(raw_text),
            cache_read_tokens=self._cache_read_tokens,
            latency_ms=max(1, int(self._simulated_delay_seconds * 1000)),
        )
        return StructuredLLMResponse[T](
            provider=self.provider_name,
            model=request.model,
            parsed=parsed,
            usage=usage,
            raw_text=raw_text,
        )

    async def stream_text(self, request: LLMRequest) -> AsyncIterator[StreamChunk]:
        """Stream deterministic response chunks followed by a final usage chunk."""
        if self._simulated_delay_seconds > 0:
            await asyncio.sleep(self._simulated_delay_seconds)
        item = self._pop_next_or_default(request)
        text = json.dumps(item, sort_keys=True) if isinstance(item, dict) else item

        for idx in range(0, len(text), self._chunk_size):
            yield StreamChunk(
                delta=text[idx : idx + self._chunk_size],
                done=False,
                provider=self.provider_name,
                model=request.model,
            )

        usage = LLMUsage(
            input_tokens=self._compute_input_tokens(request),
            output_tokens=_estimate_tokens(text),
            cache_read_tokens=self._cache_read_tokens,
            latency_ms=max(1, int(self._simulated_delay_seconds * 1000)),
        )
        yield StreamChunk(
            delta="",
            done=True,
            provider=self.provider_name,
            model=request.model,
            usage=usage,
        )
