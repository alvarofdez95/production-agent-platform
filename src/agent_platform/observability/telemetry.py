"""Isolated OpenTelemetry tracer manager with lightweight fail-open OTLP/HTTP JSON exporter."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any, Literal

import httpx
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Span, Status, StatusCode, Tracer


def current_trace_id() -> str | None:
    """Return the active 32-hex OpenTelemetry trace ID, or None if no valid span is active."""
    span = otel_trace.get_current_span()
    ctx = span.get_span_context()
    if ctx is None or not ctx.is_valid:
        return None
    return f"{ctx.trace_id:032x}"


def _encode_otlp_attr_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def _encode_otlp_attributes(attrs: Any) -> list[dict[str, Any]]:
    if not attrs:
        return []
    return [{"key": str(k), "value": _encode_otlp_attr_value(v)} for k, v in attrs.items()]


def _normalize_otlp_traces_url(endpoint: str) -> str:
    cleaned = endpoint.strip().rstrip("/")
    if cleaned.endswith("/v1/traces"):
        return cleaned
    return f"{cleaned}/v1/traces"


class OTLPHttpSpanExporter(SpanExporter):
    """Lightweight OTLP/HTTP JSON span exporter with strict timeout and fail-open behavior."""

    def __init__(
        self,
        *,
        endpoint: str,
        timeout_seconds: float = 2.0,
        headers: dict[str, str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._endpoint = _normalize_otlp_traces_url(endpoint)
        self._headers = {"Content-Type": "application/json", **(headers or {})}
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout_seconds)
        self._exported_spans = 0
        self._failed_exports = 0

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def exported_spans(self) -> int:
        return self._exported_spans

    @property
    def failed_exports(self) -> int:
        return self._failed_exports

    @staticmethod
    def _serialize_spans(spans: Sequence[ReadableSpan]) -> dict[str, Any]:
        resource_attrs: list[dict[str, Any]] = []
        encoded_spans: list[dict[str, Any]] = []

        for span in spans:
            if not resource_attrs and span.resource is not None:
                resource_attrs = _encode_otlp_attributes(span.resource.attributes)
            ctx = span.get_span_context()
            trace_id = f"{ctx.trace_id:032x}" if ctx is not None else "0" * 32
            span_id = f"{ctx.span_id:016x}" if ctx is not None else "0" * 16
            span_payload: dict[str, Any] = {
                "traceId": trace_id,
                "spanId": span_id,
                "name": span.name,
                "kind": int(span.kind.value) if span.kind is not None else 1,
                "startTimeUnixNano": str(span.start_time or 0),
                "endTimeUnixNano": str(span.end_time or 0),
                "attributes": _encode_otlp_attributes(span.attributes),
                "status": {
                    "code": int(span.status.status_code.value),
                    "message": span.status.description or "",
                },
            }
            if span.parent is not None and span.parent.is_valid:
                span_payload["parentSpanId"] = f"{span.parent.span_id:016x}"
            encoded_spans.append(span_payload)

        return {
            "resourceSpans": [
                {
                    "resource": {"attributes": resource_attrs},
                    "scopeSpans": [
                        {
                            "scope": {"name": "agent_platform.runtime"},
                            "spans": encoded_spans,
                        }
                    ],
                }
            ]
        }

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        """Export finished spans to OTLP/HTTP endpoint, failing open on any transport error."""
        if not spans:
            return SpanExportResult.SUCCESS
        payload = self._serialize_spans(spans)
        try:
            response = self._client.post(self._endpoint, json=payload, headers=self._headers)
            if 200 <= response.status_code < 300:
                self._exported_spans += len(spans)
                return SpanExportResult.SUCCESS
            self._failed_exports += 1
            return SpanExportResult.FAILURE
        except Exception:
            self._failed_exports += 1
            return SpanExportResult.FAILURE

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True

    def shutdown(self) -> None:
        if self._owns_client:
            self._client.close()


class TelemetryManager:
    """Instance-scoped OpenTelemetry TracerProvider without dirty global state."""

    def __init__(
        self,
        *,
        service_name: str = "production-agent-platform",
        exporter_mode: Literal["none", "console", "otlp", "memory"] = "none",
        otlp_endpoint: str | None = None,
        otlp_client: httpx.Client | None = None,
        otlp_timeout_seconds: float = 2.0,
    ) -> None:
        self._exporter_mode = exporter_mode
        resource = Resource.create({"service.name": service_name})
        self._provider = TracerProvider(resource=resource)
        self._memory_exporter: InMemorySpanExporter | None = None
        self._otlp_exporter: OTLPHttpSpanExporter | None = None

        if exporter_mode == "memory":
            self._memory_exporter = InMemorySpanExporter()
            self._provider.add_span_processor(SimpleSpanProcessor(self._memory_exporter))
        elif exporter_mode == "console":
            self._provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
        elif exporter_mode == "otlp" and otlp_endpoint and otlp_endpoint.strip():
            self._otlp_exporter = OTLPHttpSpanExporter(
                endpoint=otlp_endpoint,
                timeout_seconds=otlp_timeout_seconds,
                client=otlp_client,
            )
            self._provider.add_span_processor(SimpleSpanProcessor(self._otlp_exporter))

        self._tracer: Tracer = self._provider.get_tracer("agent_platform.runtime")

    @property
    def exporter_mode(self) -> str:
        return self._exporter_mode

    @property
    def memory_exporter(self) -> InMemorySpanExporter | None:
        return self._memory_exporter

    @property
    def otlp_exporter(self) -> OTLPHttpSpanExporter | None:
        return self._otlp_exporter

    def finished_spans(self) -> tuple[ReadableSpan, ...]:
        """Return captured spans when configured with `exporter_mode='memory'`."""
        if self._memory_exporter is None:
            return ()
        return tuple(self._memory_exporter.get_finished_spans())

    def clear_spans(self) -> None:
        """Clear captured in-memory spans."""
        if self._memory_exporter is not None:
            self._memory_exporter.clear()

    @contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: dict[str, str | int | float | bool] | None = None,
    ) -> Iterator[Span]:
        """Open a structured OpenTelemetry span and mark error status on exception."""
        with self._tracer.start_as_current_span(name) as current_span:
            if attributes:
                for key, val in attributes.items():
                    current_span.set_attribute(key, val)
            try:
                yield current_span
            except Exception as exc:
                current_span.set_status(Status(StatusCode.ERROR, str(exc)))
                current_span.record_exception(exc)
                raise

    def shutdown(self) -> None:
        """Flush and shutdown the TracerProvider."""
        self._provider.shutdown()
