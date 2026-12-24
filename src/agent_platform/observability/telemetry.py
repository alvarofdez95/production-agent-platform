"""Isolated OpenTelemetry tracer manager emitting node, LLM, and tool spans."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Literal

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Span, Status, StatusCode, Tracer


class TelemetryManager:
    """Instance-scoped OpenTelemetry TracerProvider without dirty global state."""

    def __init__(
        self,
        *,
        service_name: str = "production-agent-platform",
        exporter_mode: Literal["none", "console", "otlp", "memory"] = "none",
    ) -> None:
        self._exporter_mode = exporter_mode
        resource = Resource.create({"service.name": service_name})
        self._provider = TracerProvider(resource=resource)
        self._memory_exporter: InMemorySpanExporter | None = None

        if exporter_mode == "memory":
            self._memory_exporter = InMemorySpanExporter()
            self._provider.add_span_processor(SimpleSpanProcessor(self._memory_exporter))
        elif exporter_mode == "console":
            self._provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))

        self._tracer: Tracer = self._provider.get_tracer("agent_platform.runtime")

    @property
    def exporter_mode(self) -> str:
        return self._exporter_mode

    @property
    def memory_exporter(self) -> InMemorySpanExporter | None:
        return self._memory_exporter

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
