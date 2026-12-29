"""Isolated per-instance Prometheus CollectorRegistry and platform runtime metrics."""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


class PlatformMetrics:
    """Holds all platform Prometheus counters, histograms, and gauges on an isolated registry."""

    def __init__(self) -> None:
        self._registry = CollectorRegistry(auto_describe=True)
        self.agent_runs_total = Counter(
            "agent_runs_total",
            "Total agent runs grouped by agent and terminal status.",
            ["agent_id", "status"],
            registry=self._registry,
        )
        self.agent_run_duration_seconds = Histogram(
            "agent_run_duration_seconds",
            "End-to-end agent run duration in seconds.",
            ["agent_id", "status"],
            registry=self._registry,
        )
        self.llm_tokens_total = Counter(
            "llm_tokens_total",
            "Total LLM tokens consumed by provider, model, and token type.",
            ["provider", "model", "token_type"],
            registry=self._registry,
        )
        self.llm_cost_micro_usd_total = Counter(
            "llm_cost_micro_usd_total",
            "Total LLM spend in integer micro-USD by provider, model, and agent.",
            ["provider", "model", "agent_id"],
            registry=self._registry,
        )
        self.llm_failover_total = Counter(
            "llm_failover_total",
            "Total multi-model failover transitions from primary to fallback model.",
            ["primary_model", "fallback_model"],
            registry=self._registry,
        )
        self.security_blocks_total = Counter(
            "security_blocks_total",
            "Total security policy blocks by control and reason.",
            ["control", "reason"],
            registry=self._registry,
        )
        self.hitl_pending_gauge = Gauge(
            "hitl_pending_gauge",
            "Current number of pending HITL approvals per tenant.",
            ["tenant_id"],
            registry=self._registry,
        )
        self.http_requests_total = Counter(
            "http_requests_total",
            "Total HTTP requests handled by method, route, and status code.",
            ["method", "route", "status_code"],
            registry=self._registry,
        )
        self.http_request_duration_seconds = Histogram(
            "http_request_duration_seconds",
            "HTTP request processing duration in seconds.",
            ["method", "route"],
            registry=self._registry,
        )
        self.rate_limit_blocks_total = Counter(
            "rate_limit_blocks_total",
            "Total rate-limit HTTP 429 rejections per tenant.",
            ["tenant_id"],
            registry=self._registry,
        )
        self.llm_circuit_breaker_state = Gauge(
            "llm_circuit_breaker_state",
            "LLM provider circuit breaker state (0=closed, 1=half_open, 2=open).",
            ["provider"],
            registry=self._registry,
        )

    @property
    def registry(self) -> CollectorRegistry:
        return self._registry

    def record_run(self, *, agent_id: str, status: str, duration_seconds: float) -> None:
        self.agent_runs_total.labels(agent_id=agent_id, status=status).inc()
        self.agent_run_duration_seconds.labels(agent_id=agent_id, status=status).observe(
            max(0.0, duration_seconds)
        )

    def record_llm_usage(
        self,
        *,
        provider: str,
        model: str,
        agent_id: str,
        input_tokens: int,
        output_tokens: int,
        cached_tokens: int,
        cost_micro_usd: int,
        was_fallback: bool = False,
        primary_model: str | None = None,
    ) -> None:
        if input_tokens > 0:
            self.llm_tokens_total.labels(provider=provider, model=model, token_type="input").inc(
                input_tokens
            )
        if output_tokens > 0:
            self.llm_tokens_total.labels(provider=provider, model=model, token_type="output").inc(
                output_tokens
            )
        if cached_tokens > 0:
            self.llm_tokens_total.labels(provider=provider, model=model, token_type="cached").inc(
                cached_tokens
            )
        if cost_micro_usd > 0:
            self.llm_cost_micro_usd_total.labels(
                provider=provider, model=model, agent_id=agent_id
            ).inc(cost_micro_usd)
        if was_fallback and primary_model:
            self.llm_failover_total.labels(primary_model=primary_model, fallback_model=model).inc()

    def record_security_block(self, *, control: str, reason: str) -> None:
        self.security_blocks_total.labels(control=control, reason=reason).inc()

    def set_hitl_pending(self, *, tenant_id: str, pending_count: int) -> None:
        self.hitl_pending_gauge.labels(tenant_id=tenant_id).set(max(0, pending_count))

    def record_http_request(
        self,
        *,
        method: str,
        route: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        self.http_requests_total.labels(
            method=method.upper(),
            route=route,
            status_code=str(status_code),
        ).inc()
        self.http_request_duration_seconds.labels(
            method=method.upper(),
            route=route,
        ).observe(max(0.0, duration_seconds))

    def record_rate_limit_block(self, *, tenant_id: str = "unknown") -> None:
        self.rate_limit_blocks_total.labels(tenant_id=tenant_id).inc()

    def sync_circuit_breakers(self, snapshot: dict[str, str]) -> None:
        state_map = {"closed": 0, "half_open": 1, "open": 2}
        for provider, state in snapshot.items():
            self.llm_circuit_breaker_state.labels(provider=provider).set(
                state_map.get(state.lower(), 0)
            )

    def render_prometheus_text(self) -> tuple[bytes, str]:
        """Render the isolated registry into Prometheus exposition format."""
        return generate_latest(self._registry), CONTENT_TYPE_LATEST
