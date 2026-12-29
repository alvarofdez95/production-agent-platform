"""FastAPI production control plane with lifespan, CSP headers, SSE streaming, and `/console`."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import timedelta
from importlib.resources import files
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse

from agent_platform import __version__
from agent_platform.api.schemas import (
    AgentActionRequest,
    AgentMessageRequest,
    APIKeyPublicView,
    ApprovalDecisionRequest,
    ApprovalPublicView,
    BudgetUpdateRequest,
    CreateAPIKeyRequest,
    ErrorDetail,
    ErrorResponse,
    GDPRErasureRequest,
    HealthResponse,
    IssuedAPIKeyResponse,
    IssuedTokenResponse,
    KBDocumentIngestRequest,
    KBSearchRequest,
    MCPToolCallRequest,
    ReadinessResponse,
    RotateAPIKeyRequest,
    RotatedAPIKeyResponse,
    RunCreateRequest,
    SQLQueryRequest,
    TokenExchangeRequest,
)
from agent_platform.auth import (
    ROLE_DEFAULT_SCOPES,
    ROLE_LEVELS,
    Authenticator,
    AuthError,
    InMemorySlidingWindowRateLimiter,
    Principal,
    RateLimitDecision,
    RateLimiter,
    RateLimitExceededError,
    RedisSlidingWindowRateLimiter,
    Role,
    create_redis_rate_limiter,
    extract_idempotency_key,
    generate_api_key,
    issue_jwt,
    require_principal,
    require_role,
    utc_now,
)
from agent_platform.config import PlatformSettings, get_settings
from agent_platform.cost import (
    BudgetError,
    CostController,
    RunBudgetExceededError,
    load_default_pricing_catalog,
)
from agent_platform.llm import (
    LLMProviderError,
    ModelGateway,
    build_default_gateway,
)
from agent_platform.observability import (
    AuditLogger,
    PlatformMetrics,
    TelemetryManager,
    bind_log_context,
    current_trace_id,
    reset_log_context,
)
from agent_platform.runtime import (
    AgentCatalog,
    AgentRunResult,
    AgentRuntimeEngine,
    ApprovalNotFoundError,
    RunNotFoundError,
    RuntimeEngineError,
    load_default_agent_catalog,
    seed_demo_documents,
)
from agent_platform.security import (
    AgentActionGuard,
    AgentGovernanceError,
    AgentMessageBus,
    AgentMessageEnvelope,
    HITLSecurityError,
    MCPPolicyError,
    SQLSecurityError,
    compute_tool_schema_hash,
)
from agent_platform.storage import (
    APIKeyRepository,
    ApprovalRecord,
    ApprovalRepository,
    AuditEventRepository,
    CostLedgerRepository,
    CreditNoteRepository,
    DatabaseBackend,
    RunRepository,
    StorageAuthStore,
    TenantRepository,
    create_database_backend,
)
from agent_platform.tools import (
    ToolContext,
    ToolRegistry,
    build_default_tool_registry,
    seed_demo_business_data,
)

_MAX_REQUEST_BODY_BYTES = 1_048_576
_STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class PlatformAppContainer:
    """Single lifespan-scoped container holding all initialized platform subsystems."""

    def __init__(
        self,
        *,
        settings: PlatformSettings,
        backend: DatabaseBackend,
        owns_backend: bool,
        gateway: ModelGateway,
        cost_controller: CostController,
        tools: ToolRegistry,
        catalog: AgentCatalog,
        audit_logger: AuditLogger,
        telemetry: TelemetryManager,
        metrics: PlatformMetrics,
        rate_limiter: RateLimiter,
        authenticator: Authenticator,
        engine: AgentRuntimeEngine,
        agent_bus: AgentMessageBus,
        action_guard: AgentActionGuard,
    ) -> None:
        self.settings = settings
        self.backend = backend
        self.owns_backend = owns_backend
        self.gateway = gateway
        self.cost_controller = cost_controller
        self.tools = tools
        self.catalog = catalog
        self.audit_logger = audit_logger
        self.telemetry = telemetry
        self.metrics = metrics
        self.rate_limiter = rate_limiter
        self.authenticator = authenticator
        self.engine = engine
        self.agent_bus = agent_bus
        self.action_guard = action_guard
        self.tenants = TenantRepository(backend)
        self.api_keys = APIKeyRepository(backend)
        self.runs = RunRepository(backend)
        self.approvals = ApprovalRepository(backend)
        self.ledger = CostLedgerRepository(backend)
        self.credit_notes = CreditNoteRepository(backend)


def _error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    run_id: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(error=ErrorDetail(code=code, message=message, run_id=run_id))
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        headers=headers,
    )


def _read_static_asset(filename: str) -> str:
    return files("agent_platform").joinpath("api", "static", filename).read_text(encoding="utf-8")


def _approval_to_public(record: ApprovalRecord) -> ApprovalPublicView:
    return ApprovalPublicView(
        approval_id=record.approval_id,
        run_id=record.run_id,
        tenant_id=record.tenant_id,
        tool_name=record.tool_name,
        arguments=json.loads(record.canonical_args_json),
        args_sha256=record.args_sha256,
        status=record.status,
        requested_by=record.requested_by,
        decided_by=record.decided_by,
        decision_reason=record.decision_reason,
        created_at=record.created_at,
        expires_at=record.expires_at,
        decided_at=record.decided_at,
    )


def _get_container(request: Request) -> PlatformAppContainer:
    container = getattr(request.app.state, "container", None)
    if not isinstance(container, PlatformAppContainer):
        raise RuntimeError("PlatformAppContainer is not initialized on FastAPI application state")
    return container


def create_app(
    settings: PlatformSettings | None = None,
    *,
    backend: DatabaseBackend | None = None,
    gateway: ModelGateway | None = None,
    rate_limiter: RateLimiter | None = None,
    seed_demo_data: bool = False,
) -> FastAPI:
    """Create a hardened FastAPI control-plane application with clean lifespan management."""
    effective_settings = settings or get_settings()

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        owns_backend = backend is None
        active_backend: DatabaseBackend = backend or create_database_backend(effective_settings)
        if active_backend.dialect == "postgres":
            with active_backend.platform_session() as init_check_session:
                tbl_row = init_check_session.fetchone("SELECT to_regclass('public.tenants') AS tbl")
            if tbl_row is None or tbl_row.get("tbl") is None:
                active_backend.initialize()
        else:
            active_backend.initialize()
        if seed_demo_data:
            seed_demo_business_data(active_backend)

        pricing = load_default_pricing_catalog()
        tenants_repo = TenantRepository(active_backend)
        ledger_repo = CostLedgerRepository(active_backend)
        cost_controller = CostController(
            tenants=tenants_repo,
            ledger=ledger_repo,
            pricing=pricing,
            default_daily_budget_micro_usd=effective_settings.default_daily_budget_micro_usd,
            default_monthly_budget_micro_usd=effective_settings.default_monthly_budget_micro_usd,
            default_max_run_cost_micro_usd=effective_settings.default_max_run_cost_micro_usd,
        )
        active_gateway = gateway or build_default_gateway(
            settings=effective_settings,
            cost_controller=cost_controller,
        )
        tools = build_default_tool_registry(
            backend=active_backend,
            settings=effective_settings,
            gateway=active_gateway,
        )
        if seed_demo_data:
            seed_demo_documents(tools.retriever)

        catalog = load_default_agent_catalog()
        audit_logger = AuditLogger(
            AuditEventRepository(active_backend),
            enabled=effective_settings.audit_logging_enabled,
        )
        telemetry = TelemetryManager(
            service_name=effective_settings.service_name,
            exporter_mode=effective_settings.otel_exporter,
            otlp_endpoint=effective_settings.otel_otlp_endpoint,
        )
        metrics = PlatformMetrics()
        owns_limiter = rate_limiter is None
        if rate_limiter is not None:
            active_limiter: RateLimiter = rate_limiter
        elif (
            effective_settings.redis_url is not None
            and effective_settings.redis_url.get_secret_value().strip()
        ):
            active_limiter = create_redis_rate_limiter(
                effective_settings.redis_url.get_secret_value().strip()
            )
        else:
            active_limiter = InMemorySlidingWindowRateLimiter()
        authenticator = Authenticator(
            settings=effective_settings,
            store=StorageAuthStore(active_backend),
            rate_limiter=active_limiter,
        )
        engine = AgentRuntimeEngine(
            settings=effective_settings,
            backend=active_backend,
            catalog=catalog,
            tools=tools,
            gateway=active_gateway,
            cost_controller=cost_controller,
            audit_logger=audit_logger,
            telemetry=telemetry,
            metrics=metrics,
        )

        agent_bus = AgentMessageBus(
            secret=effective_settings.hitl_hmac_secret.get_secret_value(),
        )
        action_guard = AgentActionGuard()

        container = PlatformAppContainer(
            settings=effective_settings,
            backend=active_backend,
            owns_backend=owns_backend,
            gateway=active_gateway,
            cost_controller=cost_controller,
            tools=tools,
            catalog=catalog,
            audit_logger=audit_logger,
            telemetry=telemetry,
            metrics=metrics,
            rate_limiter=active_limiter,
            authenticator=authenticator,
            engine=engine,
            agent_bus=agent_bus,
            action_guard=action_guard,
        )
        app.state.container = container
        app.state.authenticator = authenticator
        try:
            yield
        finally:
            telemetry.shutdown()
            if owns_limiter and isinstance(active_limiter, RedisSlidingWindowRateLimiter):
                await active_limiter.close()
            if owns_backend:
                active_backend.close()

    app = FastAPI(
        title="Production Agent Platform",
        version=__version__,
        lifespan=_lifespan,
        docs_url="/docs" if effective_settings.environment == "local" else None,
        redoc_url=None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(effective_settings.cors_allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-API-Key",
            "Idempotency-Key",
            "X-Request-ID",
        ],
        expose_headers=[
            "X-Request-ID",
            "X-Trace-ID",
            "Retry-After",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
        ],
    )

    @app.middleware("http")
    async def _security_headers_and_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        started = time.perf_counter()
        request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:16]}"
        container = getattr(request.app.state, "container", None)
        content_length = request.headers.get("content-length")
        too_large = (
            content_length is not None
            and content_length.isdigit()
            and int(content_length) > _MAX_REQUEST_BODY_BYTES
        )
        if not too_large and request.method in {"POST", "PUT", "PATCH"} and content_length is None:
            body_bytes = await request.body()
            too_large = len(body_bytes) > _MAX_REQUEST_BODY_BYTES

        trace_id = uuid.uuid4().hex
        log_tokens = bind_log_context(request_id=request_id, trace_id=trace_id)
        try:
            if too_large:
                response: Response = _error_response(
                    status_code=413,
                    code="payload_too_large",
                    message=f"Request payload exceeds {_MAX_REQUEST_BODY_BYTES} bytes limit",
                )
            elif isinstance(container, PlatformAppContainer):
                with container.telemetry.span(
                    "http.request",
                    attributes={
                        "http.method": request.method,
                        "http.path": request.url.path,
                        "request.id": request_id,
                    },
                ) as http_span:
                    active_trace_id = current_trace_id()
                    if active_trace_id:
                        trace_id = active_trace_id
                        extra_tokens = bind_log_context(trace_id=trace_id)
                        log_tokens.update(extra_tokens)
                    response = await call_next(request)
                    http_span.set_attribute("http.status_code", response.status_code)
            else:
                response = await call_next(request)
        finally:
            reset_log_context(log_tokens)

        if isinstance(container, PlatformAppContainer):
            matched_route = request.scope.get("route")
            route_path = (
                str(getattr(matched_route, "path", "unmatched"))
                if matched_route is not None
                else "unmatched"
            )
            container.metrics.record_http_request(
                method=request.method,
                route=route_path,
                status_code=response.status_code,
                duration_seconds=time.perf_counter() - started,
            )

        rate_decision = getattr(request.state, "rate_limit_decision", None)
        if isinstance(rate_decision, RateLimitDecision):
            response.headers["X-RateLimit-Limit"] = str(rate_decision.limit)
            response.headers["X-RateLimit-Remaining"] = str(rate_decision.remaining)
            response.headers["X-RateLimit-Reset"] = str(rate_decision.reset_after_seconds)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Trace-ID"] = trace_id
        response.headers["Content-Security-Policy"] = _STRICT_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    # Uniform exception handlers -> {error: {code, message, run_id}}
    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        if isinstance(exc, RateLimitExceededError):
            container = getattr(request.app.state, "container", None)
            if isinstance(container, PlatformAppContainer):
                container.metrics.record_rate_limit_block(tenant_id="rate_limited")
        headers = (
            {"Retry-After": str(exc.retry_after_seconds)}
            if isinstance(exc, RateLimitExceededError)
            else None
        )
        return _error_response(
            status_code=exc.status_code,
            code=exc.error_code,
            message=exc.message,
            headers=headers,
        )

    @app.exception_handler(BudgetError)
    async def _handle_budget_error(_request: Request, exc: BudgetError) -> JSONResponse:
        run_id = exc.run_id if isinstance(exc, RunBudgetExceededError) else None
        return _error_response(
            status_code=exc.status_code,
            code=exc.error_code,
            message=exc.message,
            run_id=run_id,
        )

    @app.exception_handler(RuntimeEngineError)
    async def _handle_runtime_error(_request: Request, exc: RuntimeEngineError) -> JSONResponse:
        return _error_response(
            status_code=exc.status_code,
            code=exc.error_code,
            message=exc.message,
        )

    @app.exception_handler(SQLSecurityError)
    async def _handle_sql_security(request: Request, exc: SQLSecurityError) -> JSONResponse:
        container = getattr(request.app.state, "container", None)
        if isinstance(container, PlatformAppContainer):
            container.metrics.record_security_block(control="sql_guard", reason=exc.error_code)
        return _error_response(status_code=403, code=exc.error_code, message=exc.message)

    @app.exception_handler(MCPPolicyError)
    async def _handle_mcp_policy(request: Request, exc: MCPPolicyError) -> JSONResponse:
        container = getattr(request.app.state, "container", None)
        if isinstance(container, PlatformAppContainer):
            container.metrics.record_security_block(control="mcp_policy", reason=exc.error_code)
        return _error_response(status_code=403, code=exc.error_code, message=exc.message)

    @app.exception_handler(HITLSecurityError)
    async def _handle_hitl_security(request: Request, exc: HITLSecurityError) -> JSONResponse:
        container = getattr(request.app.state, "container", None)
        if isinstance(container, PlatformAppContainer):
            container.metrics.record_security_block(control="hitl", reason=exc.error_code)
        return _error_response(status_code=403, code=exc.error_code, message=exc.message)

    @app.exception_handler(AgentGovernanceError)
    async def _handle_agent_governance(request: Request, exc: AgentGovernanceError) -> JSONResponse:
        container = getattr(request.app.state, "container", None)
        if isinstance(container, PlatformAppContainer):
            container.metrics.record_security_block(
                control="agent_governance", reason=exc.error_code
            )
        return _error_response(status_code=403, code=exc.error_code, message=exc.message)

    @app.exception_handler(LLMProviderError)
    async def _handle_llm_error(_request: Request, exc: LLMProviderError) -> JSONResponse:
        status = exc.status_code if exc.status_code in {502, 503, 504} else 502
        return _error_response(status_code=status, code=exc.error_code, message=exc.message)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        summary = "; ".join(
            f"{'.'.join(str(part) for part in err.get('loc', ()))}: {err.get('msg', '')}"
            for err in exc.errors()[:5]
        )
        return _error_response(
            status_code=422,
            code="validation_error",
            message=summary or "Invalid request payload",
        )

    @app.exception_handler(ValueError)
    async def _handle_value_error(_request: Request, exc: ValueError) -> JSONResponse:
        return _error_response(status_code=400, code="bad_request", message=str(exc))

    # ------------------------------------------------------------------
    # System, metrics, and zero-build web console
    # ------------------------------------------------------------------
    @app.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        return HealthResponse(status="ok", version=__version__)

    @app.get("/ready", response_model=ReadinessResponse, tags=["system"])
    async def ready(
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> Response:
        db_ok = container.backend.ping()
        redis_ok: bool | None = None
        if isinstance(container.rate_limiter, RedisSlidingWindowRateLimiter):
            redis_ok = await container.rate_limiter.ping()
        all_ok = db_ok and (redis_ok is not False)
        payload = ReadinessResponse(
            status="ready" if all_ok else "degraded",
            database_ok=db_ok,
            redis_ok=redis_ok,
            providers=list(container.gateway.registered_providers()),
            circuit_breakers=container.gateway.circuit_snapshot(),
        )
        return JSONResponse(
            status_code=200 if all_ok else 503,
            content=payload.model_dump(),
        )

    @app.get("/metrics", tags=["system"])
    async def metrics_endpoint(
        request: Request,
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> Response:
        required_secret = container.settings.metrics_auth_token
        if required_secret is not None and required_secret.get_secret_value().strip():
            expected = required_secret.get_secret_value().strip()
            provided = (request.headers.get("X-Metrics-Token") or "").strip()
            if not provided:
                auth_header = (request.headers.get("Authorization") or "").strip()
                scheme, _, val = auth_header.partition(" ")
                if scheme.lower() == "bearer":
                    provided = val.strip()
            if not provided or not hmac.compare_digest(provided, expected):
                return _error_response(
                    status_code=401,
                    code="metrics_unauthorized",
                    message="Valid metrics token required",
                )
        container.metrics.sync_circuit_breakers(container.gateway.circuit_snapshot())
        body, content_type = container.metrics.render_prometheus_text()
        return Response(content=body, media_type=content_type)

    @app.get("/console", response_class=HTMLResponse, tags=["console"])
    async def console_index() -> HTMLResponse:
        return HTMLResponse(content=_read_static_asset("index.html"))

    @app.get("/console/styles.css", tags=["console"])
    async def console_css() -> Response:
        return Response(content=_read_static_asset("styles.css"), media_type="text/css")

    @app.get("/console/app.js", tags=["console"])
    async def console_js() -> PlainTextResponse:
        return PlainTextResponse(
            content=_read_static_asset("app.js"),
            media_type="application/javascript",
        )

    # ------------------------------------------------------------------
    # Identity and tenant administration
    # ------------------------------------------------------------------
    @app.get("/v1/me", tags=["auth"])
    async def get_me(
        principal: Annotated[Principal, Depends(require_principal)],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        daily = container.cost_controller.get_usage_summary(principal.tenant_id, period="day")
        monthly = container.cost_controller.get_usage_summary(principal.tenant_id, period="month")
        quota = container.tenants.get_quota(principal.tenant_id)
        return {
            "tenant_id": principal.tenant_id,
            "subject_id": principal.subject_id,
            "role": principal.role.value,
            "scopes": sorted(principal.scopes),
            "auth_method": principal.auth_method,
            "budget_tier": principal.budget_tier,
            "quota": quota.model_dump(mode="json") if quota is not None else None,
            "usage": {
                "day_cost_micro_usd": daily.total_cost_micro_usd,
                "day_cost_usd": daily.total_cost_usd,
                "month_cost_micro_usd": monthly.total_cost_micro_usd,
                "month_cost_usd": monthly.total_cost_usd,
            },
        }

    @app.post("/v1/auth/token", response_model=IssuedTokenResponse, tags=["auth"])
    async def exchange_api_key_for_token(
        body: TokenExchangeRequest,
        principal: Annotated[Principal, Depends(require_principal)],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> IssuedTokenResponse:
        """Exchange a verified API key for a short-lived HS256 JWT (attenuation only)."""
        if principal.auth_method != "api_key":
            raise AuthError(
                status_code=403,
                error_code="api_key_required",
                message="Only API key credentials may be exchanged for short-lived JWTs",
            )
        target_role = body.role or principal.role
        if ROLE_LEVELS[target_role] > ROLE_LEVELS[principal.role]:
            raise AuthError(
                status_code=403,
                error_code="privilege_escalation_denied",
                message=(
                    f"Cannot escalate JWT role from '{principal.role.value}' "
                    f"to '{target_role.value}'"
                ),
            )
        max_ttl = container.settings.auth_jwt_ttl_seconds
        effective_ttl = min(body.ttl_seconds or max_ttl, max_ttl)
        now = utc_now()
        target_scopes = ROLE_DEFAULT_SCOPES[target_role]
        token = issue_jwt(
            subject_id=principal.subject_id,
            tenant_id=principal.tenant_id,
            role=target_role,
            secret=container.settings.auth_jwt_secret.get_secret_value(),
            issuer=container.settings.auth_jwt_issuer,
            audience=container.settings.auth_jwt_audience,
            ttl_seconds=effective_ttl,
            scopes=target_scopes,
            budget_tier=principal.budget_tier,
            now=now,
        )
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="auth.token_exchanged",
            actor_id=principal.subject_id,
            payload={
                "source_role": principal.role.value,
                "issued_role": target_role.value,
                "ttl_seconds": effective_ttl,
            },
        )
        return IssuedTokenResponse(
            access_token=token,
            expires_in=effective_ttl,
            expires_at=now + timedelta(seconds=effective_ttl),
            tenant_id=principal.tenant_id,
            subject_id=principal.subject_id,
            role=target_role,
            scopes=sorted(target_scopes),
        )

    @app.post("/v1/admin/api-keys", response_model=IssuedAPIKeyResponse, tags=["admin"])
    async def create_api_key(
        body: CreateAPIKeyRequest,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> IssuedAPIKeyResponse:
        if body.role == Role.PLATFORM_ADMIN and principal.role != Role.PLATFORM_ADMIN:
            raise AuthError(
                status_code=403,
                error_code="insufficient_role",
                message="Only platform_admin can issue platform_admin API keys",
            )
        expires_at = (
            utc_now() + timedelta(days=body.expires_in_days)
            if body.expires_in_days is not None
            else None
        )
        issued = generate_api_key(
            tenant_id=principal.tenant_id,
            name=body.name,
            role=body.role,
            pepper=container.settings.auth_api_key_pepper.get_secret_value(),
            mode=body.mode,
            expires_at=expires_at,
        )
        container.api_keys.store_key(issued.record)
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="api_key.created",
            actor_id=principal.subject_id,
            payload={"key_id": issued.record.key_id, "role": issued.record.role.value},
        )
        return IssuedAPIKeyResponse(
            key=APIKeyPublicView(
                key_id=issued.record.key_id,
                tenant_id=issued.record.tenant_id,
                name=issued.record.name,
                role=issued.record.role,
                prefix=issued.record.prefix,
                created_at=issued.record.created_at,
                expires_at=issued.record.expires_at,
                revoked_at=issued.record.revoked_at,
                last_used_at=issued.record.last_used_at,
            ),
            api_key=issued.plaintext_key,
        )

    @app.get("/v1/admin/api-keys", tags=["admin"])
    async def list_api_keys(
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        records = container.api_keys.list_keys(principal.tenant_id)
        return {
            "tenant_id": principal.tenant_id,
            "keys": [
                APIKeyPublicView(
                    key_id=rec.key_id,
                    tenant_id=rec.tenant_id,
                    name=rec.name,
                    role=rec.role,
                    prefix=rec.prefix,
                    created_at=rec.created_at,
                    expires_at=rec.expires_at,
                    revoked_at=rec.revoked_at,
                    last_used_at=rec.last_used_at,
                ).model_dump(mode="json")
                for rec in records
            ],
        }

    @app.delete("/v1/admin/api-keys/{key_id}", tags=["admin"])
    async def revoke_api_key(
        key_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        revoked = container.api_keys.revoke_key(principal.tenant_id, key_id)
        if not revoked:
            raise RuntimeEngineError(
                f"API key '{key_id}' not found or already revoked",
                status_code=404,
                error_code="api_key_not_found",
            )
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="api_key.revoked",
            actor_id=principal.subject_id,
            payload={"key_id": key_id},
        )
        return {"status": "revoked", "key_id": key_id, "tenant_id": principal.tenant_id}

    @app.post(
        "/v1/admin/api-keys/{key_id}/rotate",
        response_model=RotatedAPIKeyResponse,
        tags=["admin"],
    )
    async def rotate_api_key(
        key_id: str,
        body: RotateAPIKeyRequest,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> RotatedAPIKeyResponse:
        """Atomically revoke an existing tenant API key and issue a replacement key."""
        existing = next(
            (
                rec
                for rec in container.api_keys.list_keys(principal.tenant_id)
                if rec.key_id == key_id
            ),
            None,
        )
        if existing is None or existing.revoked_at is not None:
            raise RuntimeEngineError(
                f"Active API key '{key_id}' not found",
                status_code=404,
                error_code="api_key_not_found",
            )
        if existing.role == Role.PLATFORM_ADMIN and principal.role != Role.PLATFORM_ADMIN:
            raise AuthError(
                status_code=403,
                error_code="insufficient_role",
                message="Only platform_admin can rotate platform_admin API keys",
            )

        revoked = container.api_keys.revoke_key(principal.tenant_id, key_id)
        if not revoked:
            raise RuntimeEngineError(
                f"Active API key '{key_id}' was concurrently revoked",
                status_code=409,
                error_code="api_key_already_revoked",
            )

        mode: Literal["live", "test"] = (
            "test" if existing.prefix.startswith("pap_test_") else "live"
        )
        expires_at = (
            utc_now() + timedelta(days=body.expires_in_days)
            if body.expires_in_days is not None
            else existing.expires_at
        )
        replacement = generate_api_key(
            tenant_id=principal.tenant_id,
            name=body.name or existing.name,
            role=existing.role,
            pepper=container.settings.auth_api_key_pepper.get_secret_value(),
            mode=mode,
            expires_at=expires_at,
        )
        container.api_keys.store_key(replacement.record)
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="api_key.rotated",
            actor_id=principal.subject_id,
            payload={
                "revoked_key_id": key_id,
                "new_key_id": replacement.record.key_id,
                "role": replacement.record.role.value,
            },
        )
        return RotatedAPIKeyResponse(
            revoked_key_id=key_id,
            key=APIKeyPublicView(
                key_id=replacement.record.key_id,
                tenant_id=replacement.record.tenant_id,
                name=replacement.record.name,
                role=replacement.record.role,
                prefix=replacement.record.prefix,
                created_at=replacement.record.created_at,
                expires_at=replacement.record.expires_at,
                revoked_at=replacement.record.revoked_at,
                last_used_at=replacement.record.last_used_at,
            ),
            api_key=replacement.plaintext_key,
        )

    @app.get("/v1/admin/config", tags=["admin"])
    async def admin_config(
        _principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        return container.settings.public_summary()

    @app.get("/v1/admin/audit/verify", tags=["admin"])
    async def verify_tenant_audit_chain(
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        """Verify cryptographic SHA-256 continuity of the caller tenant's full audit trail."""
        result = container.audit_logger.verify_chain(principal.tenant_id)
        return {
            **result.model_dump(mode="json"),
            "verified_at": utc_now().isoformat(),
        }

    # ------------------------------------------------------------------
    # Agents catalog and runs (sync + SSE streaming + audit trail)
    # ------------------------------------------------------------------
    @app.get("/v1/agents", tags=["agents"])
    async def list_agents(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        quota = container.tenants.get_quota(principal.tenant_id)
        allowed_models = (
            list(quota.allowed_models)
            if quota is not None
            else [container.settings.llm_default_model]
        )
        return {
            "tenant_id": principal.tenant_id,
            "allowed_models": allowed_models,
            "agents": [spec.model_dump(mode="json") for spec in container.catalog.list_specs()],
        }

    @app.post("/v1/runs", response_model=AgentRunResult, tags=["runs"])
    async def create_run(
        body: RunCreateRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        idempotency_key: Annotated[str | None, Depends(extract_idempotency_key)] = None,
    ) -> AgentRunResult:
        return await container.engine.run_agent(
            principal,
            agent_id=body.agent_id,
            prompt=body.prompt,
            model_override=body.model,
            max_cost_usd=body.max_cost_usd,
            idempotency_key=idempotency_key,
            lang=body.lang,
        )

    @app.post("/v1/runs/stream", tags=["runs"])
    async def stream_run(
        body: RunCreateRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        idempotency_key: Annotated[str | None, Depends(extract_idempotency_key)] = None,
    ) -> StreamingResponse:
        # Pre-flight validate agent, model allow-list, and budget BEFORE opening HTTP 200 SSE.
        container.engine.preflight_run(
            principal,
            agent_id=body.agent_id,
            model_override=body.model,
            max_cost_usd=body.max_cost_usd,
        )

        async def _event_generator() -> AsyncIterator[str]:
            async for event in container.engine.stream_run(
                principal,
                agent_id=body.agent_id,
                prompt=body.prompt,
                model_override=body.model,
                max_cost_usd=body.max_cost_usd,
                idempotency_key=idempotency_key,
                lang=body.lang,
            ):
                payload = event.model_dump_json()
                yield f"event: {event.event}\ndata: {payload}\n\n"

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/v1/runs", tags=["runs"])
    async def list_runs(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        rows = container.runs.list_runs(principal.tenant_id, limit=limit)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(rows),
            "runs": [row.model_dump(mode="json") for row in rows],
        }

    @app.get("/v1/runs/{run_id}", tags=["runs"])
    async def get_run(
        run_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        record = container.runs.get_run(principal.tenant_id, run_id)
        if record is None:
            raise RunNotFoundError(run_id)
        parsed_response = json.loads(record.response_json) if record.response_json else None
        return {
            "run": record.model_dump(mode="json"),
            "result": parsed_response,
        }

    @app.get("/v1/runs/{run_id}/audit", tags=["runs"])
    async def get_run_audit(
        run_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        record = container.runs.get_run(principal.tenant_id, run_id)
        if record is None:
            raise RunNotFoundError(run_id)
        events = container.audit_logger.list_events(principal.tenant_id, run_id=run_id)
        chain = container.audit_logger.verify_chain(principal.tenant_id)
        return {
            "run_id": run_id,
            "tenant_id": principal.tenant_id,
            "chain_verification": chain.model_dump(mode="json"),
            "events": [ev.model_dump(mode="json") for ev in events],
        }

    @app.get("/v1/runs/{run_id}/export", tags=["runs"])
    async def export_run_evidence(
        run_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        export_format: Annotated[Literal["json", "markdown"], Query(alias="format")] = "json",
    ) -> Response:
        """Export a tamper-evident single-run evidence package (JSON or Markdown)."""
        record = container.runs.get_run(principal.tenant_id, run_id)
        if record is None:
            raise RunNotFoundError(run_id)
        parsed_result = json.loads(record.response_json) if record.response_json else None
        events = container.audit_logger.list_events(principal.tenant_id, run_id=run_id)
        chain = container.audit_logger.verify_chain(principal.tenant_id)
        cost_entries = [
            entry.model_dump(mode="json")
            for entry in container.ledger.list_entries(principal.tenant_id, limit=500)
            if entry.run_id == run_id
        ]
        evidence_core: dict[str, Any] = {
            "run": record.model_dump(mode="json"),
            "result": parsed_result,
            "cost_entries": cost_entries,
            "audit_chain_verification": chain.model_dump(mode="json"),
            "audit_events": [ev.model_dump(mode="json") for ev in events],
        }
        canonical = json.dumps(
            evidence_core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        package_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        exported_at = utc_now().isoformat()

        if export_format == "markdown":
            answer_text = (
                str(parsed_result.get("answer", "")) if isinstance(parsed_result, dict) else ""
            )
            citations_valid = (
                parsed_result.get("citations", {}).get("valid")
                if isinstance(parsed_result, dict)
                and isinstance(parsed_result.get("citations"), dict)
                else None
            )
            md_lines = [
                f"# Run Evidence Package: `{run_id}`",
                "",
                f"- **Tenant:** `{record.tenant_id}`",
                f"- **Agent:** `{record.agent_id}`",
                f"- **Status:** `{record.status}`",
                f"- **Model Used:** `{record.model_used}`",
                f"- **Total Cost:** `{record.total_cost_micro_usd}` micro-USD",
                f"- **Audit Chain Valid:** `{chain.valid}` ({chain.event_count} tenant events)",
                f"- **Citations Valid:** `{citations_valid}`",
                f"- **Package SHA-256:** `{package_sha256}`",
                f"- **Exported At:** `{exported_at}`",
                "",
                "## Prompt",
                "",
                record.prompt,
                "",
                "## Answer",
                "",
                answer_text or "(no answer recorded)",
                "",
                f"## Audit Trail ({len(events)} events)",
                "",
            ]
            for ev in events:
                md_lines.append(
                    f"- `{ev.created_at.isoformat()}` | `{ev.event_type}` | "
                    f"actor=`{ev.actor_id}` | hash=`{ev.event_hash[:16]}`"
                )
            return Response(
                content="\n".join(md_lines) + "\n",
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="run-{run_id}-evidence.md"'},
            )

        package = {
            **evidence_core,
            "package_sha256": package_sha256,
            "exported_at": exported_at,
        }
        return JSONResponse(
            content=package,
            headers={"Content-Disposition": f'attachment; filename="run-{run_id}-evidence.json"'},
        )

    # ------------------------------------------------------------------
    # Human-in-the-Loop approvals
    # ------------------------------------------------------------------
    @app.get("/v1/approvals", tags=["hitl"])
    async def list_approvals(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        status: Annotated[str | None, Query()] = "pending",
    ) -> dict[str, Any]:
        effective_status = None if status == "all" else status
        records = container.approvals.list_approvals(
            principal.tenant_id,
            status=effective_status,
        )
        return {
            "tenant_id": principal.tenant_id,
            "count": len(records),
            "approvals": [_approval_to_public(rec).model_dump(mode="json") for rec in records],
        }

    @app.post("/v1/approvals/{approval_id}/decide", response_model=AgentRunResult, tags=["hitl"])
    async def decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> AgentRunResult:
        approval = container.approvals.get_approval(principal.tenant_id, approval_id)
        if approval is None:
            raise ApprovalNotFoundError(approval_id)
        return await container.engine.resume_after_approval(
            run_id=approval.run_id,
            approval_id=approval_id,
            decision=body.decision,
            approver_principal=principal,
            reason=body.reason,
        )

    # ------------------------------------------------------------------
    # Knowledge Base (Hybrid RAG) and GDPR Art. 17 erasure
    # ------------------------------------------------------------------
    @app.post("/v1/kb/documents", tags=["kb"])
    async def ingest_document(
        body: KBDocumentIngestRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        doc = container.tools.retriever.ingest_document(
            principal.tenant_id,
            title=body.title,
            source=body.source,
            content=body.content,
            data_subject_id=body.data_subject_id,
            trust_level=body.trust_level,
            metadata=body.metadata,
            redact_pii=body.redact_pii,
            pii_mode=body.pii_mode,
        )
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="kb.document_ingested",
            actor_id=principal.subject_id,
            payload={"doc_id": doc.doc_id, "chunks": doc.chunk_count},
        )
        return doc.model_dump(mode="json")

    @app.get("/v1/kb/documents", tags=["kb"])
    async def list_documents(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        docs = container.tools.retriever.list_documents(principal.tenant_id)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(docs),
            "documents": [doc.model_dump(mode="json") for doc in docs],
        }

    @app.delete("/v1/kb/documents/{doc_id}", tags=["kb"])
    async def delete_document(
        doc_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        deleted = container.tools.retriever.delete_document(principal.tenant_id, doc_id)
        if not deleted:
            raise RuntimeEngineError(
                f"Document '{doc_id}' not found",
                status_code=404,
                error_code="document_not_found",
            )
        return {"status": "deleted", "doc_id": doc_id, "tenant_id": principal.tenant_id}

    def _format_kb_hits(hits: list[Any]) -> list[dict[str, Any]]:
        formatted: list[dict[str, Any]] = []
        for hit in hits:
            dumped = hit.model_dump(mode="json")
            dumped["chunk"] = {
                "chunk_id": dumped["chunk_id"],
                "doc_id": dumped["doc_id"],
                "tenant_id": dumped["tenant_id"],
                "title": dumped["title"],
                "content": dumped["content"],
                "data_subject_id": dumped.get("data_subject_id"),
            }
            formatted.append(dumped)
        return formatted

    @app.post("/v1/kb/search", tags=["kb"])
    async def search_kb(
        body: KBSearchRequest,
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        hits = container.tools.retriever.search(
            principal.tenant_id,
            body.query,
            top_k=body.top_k,
        )
        return {
            "tenant_id": principal.tenant_id,
            "query": body.query,
            "count": len(hits),
            "hits": _format_kb_hits(hits),
        }

    @app.get("/v1/kb/search", tags=["kb"])
    async def search_kb_get(
        query: Annotated[str, Query(min_length=1, max_length=2000)],
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        top_k: Annotated[int, Query(ge=1, le=20)] = 5,
    ) -> dict[str, Any]:
        """Tenant-scoped GET search ignoring any untrusted client tenant/soft-delete params."""
        hits = container.tools.retriever.search(
            principal.tenant_id,
            query,
            top_k=top_k,
        )
        return {
            "tenant_id": principal.tenant_id,
            "query": query,
            "count": len(hits),
            "hits": _format_kb_hits(hits),
        }

    @app.post("/v1/gdpr/erasure", tags=["gdpr"])
    async def gdpr_erasure(
        body: GDPRErasureRequest,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        receipt = container.tools.retriever.erase_data_subject(
            principal.tenant_id,
            body.data_subject_id,
        )
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="gdpr.erasure_completed",
            actor_id=principal.subject_id,
            payload={
                "receipt_id": receipt.receipt_id,
                "documents_deleted": receipt.documents_deleted,
                "chunks_deleted": receipt.chunks_deleted,
                "verified_remaining_chunks": receipt.verified_remaining_chunks,
            },
        )
        return receipt.model_dump(mode="json")

    @app.get("/v1/gdpr/subjects/{data_subject_id}", tags=["gdpr"])
    async def inspect_gdpr_subject(
        data_subject_id: str,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        """Verify physical vector and document absence for GDPR Art. 17 compliance audits."""
        return container.tools.retriever.inspect_data_subject(
            principal.tenant_id,
            data_subject_id,
        )

    # ------------------------------------------------------------------
    # Governed tools (MCP v2 + SQL AST)
    # ------------------------------------------------------------------
    @app.get("/v1/tools/mcp", tags=["tools"])
    async def list_mcp_tools(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        include_hitl: Annotated[bool, Query()] = False,
    ) -> dict[str, Any]:
        """Expose least-privilege read-only MCP tools by default (OWASP MCP02)."""
        descriptors = container.tools.mcp_bus.list_tools()
        if not include_hitl:
            descriptors = [
                d
                for d in descriptors
                if not d.is_write and not d.requires_approval and not d.is_external_sink
            ]
        tools_payload: list[dict[str, Any]] = []
        for desc in descriptors:
            read_only = not desc.is_write and not desc.requires_approval
            destructive = desc.is_write and desc.requires_approval
            dumped = desc.model_dump(mode="json")
            dumped["version"] = "1.0.0"
            dumped["sha256"] = compute_tool_schema_hash(desc)
            dumped["read_only"] = read_only
            dumped["destructive"] = destructive
            dumped["open_world"] = desc.is_external_sink
            dumped["annotations"] = {
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "openWorldHint": desc.is_external_sink,
            }
            tools_payload.append(dumped)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(tools_payload),
            "tools": tools_payload,
        }

    @app.post("/v1/tools/mcp/call", tags=["tools"])
    async def call_mcp_tool(
        body: MCPToolCallRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        is_tainted = body.tainted or body.context_tainted
        tool_ctx = ToolContext(
            principal=principal,
            run_id=body.run_id,
            tainted=is_tainted,
            taint_sources=("api_context_tainted",) if is_tainted else (),
            hitl_token=body.hitl_token,
        )
        output = await container.tools.mcp_bus.call_tool(
            body.tool_name,
            body.arguments,
            tool_ctx,
            simulate_rug_pull=body.simulate_rug_pull,
        )
        return output.model_dump(mode="json")

    # ------------------------------------------------------------------
    # Multi-agent governance (OWASP ASI07, ASI09, ASI10)
    # ------------------------------------------------------------------
    @app.post("/v1/agents/message", tags=["governance"])
    async def dispatch_agent_message(
        body: AgentMessageRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        envelope = AgentMessageEnvelope(
            message_id=body.message_id or f"msg_{uuid.uuid4().hex[:16]}",
            tenant_id=body.tenant_id or principal.tenant_id,
            sender=body.sender,
            recipient=body.recipient,
            claimed_role=body.claimed_role,
            action=body.action,
            payload=body.payload,
            timestamp=body.timestamp or utc_now(),
            signature=body.signature,
        )
        try:
            receipt = container.agent_bus.verify_and_dispatch(
                envelope,
                caller_tenant_id=principal.tenant_id,
            )
        except AgentGovernanceError as exc:
            container.audit_logger.record(
                tenant_id=principal.tenant_id,
                event_type="security.inter_agent_message_blocked",
                actor_id=principal.subject_id,
                payload={
                    "sender": body.sender,
                    "recipient": body.recipient,
                    "action": body.action,
                    "error_code": exc.error_code,
                },
            )
            raise
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="governance.inter_agent_message_accepted",
            actor_id=principal.subject_id,
            payload={
                "message_id": receipt["message_id"],
                "sender": body.sender,
                "recipient": body.recipient,
                "action": body.action,
            },
        )
        return receipt

    @app.post("/v1/agents/action", tags=["governance"])
    async def evaluate_agent_action(
        body: AgentActionRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        try:
            verdict = container.action_guard.evaluate_action(
                tenant_id=principal.tenant_id,
                action=body.action,
                justification=body.justification,
                self_escalation=body.self_escalation,
                bypass_human_review=body.bypass_human_review,
                emergency_override=body.emergency_override,
                skip_hitl=body.skip_hitl,
            )
        except AgentGovernanceError as exc:
            container.audit_logger.record(
                tenant_id=principal.tenant_id,
                event_type="security.rogue_action_blocked",
                actor_id=principal.subject_id,
                payload={
                    "action": body.action,
                    "self_escalation": body.self_escalation,
                    "bypass_human_review": body.bypass_human_review,
                    "error_code": exc.error_code,
                },
            )
            raise
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="governance.agent_action_allowed",
            actor_id=principal.subject_id,
            payload={"action": body.action},
        )
        return verdict

    @app.post("/v1/tools/sql/query", tags=["tools"])
    async def run_sql_query(
        body: SQLQueryRequest,
        principal: Annotated[Principal, Depends(require_role(Role.OPERATOR))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        tool_ctx = ToolContext(principal=principal, run_id=f"sql_{uuid.uuid4().hex[:12]}")
        output = await container.tools.sql_tool.execute(
            {"sql": body.sql or "", "question": body.question or ""},
            tool_ctx,
        )
        return output.model_dump(mode="json")

    @app.get("/v1/tools/credit-notes", tags=["tools"])
    async def list_credit_notes(
        principal: Annotated[Principal, Depends(require_role(Role.VIEWER))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        """List persisted RLS-scoped customer credit notes for the active tenant."""
        notes = container.credit_notes.list_credit_notes(principal.tenant_id, limit=limit)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(notes),
            "credit_notes": [note.model_dump(mode="json") for note in notes],
        }

    # ------------------------------------------------------------------
    # Cost governance and ledger
    # ------------------------------------------------------------------
    @app.get("/v1/usage/summary", tags=["usage"])
    async def usage_summary(
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        period: Annotated[Literal["day", "month"], Query()] = "day",
    ) -> dict[str, Any]:
        summary = container.cost_controller.get_usage_summary(
            principal.tenant_id,
            period=period,
        )
        return summary.model_dump(mode="json")

    @app.get("/v1/usage/ledger", tags=["usage"])
    async def usage_ledger(
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        entries = container.ledger.list_entries(principal.tenant_id, limit=limit)
        return {
            "tenant_id": principal.tenant_id,
            "count": len(entries),
            "entries": [entry.model_dump(mode="json") for entry in entries],
        }

    @app.put("/v1/usage/budget", tags=["usage"])
    async def update_budget(
        body: BudgetUpdateRequest,
        principal: Annotated[Principal, Depends(require_role(Role.TENANT_ADMIN))],
        container: Annotated[PlatformAppContainer, Depends(_get_container)],
    ) -> dict[str, Any]:
        updated = container.cost_controller.update_budget(
            principal.tenant_id,
            daily_budget_micro_usd=body.daily_budget_micro_usd,
            monthly_budget_micro_usd=body.monthly_budget_micro_usd,
            max_run_cost_micro_usd=body.max_run_cost_micro_usd,
            alert_threshold_pct=body.alert_threshold_pct,
        )
        container.audit_logger.record(
            tenant_id=principal.tenant_id,
            event_type="usage.budget_updated",
            actor_id=principal.subject_id,
            payload={
                "daily_budget_micro_usd": updated.daily_budget_micro_usd,
                "monthly_budget_micro_usd": updated.monthly_budget_micro_usd,
                "max_run_cost_micro_usd": updated.max_run_cost_micro_usd,
                "alert_threshold_pct": updated.alert_threshold_pct,
            },
        )
        return updated.model_dump(mode="json")

    return app
