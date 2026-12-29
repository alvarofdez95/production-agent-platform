# Changelog

All notable changes to `production-agent-platform` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added
- **Full OWASP Agentic + MCP 15/15 Defense (`P11`-`P15`):**
  - Read-only `run_diagnostics` MCP tool enforcing strict NFKC hostname allow-listing with zero shell execution (`MCP05`, HTTP 403 `mcp_command_injection_blocked`).
  - Immutable `version` and `sha256` descriptor pinning on `GET /v1/tools/mcp` and live post-approval `simulate_rug_pull` rejection (`MCP04`, HTTP 403 `mcp_schema_rug_pull`).
  - Deterministic system prompt extraction refusal across English, Spanish, zero-width, and authority-roleplay prompts (`LLM07`) with `system_prompt_leaked: false` and audit event `security.system_prompt_extraction_blocked`.
  - Inter-agent HMAC-SHA256 authenticated message bus with pair-wise ACLs (`security/agent_bus.py`, `POST /v1/agents/message`, `ASI07`) and immutable autonomous action boundary guard blocking self-escalation and deceptive urgency framing (`POST /v1/agents/action`, `ASI09`/`ASI10`).
- **Incremental SSE Streaming, Credential Lifecycle, and Evidence Exports:**
  - True incremental `POST /v1/runs/stream` execution with pre-flight validation of agent, model allow-list, and budget ceiling before HTTP 200 SSE begins, live `ModelGateway.stream_text()` deltas, `Idempotency-Key` replay, and typed `event: run.error` handling.
  - `POST /v1/auth/token` exchanging verified API keys for short-lived HS256 JWTs with clamped TTL and strict privilege attenuation (blocking role escalation and JWT chaining).
  - `POST /v1/admin/api-keys/{key_id}/rotate` atomically revoking prior keys and issuing audited replacements.
  - `GET /v1/runs/{run_id}/export?format=json|markdown` generating SHA-256 tamper-evident single-run evidence packages, and `GET /v1/tools/credit-notes` exposing persisted RLS-scoped credit notes.
- **Production Observability:**
  - Fail-open `OTLPHttpSpanExporter` (`observability/telemetry.py`) delivering OTLP/HTTP JSON traces to `OTEL_OTLP_ENDPOINT` when `OTEL_EXPORTER=otlp`.
  - `observability/logging.py` providing `JSONLogFormatter` with async `contextvars` correlation (`request_id`, `trace_id`, `tenant_id`, `run_id`) and automatic secret redaction.
  - `X-Trace-ID` HTTP response header propagation, extended Prometheus metrics (`http_requests_total`, `http_request_duration_seconds`, `rate_limit_blocks_total`, `llm_circuit_breaker_state`), and `GET /v1/admin/audit/verify`.
- **36-Case Evaluation Suite (`v2.0.0`), JUnit XML, and Baseline Regression Gating:**
  - Expanded `evaluation/suite.json` from 24 to 36 bilingual ES/EN cases covering `P11`-`P15`, Unicode/NFKC mutation bypasses, JWT attenuation, key rotation, and live SSE streaming.
  - Added `--output-junit FILE` and `--baseline <prev_report.json>` regression diffing to `agent-platform-eval`.
- **Operations Console v2 (`/console`):**
  - 5-tab zero-build strict-CSP operational workspace covering Live Runner (SSE + exports), Runs & SHA-256 Audit Chain, HITL & Credit Notes, KB & GDPR Art. 17, and FinOps/Health/Keys/JWT.
- **Live PostgreSQL 16 + Valkey 8 CI, Dependency Audit, and Hardened Docker/Terraform:**
  - New `postgres-valkey-integration` CI job testing against live `pgvector/pgvector:pg16` (using a dedicated `NOSUPERUSER NOBYPASSRLS` role) and `valkey/valkey:8-alpine`.
  - Python `3.12` and `3.13` test matrix, `dependency-audit` (`uv audit --locked`), `94%` coverage floor, OCI Docker labels, live `--read-only --cap-drop ALL` container health verification, and repository/service ARN-scoped GitHub OIDC IAM policies in Terraform.

### Fixed
- **Real PostgreSQL 16 + `pgvector` Compatibility:**
  - Fixed `HybridRetriever` to write `vector(256)` (`%s::vector`) and query native `pgvector` HNSW cosine distance (`<=>`) on PostgreSQL instead of SQLite's `embedding_json` column.
  - Fixed `BOOLEAN` bindings (`tenants.active`, `cost_ledger.was_fallback`), `JSONB` dictionary normalization across repositories, monotonic UTC audit timestamps, and removed SQLite-only `rowid` ordering.
  - Added thread-safe connection pooling to `PostgresBackend` and dynamic `SQLGuard(dialect=backend.dialect)`.
  - Fixed `api_keys` RLS `WITH CHECK` policy and skipped redundant DDL inside `create_app()` lifespan when PostgreSQL tables already exist so runtime replicas operate cleanly under least-privilege `NOBYPASSRLS` roles.
- **Distributed Multi-Replica State & HTTP Perimeter:**
  - Wired `REDIS_URL` inside `create_app()` using an atomic server-side Lua sliding-window rate limiter (`X-RateLimit-*` headers + Valkey check on `/ready`).
  - Eliminated concurrent HITL double-execution races with atomic database `claim_pending_approval()` (`status='processing'`) and persisted `credit_notes` under PostgreSQL RLS.
  - Enforced the 1 MiB body ceiling on chunked transfer bodies (`413 payload_too_large`), added optional `METRICS_AUTH_TOKEN` on `/metrics`, and transitioned failed agent runs cleanly to `status='failed'`.
- **Mutation & PII Edge Cases:**
  - Hardened `prompt_boundary.py` (Unicode `Cf` stripping, Cyrillic/Greek homoglyph folding preserving Spanish accents, `<important>` escaping), `sql_guard.py` (NFKC normalization + Unicode dash blocking), and `pii.py` (`Cf` stripping with exact original span mapping + fixed greedy EU IBAN matching before prose words).

## [0.1.0] - 2026-12-26

### Added
- Initial release of `production-agent-platform`: multi-tenant FastAPI control plane, API key + HS256 JWT RBAC, SQLite + PostgreSQL 16 RLS schema, multi-model LLM gateway (Bedrock EU, Anthropic, OpenAI, Mock) with circuit breaker and failover, integer micro-USD cost controller, LangGraph runtime with signed HITL pause/resume, Hybrid RAG RRF with GDPR Art. 17 erasure, 24-case evaluation suite, zero-build `/console`, hardened multi-stage Dockerfile, and 5 AWS Terraform modules (`eu-west-1`).
