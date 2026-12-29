# API Reference (`v0.2.0`)

All API endpoints under `/v1/*` enforce multi-tenant isolation derived strictly from the authenticated credential (`X-API-Key` or `Authorization: Bearer <jwt>`). Client-supplied `tenant_id` parameters are never trusted for authorization.

## Authentication, Headers, and Error Envelope

### Authentication
* **API Key:** `X-API-Key: pap_live_<key_id>_<secret>` (or `pap_test_...`). Stored server-side only as a peppered HMAC-SHA256 digest and checked in constant time.
* **Short-Lived JWT:** `Authorization: Bearer <token>` minted via `POST /v1/auth/token` (HS256, issuer/audience/expiry verified).
* **RBAC Hierarchy:** `viewer < operator < tenant_admin < platform_admin`.

### Standard Response Headers
* `X-Request-ID`: Per-request correlation ID (echoed if provided by caller).
* `X-Trace-ID`: 32-hex OpenTelemetry trace identifier correlating HTTP spans, agent/tool spans, and structured JSON logs.
* `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`: Sliding-window rate-limit status on authenticated requests (`Retry-After` included on HTTP `429`).
* Strict security headers: `Content-Security-Policy` (no `unsafe-inline`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.

### Uniform Error Envelope
Every `4xx` and `5xx` error returns:

```json
{
  "error": {
    "code": "model_not_allowed",
    "message": "Model 'openai:gpt-4.1' is not allowed for tenant 'acme'",
    "run_id": null
  }
}
```

Requests exceeding `1 MiB` (including chunked transfer encoding without `Content-Length`) are rejected with `413 payload_too_large`.

---

## System, Metrics, and Console

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Anonymous | Minimal liveness check (`{"status": "ok", "version": "0.2.0"}`). Zero secrets or internals exposed. |
| `GET` | `/ready` | Anonymous | Verifies database connectivity (`database_ok`), Valkey/Redis ping (`redis_ok` when `REDIS_URL` is configured), registered LLM providers, and circuit breaker states. Returns `503` when degraded. |
| `GET` | `/metrics` | Optional `METRICS_AUTH_TOKEN` (`X-Metrics-Token` or `Bearer`) | Prometheus metrics (`agent_runs_total`, `agent_run_duration_seconds`, `llm_tokens_total`, `llm_cost_micro_usd_total`, `llm_failover_total`, `security_blocks_total`, `hitl_pending_gauge`, `http_requests_total`, `http_request_duration_seconds`, `rate_limit_blocks_total`, `llm_circuit_breaker_state`). |
| `GET` | `/console` | Anonymous shell (in-memory API key login) | Zero-build strict-CSP Operations Console v2 (5 tabs: Live Runner, Runs & Audit Chain, HITL & Credit Notes, KB & GDPR, FinOps/Health/Keys). |

---

## Identity, Credentials, and Tenant Administration

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/me` | `viewer` | Returns active `tenant_id`, `subject_id`, `role`, `scopes`, `auth_method`, quota, and daily/monthly spend summary. |
| `POST` | `/v1/auth/token` | `viewer` (API key only) | Exchanges a verified API key for a short-lived HS256 JWT. Supports optional `ttl_seconds` (clamped to `AUTH_JWT_TTL_SECONDS`) and optional privilege attenuation (`role` <= caller role). Rejects role escalation (`403 privilege_escalation_denied`) and JWT chaining (`403 api_key_required`). |
| `POST` | `/v1/admin/api-keys` | `tenant_admin` | Creates a tenant-scoped API key and returns the plaintext secret once. Only `platform_admin` may issue `platform_admin` keys. |
| `GET` | `/v1/admin/api-keys` | `tenant_admin` | Lists redacted metadata for all keys belonging to the caller's tenant. |
| `POST` | `/v1/admin/api-keys/{key_id}/rotate` | `tenant_admin` | Atomically revokes an active key and issues a replacement key preserving role and mode, emitting `api_key.rotated` audit evidence. |
| `DELETE` | `/v1/admin/api-keys/{key_id}` | `tenant_admin` | Revokes an active API key immediately. |
| `GET` | `/v1/admin/config` | `tenant_admin` | Returns redacted runtime configuration (`PlatformSettings.public_summary()`). |
| `GET` | `/v1/admin/audit/verify` | `tenant_admin` | Recomputes and verifies SHA-256 continuity across the tenant's entire append-only audit log (`valid`, `event_count`, `head_hash`, `broken_at_event_id`). |

---

## Agents, Incremental SSE Streaming, and Evidence Exports

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/agents` | `viewer` | Lists declarative `AgentSpec` definitions (`research_analyst`, `operations_copilot`, `compliance_reviewer`) and tenant `allowed_models`. |
| `POST` | `/v1/runs` | `operator` | Executes a governed LangGraph run with optional `Idempotency-Key` header, `model`, `max_cost_usd`, and `lang` (`es`/`en`). Returns `completed` or `awaiting_approval`, validated `[E#]` citations, `system_prompt_leaked`, EU AI Act Art. 50 notice, and `audit_trail`. |
| `POST` | `/v1/runs/stream` | `operator` | Pre-flight validates agent, model allow-list, and budget BEFORE returning `text/event-stream` (`200`). Supports `Idempotency-Key`. Emits typed SSE events: `run.started`, `plan.created`, `tool.called`, `approval.requested`, `token.delta`, `citations.validated`, `run.completed`, and `run.error`. |
| `GET` | `/v1/runs` | `viewer` | Lists recent runs for the active tenant (`?limit=1..200`). |
| `GET` | `/v1/runs/{run_id}` | `viewer` | Retrieves full persisted run metadata and structured result payload. |
| `GET` | `/v1/runs/{run_id}/audit` | `viewer` | Lists run-scoped SHA-256 audit events along with tenant chain verification status. |
| `GET` | `/v1/runs/{run_id}/export` | `viewer` | Downloads a tamper-evident evidence package (`?format=json` or `?format=markdown`) containing run data, citations, cost ledger entries, verified audit trail, and deterministic `package_sha256`. |

---

## Human-in-the-Loop (HITL) Approvals

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/approvals` | `viewer` | Lists tenant HITL approvals (`?status=pending\|approved\|rejected\|all`, redacting internal HMAC signatures). |
| `POST` | `/v1/approvals/{approval_id}/decide` | `operator` | Atomically claims a pending approval (`status='processing'` to prevent multi-replica double-execution, returning `409 approval_conflict` on concurrent replays), verifies the single-use `HMAC-SHA256` seal + `TaintGuard`, executes (`approve`) or blocks (`reject`), and resumes the paused LangGraph checkpoint. |

---

## Knowledge Base (Hybrid RAG) and GDPR Art. 17

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/kb/documents` | `operator` | Chunks, embeds (`pgvector` HNSW on PostgreSQL or local vector store on SQLite), and indexes a Markdown document with `trust_level`, optional `data_subject_id`, and optional Spanish/EU PII redaction (`redact_pii=true`, `pii_mode=mask\|pseudonymize`). |
| `GET` | `/v1/kb/documents` | `viewer` | Lists indexed documents for the active tenant. |
| `DELETE` | `/v1/kb/documents/{doc_id}` | `operator` | Physically removes a document and its vector chunks. |
| `POST` / `GET` | `/v1/kb/search` | `viewer` | Executes tenant-scoped Hybrid Vector + BM25 Reciprocal Rank Fusion (`RRF`) search (`top_k=1..20`). |
| `POST` | `/v1/gdpr/erasure` | `tenant_admin` | Physically deletes all documents and vector chunks for `data_subject_id`, verifies `verified_remaining_chunks == 0`, and returns a SHA-256 signed `ErasureReceipt`. |
| `GET` | `/v1/gdpr/subjects/{data_subject_id}` | `tenant_admin` | Audits physical storage for a data subject (`physical_vector_count`, `documents_count`, `gdpr_art17_compliant`). |

---

## Governed Tools (MCP v2, SQL AST, Credit Notes) and Multi-Agent Governance

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/tools/mcp` | `viewer` | Least-privilege read-only MCP v2 tool discovery (`get_account_summary`, `list_compliance_controls`, `run_diagnostics`) including `version`, SHA-256 `sha256` pin, and MCP annotations. Pass `?include_hitl=true` to inspect HITL write tools. |
| `POST` | `/v1/tools/mcp/call` | `operator` | Invokes a governed MCP tool through `MCPToolPolicy` (allow-list, NFKC anti-poisoning, `schema_pin` / `simulate_rug_pull` guard, `TaintGuard`, strict hostname allow-list on `run_diagnostics`, and HMAC HITL verification). |
| `POST` | `/v1/tools/sql/query` | `operator` | Executes a read-only `SELECT`/`WITH` query (or optional NL->SQL) validated by `SQLGuard` AST (`sqlglot`), NFKC/Unicode dash rejection, and mandatory tenant predicate injection. |
| `GET` | `/v1/tools/credit-notes` | `viewer` | Lists persisted RLS-scoped customer credit notes issued through HITL-approved `issue_credit_note` executions. |
| `POST` | `/v1/agents/message` | `operator` | Dispatches an inter-agent delegation message verified by `AgentMessageBus` HMAC-SHA256 signature, timestamp freshness, tenant boundary, and pair-wise ACL (`OWASP ASI07`). |
| `POST` | `/v1/agents/action` | `operator` | Evaluates an autonomous action against `AgentActionGuard` immutable capability manifest, blocking self-escalation, HITL bypass flags, and deceptive urgency framing (`OWASP ASI09`/`ASI10`). |

---

## FinOps Usage and Budgets

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/usage/summary` | `tenant_admin` | Aggregates integer micro-USD spend, USD/EUR equivalents, token counts, failover counts, and per-model/per-agent breakdowns (`?period=day\|month`). |
| `GET` | `/v1/usage/ledger` | `tenant_admin` | Returns append-only micro-USD ledger entries (`?limit=1..500`). |
| `PUT` | `/v1/usage/budget` | `tenant_admin` | Updates tenant daily/monthly/per-run budget caps (in micro-USD) and alert threshold percentage (`1..100`). |
