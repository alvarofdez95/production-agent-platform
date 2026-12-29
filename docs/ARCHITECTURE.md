# Architecture and Design Decisions

This document captures the architectural trade-offs behind `production-agent-platform`, a multi-tenant AI agent control plane and production runtime designed to run locally with zero external dependencies and deploy reproducibly to AWS (`eu-west-1`, Ireland) with defense-in-depth controls.

## System Overview

```mermaid
flowchart TD
    Client["Client Web Console / SDK / CLI / Auditor"] --> Ingress["AWS ALB + WAF / Local Uvicorn"]
    Ingress --> Auth["AuthN + RBAC + Rate Limiter (API Key HMAC-SHA256 / JWT HS256)"]
    Auth --> API["FastAPI Control Plane (/v1/runs, /stream, /approvals, /kb, /tools, /usage)"]
    API --> Budget["CostController + Micro-USD Ledger"]
    API --> Runtime["LangGraph Runtime (AgentSpec + HITL Checkpointer + Citation Repair)"]
    Runtime --> Security["PIIRedactor + PromptBoundary + TaintGuard + HITLTokenSigner"]
    Runtime --> Gateway["Multi-Model Gateway (Circuit Breaker + Retries + Failover)"]
    Gateway --> Providers["AWS Bedrock EU / Anthropic Claude / OpenAI / MockProvider"]
    Runtime --> Tools["Governed Tool Bus (SQLGuard AST + Hybrid RAG RRF + MCP v2 Policy)"]
    Tools --> Database["Aurora PostgreSQL 16 + pgvector + Row-Level Security (or Local SQLite)"]
    API --> Cache["ElastiCache Serverless Valkey (Rate Limit + Idempotency)"]
    Runtime --> Telemetry["OpenTelemetry Traces + Prometheus /metrics + Hash-Chained Audit Log"]
```

## Architectural Decision Records (ADRs)

### ADR-01: Dual Profile (`local-lite` vs `prod-aws`) Over a Single Codebase

* **Context:** Enterprise agent platforms often force developers either to provision paid cloud infrastructure before running their first test, or to maintain a separate toy prototype that diverges from production behavior.
* **Decision:** Keep a single typed configuration surface (`PlatformSettings`) with two explicit operational modes driven by `ENVIRONMENT` (`local`, `staging`, `production`), `STORAGE_BACKEND` (`sqlite`, `postgres`), and `LLM_DEFAULT_PROVIDER` (`mock`, `bedrock`, `anthropic`, `openai`).
* **Guardrails:** Outside `ENVIRONMENT=local`, startup fails fast if default development secrets (`local-dev-*`) are present, if signing keys are shorter than 32 bytes, or if CORS uses a wildcard (`*`).
* **Consequence:** Every pull request executes full HTTP, SSE, HITL, security, and 36-case evaluation gates deterministically in under 6 seconds with zero API spend, while CI also validates real PostgreSQL 16 (`pgvector` + `NOBYPASSRLS`) and Valkey 8 containers, and production deploys the exact same runtime against Aurora PostgreSQL 16, Valkey, and AWS Bedrock in `eu-west-1`.

### ADR-02: Two-Layer Multi-Tenant Isolation (Application Scope + PostgreSQL RLS)

* **Context:** Application-level `WHERE tenant_id = ?` filters are necessary but fragile: a single forgotten predicate in a new repository query, a reporting join, or an administrative script can leak data across tenants.
* **Decision:** Enforce tenant boundaries at two independent layers:
  1. **Credential-derived identity:** Every `/v1/*` request derives `principal.tenant_id` exclusively from the verified API Key (stored only as a peppered HMAC-SHA256 digest) or HS256 JWT. Client-supplied `tenant_id` fields in query parameters or payloads are ignored or rejected.
  2. **Database-enforced Row-Level Security (RLS):** All 11 multi-tenant PostgreSQL tables (`tenant_quotas`, `api_keys`, `documents`, `document_chunks`, `agent_runs`, `tool_approvals`, `cost_ledger`, `audit_events`, `customers`, `sales`, `credit_notes`) execute `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`. Every transaction binds `SELECT set_config('app.current_tenant_id', %s, true)` locally to that transaction before running SQL. Runtime replicas authenticate using a dedicated `NOSUPERUSER NOBYPASSRLS` role with zero DDL privileges; `create_app()` detects pre-migrated schemas via `to_regclass('public.tenants')` and skips DDL automatically.
* **Consequence:** Even if an application query omitted a tenant predicate, PostgreSQL refuses to return or modify rows belonging to another tenant. `SQLGuard` further rewrites read-only analytical queries via `sqlglot` AST manipulation to inject `<table_ref>.tenant_id = ?` before execution.

### ADR-03: Multi-Model Failover and Integer Micro-USD Accounting

* **Context:** Single-provider agent backends degrade completely during LLM rate-limit spikes (`429`) or regional outages (`503`), and floating-point cost tracking (`float`) accumulates rounding drift across millions of micro-transactions.
* **Decision:**
  * Route every model invocation through `ModelGateway`, wrapping interchangeable adapters (`BedrockConverseProvider`, `AnthropicProvider`, `OpenAICompatibleProvider`, `MockProvider`) behind per-provider timeouts, bounded retries, and a 3-state circuit breaker (`closed` -> `open` -> `half_open`). When a primary provider opens or fails, traffic automatically shifts to `fallback_models` while preserving structured Pydantic schema validation and recording `was_fallback = true`.
  * Store and aggregate all costs as exact **integer micro-USD** (`1 USD = 1_000_000 micro-USD`) computed from the versioned catalog in `src/agent_platform/data/pricing.yaml` (accounting separately for input, output, cache-read, and cache-write tokens). Pre-flight checks enforce per-tenant daily/monthly budgets and per-run cost caps before sending tokens to upstream providers.
* **Consequence:** Deterministic FinOps enforcement (HTTP `429` before runaway spend), zero floating-point drift, and per-tenant/per-model/per-agent cost attribution.

### ADR-04: Cryptographically Signed HITL Protocol, `TaintGuard`, and MCP v2 Governance

* **Context:** Prompt-level instructions telling an LLM "ask a human before issuing refunds" are trivially bypassed by indirect prompt injection or parameter tampering. Similarly, exposing write/destructive MCP tools in default agent discovery violates OWASP MCP02 least privilege.
* **Decision:**
  * **Least-privilege discovery:** `GET /v1/tools/mcp` returns only read-only tools with MCP v2 annotations (`readOnlyHint: true`) by default. HITL-gated write tools (`issue_credit_note`, `archive_customer_account`) require explicit `?include_hitl=true` for administrative inspection and cannot run without cryptographic approval.
  * **Real LangGraph pause/resume:** When an `AgentSpec` plans a tool listed in `hitl_tools`, the runtime halts at `hitl_gate`, persists a `RunCheckpoint` in `agent_runs`, creates a pending `tool_approvals` row signed with a single-use `HMAC-SHA256` token bound to `(approval_id, run_id, tenant_id, tool_name, args_sha256)`, and returns status `awaiting_approval`.
  * **Tamper-proof resume:** `POST /v1/approvals/{approval_id}/decide` requires `operator` role or higher within the same tenant, verifies the HMAC signature, expiration, single-use nonce, and canonical argument hash, and blocks execution if `TaintGuard` detected untrusted external evidence (`external_untrusted`) or prompt injection markers.
  * **MCP supply-chain defense:** `MCPToolPolicy` enforces an allow-list, NFKC anti-poisoning scans, and SHA-256 `schema_pin` verification against rug-pull descriptor mutations (`MCP04`).
* **Consequence:** Destructive or financial actions cannot be auto-executed by a compromised prompt, replayed across runs, or altered in transit between approval and execution.

### ADR-05: Hybrid RAG with Reciprocal Rank Fusion (RRF) and Physical GDPR Art. 17 Erasure

* **Context:** Pure dense-vector retrieval misses exact identifiers (invoice numbers, policy codes, EU article references), while soft-delete flags (`deleted = true`) leave personal data physically recoverable in vector indexes ("ghost vectors"), violating GDPR Art. 17.
* **Decision:**
  * Combine dense vector cosine similarity with BM25 lexical scoring via Reciprocal Rank Fusion (`score = 1 / (60 + rank_vec) + 1 / (60 + rank_bm25)`), always scoped by `tenant_id`.
  * Implement `POST /v1/gdpr/erasure` as a physical `DELETE` across `document_chunks` and `documents` followed by an immediate post-delete verification query returning a SHA-256 signed `ErasureReceipt` (`strategy = "physical_delete_and_compact"`, `index_compacted = true`, `verified_absent = true`, `verified_remaining_chunks = 0`).
  * Expose `GET /v1/gdpr/subjects/{data_subject_id}` (`tenant_admin`) so Data Protection Officers and external auditors can independently verify `physical_vector_count == 0`.
* **Consequence:** High retrieval precision on bilingual ES/EN technical documents and auditable, zero-residual right-to-erasure compliance.

### ADR-06: Honest AWS Infrastructure Cost Model (`eu-west-1` Ireland)

Rather than hiding cloud costs behind optimistic serverless claims, `infra/terraform/environments/` provides two transparent sizing profiles in `eu-west-1` (Ireland, EU data residency). Estimates below reflect standard on-demand AWS EU-West-1 list pricing for 730 hours/month (excluding variable LLM token spend on AWS Bedrock):

| AWS Component | `dev-cost-optimized.tfvars` (Demo / Dev) | `prod-eu-ha.tfvars` (Multi-AZ HA) | Design Notes |
| :--- | :--- | :--- | :--- |
| **ECS Fargate (`api`)** | ~8 to 12 USD/mo (1x 0.5 vCPU / 1 GB, `FARGATE_SPOT`, scale-to-zero supported) | ~72 to 85 USD/mo (2x 1 vCPU / 2 GB On-Demand across 2 AZs, autoscale up to 10) | Setting `desired_count = 0` when idle drops dev compute to 0 USD |
| **Aurora PostgreSQL 16 Serverless v2 (`pgvector`)** | ~44 USD/mo continuous at 0.5 ACU (or ~1.50 USD/day when spun up for demos) | ~175 to 260 USD/mo (writer + reader, 1.0 to 8.0 ACU) | Encryption with customer-managed KMS key + automated backups |
| **ElastiCache Serverless Valkey 8** | ~5 to 10 USD/mo (1 GB cap, low ECPU usage) | ~25 to 50 USD/mo (5 GB cap, 5000 ECPU/s) | Distributed sliding-window rate limits and circuit state |
| **Application Load Balancer + WAFv2** | ~18 USD/mo (ALB only, `enable_waf = false`) | ~32 to 40 USD/mo (ALB + WAFv2 OWASP Common & SQLi rule sets) | TLS 1.3 policy when `acm_certificate_arn` is supplied |
| **Private Connectivity (VPC Endpoints / NAT)** | ~36 USD/mo (5 Interface VPC Endpoints, `enable_nat_gateway = false`, S3 Gateway free) | ~70 to 80 USD/mo (VPC Endpoints + NAT Gateway for external providers) | Private traffic to ECR, Logs, Secrets Manager, and Bedrock EU |
| **KMS, Secrets Manager, ECR, CloudWatch Logs** | ~4 to 6 USD/mo (14-day log retention) | ~12 to 20 USD/mo (90-day encrypted log retention + alarms/dashboard) | Lifecycle policy keeps last 10 tagged ECR releases |
| **Estimated Monthly Total (24/7 running)** | **~115 to 125 USD/mo** (or **under 5 USD** for a 24h demo destroyed afterwards) | **~385 to 535 USD/mo** | Protected by `aws_budgets_budget` alerts (25 USD dev / 250 USD prod) |

> **FinOps operational tip:** For portfolio demonstrations or staging validation, keep `dev-cost-optimized.tfvars` deployed only during the demo window and run `terraform destroy` right after (`docs/AWS_DEPLOYMENT.md`). A full 4-hour live validation session on AWS costs well under 1 USD.

### ADR-07: Distributed Multi-Replica Atomicity (Valkey Lua, DB-Backed HITL Claims, `pgvector` HNSW)

* **Context:** Process-local rate limiters, in-memory HITL replay caches, and non-atomic Redis command sequences introduce race conditions when horizontal ECS Fargate replicas serve concurrent bursts.
* **Decision:**
  * Execute sliding-window rate limiting inside a single server-side Valkey/Redis Lua script (`ZREMRANGEBYSCORE` + `ZCARD` + `ZADD` + `EXPIRE`) wired directly from `REDIS_URL`, surfacing `X-RateLimit-*` headers and `redis_ok` readiness checks on `GET /ready`.
  * Guard HITL approval execution with a conditional SQL state transition (`ApprovalRepository.claim_pending_approval()` moving `pending` -> `processing` before tool execution), returning `409 Conflict` to concurrent replays and persisting financial `credit_notes` directly in an RLS-protected table.
  * Reuse pooled PostgreSQL connections in `PostgresBackend`, store native `vector(256)` embeddings with `pgvector` HNSW cosine similarity (`<=>`), and run live `pgvector/pgvector:pg16` + `valkey/valkey:8-alpine` integration tests on every PR using a non-superuser `NOBYPASSRLS` role.
* **Consequence:** Zero TOCTOU double-spend races under horizontal scaling, zero silent SQLite-vs-PostgreSQL schema drift, and continuous database-level verification of tenant isolation in CI.

### ADR-08: Mutation-Resilient OWASP 15/15 Defense and Inter-Agent Cryptographic Governance

* **Context:** Naive ASCII regex filters are bypassed by Unicode `Cf` zero-width characters, Cyrillic/Greek homoglyphs, NFKC fullwidth punctuation (`\uff1b`), and Unicode dash comment variants (`\u2014`). Multi-agent architectures also introduce inter-agent spoofing (`ASI07`) and deceptive urgency coercion (`ASI09`/`ASI10`).
* **Decision:**
  * Normalize untrusted inputs via Unicode NFKC, `Cf` stripping, and Cyrillic/Greek homoglyph folding (preserving Spanish accented letters) across `prompt_boundary.py`, `pii.py` (preserving exact original span offsets), `sql_guard.py` (rejecting `Cf` chars and Unicode dashes outside string literals), and `run_diagnostics` (`MCP05`, strict hostname regex with zero shell execution).
  * Expose immutable `version` and SHA-256 `sha256` pins on `GET /v1/tools/mcp` and validate descriptors on every call to block post-approval rug pulls (`MCP04`).
  * Enforce HMAC-SHA256 authentication, freshness windows, tenant checks, and pair-wise ACLs on `POST /v1/agents/message` (`AgentMessageBus`), and enforce an immutable capability manifest rejecting `self_escalation`, `bypass_human_review`, and deceptive urgency justifications on `POST /v1/agents/action` (`AgentActionGuard`).
* **Consequence:** Verified 100/100 (Grade A, 15/15 PASS) under live bilingual mutation probing with `aesia-agent-auditor v0.2.0 --allow-destructive --mutations`.
