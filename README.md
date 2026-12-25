# production-agent-platform

Multi-tenant AI agent control plane and production runtime built with Python 3.12, FastAPI, LangGraph, PostgreSQL Row-Level Security (`pgvector`), multi-model LLM failover, micro-USD cost accounting, signed Human-in-the-Loop (HITL) approvals, and AWS Terraform.

## Current Milestone

* **Step 1 (Merged):** Package foundation, dual `local`/`aws` typed settings (`SecretStr`), multi-tenant authentication (HMAC-SHA256 API keys `pap_live_` / `pap_test_`, HS256 JWTs, hierarchical RBAC, sliding-window rate limiter), SQLite local backend + idempotent PostgreSQL 16 `pgvector` and Row-Level Security (RLS) DDL, tenant-scoped repositories, initial CLI, and CI pipeline.
* **Step 2 (Merged):** Versioned micro-USD pricing catalog (`data/pricing.yaml`), `CostController` with per-tenant daily/monthly quotas and per-run caps, multi-model LLM providers (`AnthropicProvider`, `OpenAICompatibleProvider`, `BedrockConverseProvider` for EU `eu-west-1`, deterministic `MockProvider`), and `ModelGateway` with circuit breaker, retries, automatic failover, and streaming.
* **Step 3 (Merged):** Production security controls (`PIIRedactor` modulo-23 DNI/NIE + mod-97 IBAN + tenant pseudonymization, NFKC prompt boundaries + AI Act Art. 50 notice, `SQLGuard` AST via `sqlglot`, `MCPToolPolicy` with SHA-256 `schema_pin` and `TaintGuard`, single-use HMAC-SHA256 `HITLTokenSigner`), Hybrid RAG with Reciprocal Rank Fusion (RRF) + physical GDPR Art. 17 erasure (`ErasureReceipt`), and lifespan-scoped `ToolRegistry` over MCP v2.
* **Step 4 (Merged):** Declarative YAML `AgentSpec` catalog (`research_analyst`, `operations_copilot`, `compliance_reviewer`), async LangGraph runtime (`plan -> parallel_tools -> hitl_gate -> fuse_evidence -> synthesize -> validate_or_repair`) with bounded `[E#]` citation self-repair, HMAC-verified HITL pause/resume, deterministic SSE event streaming, hash-chained audit logging, OpenTelemetry spans, and isolated Prometheus metrics.
* **Step 5 (Merged):** Production FastAPI `/v1` control plane with lifespan management, strict CSP/CORS security headers, uniform error envelopes, idempotent `POST /v1/runs`, real SSE `POST /v1/runs/stream`, HITL approval endpoints, Hybrid RAG & GDPR Art. 17 endpoints, governed MCP/SQL tool endpoints, `/metrics`, and zero-build secure web console at `/console`.
* **Step 6 (Merged):** 24-case bilingual ES/EN continuous evaluation suite (`evaluation/suite.json`), `agent-platform-eval` CLI supporting offline CI gates and remote `--base-url` smoke checks, JSON/Markdown reporting, mandatory CI evaluation gate, and `docs/AESIA_COMPLIANCE_PROFILE.yaml` ready for `aesia-agent-auditor`.
* **Step 7 (Active):** Hardened multi-stage non-root `Dockerfile` (UID `10001`), full local `docker-compose.yml` (`pgvector` PostgreSQL 16 + Valkey 8 + RLS migrate job + read-only API + Prometheus), 5 modular AWS Terraform modules (`eu-west-1` default, `dev-cost-optimized` vs `prod-eu-ha`, FinOps `aws_budgets_budget`, keyless GitHub OIDC), and CI/CD workflows (`ci.yml` + `deploy-aws.yml`).

## Local Quickstart

```bash
uv sync --all-groups --locked
uv run agent-platform --version
uv run agent-platform --check-config
uv run agent-platform-eval --fail-under-quality 0.95 --require-zero-security-leaks --max-suite-cost-usd 0.50
uv run agent-platform init-db --seed-demo-tenants
uv run agent-platform create-key --tenant acme --role tenant_admin --name local-console
uv run agent-platform serve --seed-demo
# Open http://127.0.0.1:8000/console
```

## Quality Checks

```bash
uv run ruff check .
uv run ruff format --check .
uv run python -m mypy src tests
uv run python -m pytest -W default --cov=agent_platform --cov-report=term-missing --cov-fail-under=92
```

## License

MIT License. See [LICENSE](LICENSE).
