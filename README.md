# production-agent-platform

Multi-tenant AI agent control plane and production runtime built with Python 3.12, FastAPI, LangGraph, PostgreSQL Row-Level Security (`pgvector`), multi-model LLM failover, micro-USD cost accounting, signed Human-in-the-Loop (HITL) approvals, and AWS Terraform.

## Current Milestone

* **Step 1 (Active):** Package foundation, dual `local`/`aws` typed settings (`SecretStr`), multi-tenant authentication (HMAC-SHA256 API keys `pap_live_` / `pap_test_`, HS256 JWTs, hierarchical RBAC, sliding-window rate limiter), SQLite local backend + idempotent PostgreSQL 16 `pgvector` and Row-Level Security (RLS) DDL, tenant-scoped repositories, initial CLI, and CI pipeline.

## Local Quickstart (Step 1)

```bash
uv sync --all-groups --locked
uv run agent-platform --version
uv run agent-platform --check-config
uv run agent-platform init-db --seed-demo-tenants
uv run agent-platform create-key --tenant acme --role operator --name local-cli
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
