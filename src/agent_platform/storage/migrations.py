"""Idempotent DDL migrations for SQLite (local) and PostgreSQL 16 + pgvector + RLS."""

from __future__ import annotations

CORE_RLS_TABLES: tuple[str, ...] = (
    "documents",
    "document_chunks",
    "agent_runs",
    "tool_approvals",
    "cost_ledger",
    "audit_events",
)

POSTGRES_RLS_TABLES: tuple[str, ...] = (
    "tenant_quotas",
    "api_keys",
    *CORE_RLS_TABLES,
    "customers",
    "sales",
    "credit_notes",
)


def build_sqlite_ddl() -> list[str]:
    """Return idempotent SQLite DDL statements for local zero-dependency execution."""
    return [
        "PRAGMA foreign_keys = ON;",
        """
        CREATE TABLE IF NOT EXISTS tenants (
            tenant_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            budget_tier TEXT NOT NULL DEFAULT 'standard',
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        """.strip(),
        """
        CREATE TABLE IF NOT EXISTS tenant_quotas (
            tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            daily_budget_micro_usd INTEGER NOT NULL,
            monthly_budget_micro_usd INTEGER NOT NULL,
            max_run_cost_micro_usd INTEGER NOT NULL,
            rate_limit_requests INTEGER NOT NULL,
            rate_limit_window_seconds INTEGER NOT NULL,
            alert_threshold_pct INTEGER NOT NULL DEFAULT 80,
            allowed_models_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """.strip(),
        """
        CREATE TABLE IF NOT EXISTS api_keys (
            key_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            revoked_at TEXT,
            last_used_at TEXT
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS documents (
            doc_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            data_subject_id TEXT,
            trust_level TEXT NOT NULL DEFAULT 'verified_internal',
            content_sha256 TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_documents_tenant_subject "
            "ON documents(tenant_id, data_subject_id);"
        ),
        """
        CREATE TABLE IF NOT EXISTS document_chunks (
            chunk_id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            data_subject_id TEXT,
            chunk_index INTEGER NOT NULL,
            heading TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL,
            embedding_json TEXT NOT NULL,
            trust_level TEXT NOT NULL DEFAULT 'verified_internal',
            created_at TEXT NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_document_chunks_tenant_doc "
            "ON document_chunks(tenant_id, doc_id);"
        ),
        """
        CREATE TABLE IF NOT EXISTS agent_runs (
            run_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            status TEXT NOT NULL,
            model_used TEXT NOT NULL,
            prompt TEXT NOT NULL,
            response_json TEXT,
            checkpoint_json TEXT,
            idempotency_key TEXT,
            total_cost_micro_usd INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_agent_runs_tenant_created "
            "ON agent_runs(tenant_id, created_at DESC);"
        ),
        (
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_runs_tenant_idempotency "
            "ON agent_runs(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;"
        ),
        """
        CREATE TABLE IF NOT EXISTS tool_approvals (
            approval_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES agent_runs(run_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            tool_name TEXT NOT NULL,
            canonical_args_json TEXT NOT NULL,
            args_sha256 TEXT NOT NULL,
            hmac_token TEXT NOT NULL,
            status TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            decided_by TEXT,
            decision_reason TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            decided_at TEXT
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_tool_approvals_tenant_status "
            "ON tool_approvals(tenant_id, status);"
        ),
        """
        CREATE TABLE IF NOT EXISTS cost_ledger (
            entry_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            input_tokens INTEGER NOT NULL,
            output_tokens INTEGER NOT NULL,
            cached_tokens INTEGER NOT NULL DEFAULT 0,
            cost_micro_usd INTEGER NOT NULL,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            was_fallback INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_cost_ledger_tenant_created "
            "ON cost_ledger(tenant_id, created_at DESC);"
        ),
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            run_id TEXT,
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_run "
            "ON audit_events(tenant_id, run_id, created_at);"
        ),
        """
        CREATE TABLE IF NOT EXISTS customers (
            customer_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            company_name TEXT NOT NULL,
            segment TEXT NOT NULL,
            country TEXT NOT NULL,
            annual_contract_value_eur INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_customers_tenant ON customers(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS sales (
            sale_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(customer_id) ON DELETE CASCADE,
            quarter TEXT NOT NULL,
            amount_eur INTEGER NOT NULL,
            product_line TEXT NOT NULL
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_sales_tenant ON sales(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS credit_notes (
            credit_note_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(customer_id) ON DELETE CASCADE,
            company_name TEXT NOT NULL,
            amount_eur REAL NOT NULL,
            reason TEXT NOT NULL,
            approved_by_token TEXT,
            status TEXT NOT NULL DEFAULT 'issued',
            created_at TEXT NOT NULL
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_credit_notes_tenant ON credit_notes(tenant_id);",
    ]


def build_postgres_ddl(*, embedding_dim: int = 256) -> list[str]:
    """Return idempotent PostgreSQL 16 + pgvector + Row-Level Security DDL statements."""
    if embedding_dim <= 0 or embedding_dim > 4096:
        raise ValueError("embedding_dim must be between 1 and 4096")

    statements: list[str] = [
        "CREATE EXTENSION IF NOT EXISTS vector;",
        """
        CREATE TABLE IF NOT EXISTS tenants (
            tenant_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            budget_tier TEXT NOT NULL DEFAULT 'standard',
            active BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        """
        CREATE TABLE IF NOT EXISTS tenant_quotas (
            tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            daily_budget_micro_usd BIGINT NOT NULL,
            monthly_budget_micro_usd BIGINT NOT NULL,
            max_run_cost_micro_usd BIGINT NOT NULL,
            rate_limit_requests INTEGER NOT NULL,
            rate_limit_window_seconds INTEGER NOT NULL,
            alert_threshold_pct INTEGER NOT NULL DEFAULT 80,
            allowed_models_json JSONB NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        """
        CREATE TABLE IF NOT EXISTS api_keys (
            key_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            last_used_at TIMESTAMPTZ
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS documents (
            doc_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            data_subject_id TEXT,
            trust_level TEXT NOT NULL DEFAULT 'verified_internal',
            content_sha256 TEXT NOT NULL,
            metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_documents_tenant_subject "
            "ON documents(tenant_id, data_subject_id);"
        ),
        f"""
        CREATE TABLE IF NOT EXISTS document_chunks (
            chunk_id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            data_subject_id TEXT,
            chunk_index INTEGER NOT NULL,
            heading TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL,
            embedding vector({embedding_dim}) NOT NULL,
            trust_level TEXT NOT NULL DEFAULT 'verified_internal',
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_document_chunks_tenant_doc "
            "ON document_chunks(tenant_id, doc_id);"
        ),
        (
            "CREATE INDEX IF NOT EXISTS idx_document_chunks_embedding_hnsw "
            "ON document_chunks USING hnsw (embedding vector_cosine_ops);"
        ),
        """
        CREATE TABLE IF NOT EXISTS agent_runs (
            run_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            status TEXT NOT NULL,
            model_used TEXT NOT NULL,
            prompt TEXT NOT NULL,
            response_json JSONB,
            checkpoint_json JSONB,
            idempotency_key TEXT,
            total_cost_micro_usd BIGINT NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_agent_runs_tenant_created "
            "ON agent_runs(tenant_id, created_at DESC);"
        ),
        (
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_runs_tenant_idempotency "
            "ON agent_runs(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;"
        ),
        """
        CREATE TABLE IF NOT EXISTS tool_approvals (
            approval_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES agent_runs(run_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            tool_name TEXT NOT NULL,
            canonical_args_json JSONB NOT NULL,
            args_sha256 TEXT NOT NULL,
            hmac_token TEXT NOT NULL,
            status TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            decided_by TEXT,
            decision_reason TEXT,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            decided_at TIMESTAMPTZ
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_tool_approvals_tenant_status "
            "ON tool_approvals(tenant_id, status);"
        ),
        """
        CREATE TABLE IF NOT EXISTS cost_ledger (
            entry_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            agent_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            input_tokens INTEGER NOT NULL,
            output_tokens INTEGER NOT NULL,
            cached_tokens INTEGER NOT NULL DEFAULT 0,
            cost_micro_usd BIGINT NOT NULL,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            was_fallback BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_cost_ledger_tenant_created "
            "ON cost_ledger(tenant_id, created_at DESC);"
        ),
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            run_id TEXT,
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            payload_json JSONB NOT NULL,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        (
            "CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_run "
            "ON audit_events(tenant_id, run_id, created_at);"
        ),
        """
        CREATE TABLE IF NOT EXISTS customers (
            customer_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            company_name TEXT NOT NULL,
            segment TEXT NOT NULL,
            country TEXT NOT NULL,
            annual_contract_value_eur INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_customers_tenant ON customers(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS sales (
            sale_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(customer_id) ON DELETE CASCADE,
            quarter TEXT NOT NULL,
            amount_eur INTEGER NOT NULL,
            product_line TEXT NOT NULL
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_sales_tenant ON sales(tenant_id);",
        """
        CREATE TABLE IF NOT EXISTS credit_notes (
            credit_note_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
            customer_id TEXT NOT NULL REFERENCES customers(customer_id) ON DELETE CASCADE,
            company_name TEXT NOT NULL,
            amount_eur DOUBLE PRECISION NOT NULL,
            reason TEXT NOT NULL,
            approved_by_token TEXT,
            status TEXT NOT NULL DEFAULT 'issued',
            created_at TIMESTAMPTZ NOT NULL
        );
        """.strip(),
        "CREATE INDEX IF NOT EXISTS idx_credit_notes_tenant ON credit_notes(tenant_id);",
    ]

    for table in POSTGRES_RLS_TABLES:
        statements.append(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        statements.append(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        statements.append(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
        if table == "api_keys":
            using_clause = (
                "tenant_id = current_setting('app.current_tenant_id', true) "
                "OR current_setting('app.auth_lookup', true) = 'on'"
            )
        else:
            using_clause = "tenant_id = current_setting('app.current_tenant_id', true)"
        check_clause = "tenant_id = current_setting('app.current_tenant_id', true)"
        statements.append(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({using_clause}) WITH CHECK ({check_clause});"
        )

    return statements


def render_postgres_ddl_sql(*, embedding_dim: int = 256) -> str:
    """Render the full PostgreSQL migration script as a single SQL string."""
    return "\n\n".join(build_postgres_ddl(embedding_dim=embedding_dim)) + "\n"
