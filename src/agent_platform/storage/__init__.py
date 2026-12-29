"""Storage layer with local SQLite, PostgreSQL RLS DDL, and tenant-scoped repositories."""

from __future__ import annotations

from agent_platform.storage.database import (
    SET_AUTH_LOOKUP_SQL,
    SET_TENANT_CONTEXT_SQL,
    DatabaseBackend,
    PlatformSession,
    PostgresBackend,
    SQLiteBackend,
    TenantScopedSession,
    create_database_backend,
)
from agent_platform.storage.migrations import (
    CORE_RLS_TABLES,
    POSTGRES_RLS_TABLES,
    build_postgres_ddl,
    build_sqlite_ddl,
    render_postgres_ddl_sql,
)
from agent_platform.storage.repositories import (
    APIKeyRepository,
    ApprovalRecord,
    ApprovalRepository,
    AuditEventRecord,
    AuditEventRepository,
    CostLedgerEntry,
    CostLedgerRepository,
    CreditNoteRecord,
    CreditNoteRepository,
    RunRecord,
    RunRepository,
    StorageAuthStore,
    TenantRepository,
)

__all__ = [
    "CORE_RLS_TABLES",
    "POSTGRES_RLS_TABLES",
    "SET_AUTH_LOOKUP_SQL",
    "SET_TENANT_CONTEXT_SQL",
    "APIKeyRepository",
    "ApprovalRecord",
    "ApprovalRepository",
    "AuditEventRecord",
    "AuditEventRepository",
    "CostLedgerEntry",
    "CostLedgerRepository",
    "CreditNoteRecord",
    "CreditNoteRepository",
    "DatabaseBackend",
    "PlatformSession",
    "PostgresBackend",
    "RunRecord",
    "RunRepository",
    "SQLiteBackend",
    "StorageAuthStore",
    "TenantRepository",
    "TenantScopedSession",
    "build_postgres_ddl",
    "build_sqlite_ddl",
    "create_database_backend",
    "render_postgres_ddl_sql",
]
