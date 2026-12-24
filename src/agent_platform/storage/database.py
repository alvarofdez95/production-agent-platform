"""Database backends with explicit tenant-scoped transactions and PostgreSQL RLS hooks."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, Protocol

from agent_platform.auth.models import validate_tenant_id
from agent_platform.config import PlatformSettings
from agent_platform.storage.migrations import build_postgres_ddl, build_sqlite_ddl

SET_TENANT_CONTEXT_SQL = "SELECT set_config('app.current_tenant_id', %s, true)"
SET_AUTH_LOOKUP_SQL = "SELECT set_config('app.auth_lookup', 'on', true)"


class _RowCursorProtocol(Protocol):
    @property
    def rowcount(self) -> int: ...

    def fetchone(self) -> Any: ...

    def fetchall(self) -> list[Any]: ...


class _DBConnectionProtocol(Protocol):
    def execute(self, sql: str, params: Sequence[Any] = (), /) -> _RowCursorProtocol: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...

    def close(self) -> None: ...


class PlatformSession:
    """Database transaction wrapper for platform-wide queries (tenants and auth lookup)."""

    def __init__(self, connection: _DBConnectionProtocol, *, placeholder: str = "?") -> None:
        self._conn = connection
        self._placeholder = placeholder

    @property
    def placeholder(self) -> str:
        return self._placeholder

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _RowCursorProtocol:
        translated = self._translate(sql)
        return self._conn.execute(translated, params)

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        row = self.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        rows = self.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def _translate(self, sql: str) -> str:
        if self._placeholder == "?":
            return sql
        return sql.replace("?", self._placeholder)


class TenantScopedSession(PlatformSession):
    """Transaction strictly bound to one validated tenant_id."""

    def __init__(
        self,
        connection: _DBConnectionProtocol,
        *,
        tenant_id: str,
        placeholder: str = "?",
    ) -> None:
        super().__init__(connection, placeholder=placeholder)
        self._tenant_id = validate_tenant_id(tenant_id)

    @property
    def tenant_id(self) -> str:
        return self._tenant_id


class DatabaseBackend(Protocol):
    """Common storage backend contract implemented by SQLite and PostgreSQL backends."""

    def initialize(self) -> None: ...

    def ping(self) -> bool: ...

    def platform_session(
        self, *, auth_lookup: bool = False
    ) -> AbstractContextManager[PlatformSession]: ...

    def tenant_scoped_session(
        self, tenant_id: str
    ) -> AbstractContextManager[TenantScopedSession]: ...

    def close(self) -> None: ...


class SQLiteBackend:
    """Thread-safe local SQLite backend supporting `:memory:` and WAL file databases."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:"
        if not self._is_memory:
            path = Path(self._raw_path)
            path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._raw_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        if not self._is_memory:
            self._conn.execute("PRAGMA journal_mode = WAL;")

    def initialize(self) -> None:
        """Apply all idempotent SQLite tables and indexes."""
        with self._lock:
            for stmt in build_sqlite_ddl():
                self._conn.execute(stmt)
            self._conn.commit()

    def ping(self) -> bool:
        """Check database connectivity."""
        with self._lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return row is not None and int(row[0]) == 1

    @contextmanager
    def platform_session(self, *, auth_lookup: bool = False) -> Iterator[PlatformSession]:
        """Open a platform-scoped transaction."""
        _ = auth_lookup
        with self._lock:
            session = PlatformSession(self._conn, placeholder="?")
            try:
                yield session
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    @contextmanager
    def tenant_scoped_session(self, tenant_id: str) -> Iterator[TenantScopedSession]:
        """Open a transaction explicitly bound to one validated tenant."""
        validated = validate_tenant_id(tenant_id)
        with self._lock:
            session = TenantScopedSession(self._conn, tenant_id=validated, placeholder="?")
            try:
                yield session
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()


class PostgresBackend:
    """PostgreSQL 16 + pgvector backend enforcing session-local Row-Level Security."""

    def __init__(
        self,
        database_url: str,
        *,
        connection_factory: Callable[[str], _DBConnectionProtocol] | None = None,
        embedding_dim: int = 256,
    ) -> None:
        if not database_url.strip():
            raise ValueError("database_url must be non-empty")
        self._database_url = database_url
        self._connection_factory = connection_factory
        self._embedding_dim = embedding_dim

    def _connect(self) -> _DBConnectionProtocol:
        if self._connection_factory is not None:
            return self._connection_factory(self._database_url)
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:  # pragma: no cover - optional runtime dependency
            raise RuntimeError(
                "psycopg is required for STORAGE_BACKEND=postgres. "
                "Install with `uv sync --extra postgres`."
            ) from exc
        conn: _DBConnectionProtocol = psycopg.connect(
            self._database_url,
            row_factory=dict_row,
        )
        return conn

    def initialize(self) -> None:
        """Apply idempotent PostgreSQL tables, pgvector HNSW index, and RLS policies."""
        conn = self._connect()
        try:
            for stmt in build_postgres_ddl(embedding_dim=self._embedding_dim):
                conn.execute(stmt)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def ping(self) -> bool:
        """Verify PostgreSQL connectivity."""
        conn = self._connect()
        try:
            row = conn.execute("SELECT 1 AS ok").fetchone()
            if row is None:
                return False
            if isinstance(row, dict):
                return int(row["ok"]) == 1
            return int(row[0]) == 1
        finally:
            conn.close()

    @contextmanager
    def platform_session(self, *, auth_lookup: bool = False) -> Iterator[PlatformSession]:
        """Open a PostgreSQL platform transaction (enables auth_lookup GUC when needed)."""
        conn = self._connect()
        try:
            if auth_lookup:
                conn.execute(SET_AUTH_LOOKUP_SQL)
            session = PlatformSession(conn, placeholder="%s")
            yield session
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def tenant_scoped_session(self, tenant_id: str) -> Iterator[TenantScopedSession]:
        """Open a PostgreSQL transaction with transaction-local RLS tenant binding."""
        validated = validate_tenant_id(tenant_id)
        conn = self._connect()
        try:
            conn.execute(SET_TENANT_CONTEXT_SQL, (validated,))
            session = TenantScopedSession(conn, tenant_id=validated, placeholder="%s")
            yield session
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def close(self) -> None:
        """No persistent pool to close in per-transaction mode."""
        return None


def create_database_backend(settings: PlatformSettings) -> SQLiteBackend | PostgresBackend:
    """Instantiate the configured storage backend from PlatformSettings."""
    if settings.storage_backend == "postgres":
        assert settings.database_url is not None
        return PostgresBackend(settings.database_url.get_secret_value())
    return SQLiteBackend(settings.sqlite_path)
