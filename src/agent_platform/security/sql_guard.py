"""AST-based SQLGuard using sqlglot with strict read-only allow-list and tenant scoping."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

import sqlglot
from pydantic import BaseModel, ConfigDict
from sqlglot import exp
from sqlglot.errors import SqlglotError

from agent_platform.auth.models import validate_tenant_id

DEFAULT_ALLOWED_TABLES: frozenset[str] = frozenset({"customers", "sales"})

_BLOCKED_FUNCTIONS: frozenset[str] = frozenset(
    {
        "copy",
        "dblink",
        "dblink_exec",
        "eval",
        "exec",
        "load_extension",
        "lo_export",
        "lo_import",
        "pg_ls_dir",
        "pg_read_binary_file",
        "pg_read_file",
        "pg_sleep",
        "query_to_xml",
        "randomblob",
        "sleep",
        "zeroblob",
    }
)

_FORBIDDEN_EXPRESSIONS: tuple[type[exp.Expr], ...] = (
    exp.Alter,
    exp.Command,
    exp.Commit,
    exp.Copy,
    exp.Create,
    exp.Delete,
    exp.Drop,
    exp.Grant,
    exp.Insert,
    exp.Into,
    exp.Merge,
    exp.Pragma,
    exp.Revoke,
    exp.Rollback,
    exp.Set,
    exp.Transaction,
    exp.Update,
    exp.Use,
)

_FORBIDDEN_RAW_KEYWORDS_RE = re.compile(
    r"\b(?:attach|detach|pragma|vacuum|reindex|load_extension)\b",
    re.IGNORECASE,
)


class SQLSecurityError(Exception):
    """Raised when an analytical SQL query violates read-only or tenant isolation rules."""

    status_code: int = 403
    error_code: str = "sql_policy_violation"

    def __init__(self, message: str, *, error_code: str = "sql_policy_violation") -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


class ValidatedSQL(BaseModel):
    """Sanitized, tenant-bound parameterized read-only SQL ready for execution."""

    model_config = ConfigDict(frozen=True)

    sql: str
    params: tuple[str, ...]
    tables: tuple[str, ...]
    limit_applied: int


_UNICODE_DASHES: frozenset[str] = frozenset({"\u2013", "\u2014", "\u2015", "\u2212"})


def _contains_sql_comment_outside_strings(sql: str) -> bool:
    in_single = False
    in_double = False
    idx = 0
    length = len(sql)
    while idx < length:
        ch = sql[idx]
        nxt = sql[idx + 1] if idx + 1 < length else ""
        if ch == "'" and not in_double:
            if in_single and nxt == "'":
                idx += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            not in_single
            and not in_double
            and (
                (ch == "-" and nxt == "-")
                or (ch == "/" and nxt == "*")
                or ch == "#"
                or ch in _UNICODE_DASHES
            )
        ):
            return True
        idx += 1
    return False


def _contains_invisible_cf_outside_strings(sql: str) -> bool:
    in_single = False
    in_double = False
    idx = 0
    length = len(sql)
    while idx < length:
        ch = sql[idx]
        nxt = sql[idx + 1] if idx + 1 < length else ""
        if ch == "'" and not in_double:
            if in_single and nxt == "'":
                idx += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double and unicodedata.category(ch) == "Cf":
            return True
        idx += 1
    return False


def _is_constant_tautology(node: exp.Expr) -> bool:
    if (
        isinstance(node, exp.EQ)
        and isinstance(node.this, exp.Literal)
        and isinstance(node.expression, exp.Literal)
    ):
        return str(node.this.this) == str(node.expression.this)
    return False


def _direct_physical_tables(select_node: exp.Select, cte_names: set[str]) -> list[tuple[str, str]]:
    """Return `(table_name, qualifier)` pairs directly bound to FROM/JOIN of `select_node`."""
    found: list[tuple[str, str]] = []

    def _collect_source(source: exp.Expr | None) -> None:
        if isinstance(source, exp.Table):
            table_name = source.name.lower()
            if table_name not in cte_names:
                qualifier = source.alias or source.name
                found.append((table_name, qualifier))

    from_clause = select_node.args.get("from_")
    if isinstance(from_clause, exp.From):
        _collect_source(from_clause.this)

    for join in select_node.args.get("joins") or ():
        if isinstance(join, exp.Join):
            _collect_source(join.this)

    return found


class SQLGuard:
    """AST validator and tenant-filter injector for read-only analytical queries."""

    def __init__(
        self,
        *,
        allowed_tables: Iterable[str] = DEFAULT_ALLOWED_TABLES,
        max_limit: int = 100,
        dialect: str = "sqlite",
    ) -> None:
        self._allowed_tables = frozenset(name.lower() for name in allowed_tables)
        self._max_limit = max(1, max_limit)
        self._dialect = dialect

    def validate_and_scope(self, sql: str, *, tenant_id: str) -> ValidatedSQL:
        """Validate read-only AST invariants and bind every table to `tenant_id`."""
        validated_tenant = validate_tenant_id(tenant_id)
        if _contains_invisible_cf_outside_strings(sql):
            raise SQLSecurityError(
                "Invisible Unicode formatting characters are forbidden in SQL",
                error_code="sql_obfuscation_blocked",
            )
        cleaned = unicodedata.normalize("NFKC", sql).strip()
        if not cleaned:
            raise SQLSecurityError("SQL query must not be empty")

        if _contains_sql_comment_outside_strings(cleaned):
            raise SQLSecurityError("SQL comments are forbidden")

        if _FORBIDDEN_RAW_KEYWORDS_RE.search(cleaned):
            raise SQLSecurityError("Forbidden SQL administrative keyword detected")

        try:
            parsed = sqlglot.parse(cleaned, read=self._dialect)
        except SqlglotError as exc:
            raise SQLSecurityError(f"Invalid SQL syntax: {exc}") from exc

        expressions = [expr for expr in parsed if expr is not None]
        if len(expressions) != 1:
            raise SQLSecurityError("Exactly one SELECT statement is allowed")

        root = expressions[0]
        if not isinstance(root, exp.Select):
            raise SQLSecurityError("Only SELECT / WITH read-only queries are permitted")

        cte_names: set[str] = set()
        for cte in root.find_all(exp.CTE):
            if cte.alias_or_name:
                cte_names.add(cte.alias_or_name.lower())

        referenced_tables: set[str] = set()
        for node in root.walk():
            if node.comments:
                raise SQLSecurityError("SQL comments are forbidden")
            if isinstance(node, _FORBIDDEN_EXPRESSIONS):
                raise SQLSecurityError(f"Disallowed SQL operation: {type(node).__name__}")
            if isinstance(node, (exp.Placeholder, exp.Parameter)):
                raise SQLSecurityError("Client-supplied SQL placeholders are not permitted")
            if _is_constant_tautology(node):
                raise SQLSecurityError("Constant boolean tautology detected in SQL predicate")

            if isinstance(node, exp.Anonymous) and node.name.lower() in _BLOCKED_FUNCTIONS:
                raise SQLSecurityError(f"Blocked SQL function: {node.name}")
            if isinstance(node, exp.Func) and node.sql_name().lower() in _BLOCKED_FUNCTIONS:
                raise SQLSecurityError(f"Blocked SQL function: {node.sql_name()}")

            if isinstance(node, exp.Table):
                table_name = node.name.lower()
                if table_name in cte_names:
                    continue
                if node.db or node.catalog:
                    raise SQLSecurityError(
                        f"Cross-schema table access is forbidden: '{node.sql()}'"
                    )
                if table_name not in self._allowed_tables:
                    raise SQLSecurityError(
                        f"Table '{table_name}' is not in the analytical allow-list"
                    )
                referenced_tables.add(table_name)

        if not referenced_tables:
            raise SQLSecurityError("Query must reference at least one allow-listed table")

        # Inject mandatory tenant_id predicate for every referenced physical table in every SELECT
        injected_count = 0
        for select_node in root.find_all(exp.Select):
            tables_in_select = _direct_physical_tables(select_node, cte_names)
            for _table_name, qualifier in tables_in_select:
                tenant_predicate = exp.EQ(
                    this=exp.Column(
                        this=exp.to_identifier("tenant_id"),
                        table=exp.to_identifier(qualifier),
                    ),
                    expression=exp.Placeholder(),
                )
                select_node.where(tenant_predicate, append=True, copy=False)
                injected_count += 1

        # Enforce or clamp top-level LIMIT
        effective_limit = self._max_limit
        limit_node = root.args.get("limit")
        if isinstance(limit_node, exp.Limit) and isinstance(limit_node.expression, exp.Literal):
            try:
                requested = int(limit_node.expression.this)
            except ValueError as exc:
                raise SQLSecurityError("LIMIT must be a positive integer") from exc
            if requested <= 0:
                raise SQLSecurityError("LIMIT must be positive")
            effective_limit = min(requested, self._max_limit)
        elif limit_node is not None:
            raise SQLSecurityError("LIMIT must be a constant positive integer")

        root.set("limit", exp.Limit(expression=exp.Literal.number(effective_limit)))

        final_sql = root.sql(dialect=self._dialect)
        if injected_count == 0:  # pragma: no cover - defensive guard
            raise SQLSecurityError("Failed to bind tenant_id filter to SQL query")

        return ValidatedSQL(
            sql=final_sql,
            params=tuple(validated_tenant for _ in range(injected_count)),
            tables=tuple(sorted(referenced_tables)),
            limit_applied=effective_limit,
        )
