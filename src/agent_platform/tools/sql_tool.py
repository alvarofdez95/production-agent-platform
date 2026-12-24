"""Read-only analytical SQL tool protected by SQLGuard AST and tenant parameter binding."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from agent_platform.auth.models import TenantRecord
from agent_platform.llm.gateway import GatewayContext, ModelGateway
from agent_platform.llm.protocol import LLMMessage
from agent_platform.security.prompt_boundary import EvidenceItem, TrustLevel
from agent_platform.security.sql_guard import SQLGuard
from agent_platform.storage.database import DatabaseBackend
from agent_platform.storage.repositories import TenantRepository
from agent_platform.tools.protocol import ToolContext, ToolOutput


class GeneratedSQLQuery(BaseModel):
    """Structured output model for optional NL -> SQL generation."""

    sql: str = Field(min_length=6)
    rationale: str = Field(default="")


_SEED_CUSTOMERS: tuple[tuple[str, str, str, str, str, int, str], ...] = (
    ("cust_acme_01", "acme", "Iberia Robotics S.L.", "enterprise", "ES", 180000, "active"),
    ("cust_acme_02", "acme", "Norte Logistics S.A.", "mid_market", "ES", 75000, "active"),
    ("cust_beta_01", "beta-corp", "Rhein Energy GmbH", "enterprise", "DE", 320000, "active"),
    ("cust_beta_02", "beta-corp", "Nordic Bio AB", "mid_market", "SE", 95000, "active"),
)

_SEED_SALES: tuple[tuple[str, str, str, str, int, str], ...] = (
    ("sale_acme_01", "acme", "cust_acme_01", "2026-Q3", 92000, "compactifai"),
    ("sale_acme_02", "acme", "cust_acme_01", "2026-Q4", 118000, "agent-platform"),
    ("sale_acme_03", "acme", "cust_acme_02", "2026-Q4", 41000, "agent-platform"),
    ("sale_beta_01", "beta-corp", "cust_beta_01", "2026-Q4", 265000, "sovereign-cloud"),
    ("sale_beta_02", "beta-corp", "cust_beta_02", "2026-Q4", 64000, "compliance-suite"),
)


def seed_demo_business_data(backend: DatabaseBackend) -> None:
    """Idempotently seed multi-tenant `customers` and `sales` rows for demos and tests."""
    tenants = TenantRepository(backend)
    for tenant_id, name in (("acme", "Acme Industrial S.A."), ("beta-corp", "Beta Corp Europe")):
        if tenants.get_tenant(tenant_id) is None:
            tenants.create_tenant(TenantRecord(tenant_id=tenant_id, name=name))

    for customer in _SEED_CUSTOMERS:
        tenant_id = customer[1]
        with backend.tenant_scoped_session(tenant_id) as session:
            session.execute(
                """
                INSERT INTO customers (
                    customer_id, tenant_id, company_name, segment,
                    country, annual_contract_value_eur, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(customer_id) DO NOTHING
                """,
                customer,
            )

    for sale in _SEED_SALES:
        tenant_id = sale[1]
        with backend.tenant_scoped_session(tenant_id) as session:
            session.execute(
                """
                INSERT INTO sales (
                    sale_id, tenant_id, customer_id, quarter, amount_eur, product_line
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sale_id) DO NOTHING
                """,
                sale,
            )


class SQLAnalyticsTool:
    """Executes SQLGuard-validated analytical queries strictly scoped to caller tenant."""

    def __init__(
        self,
        backend: DatabaseBackend,
        *,
        sql_guard: SQLGuard | None = None,
        gateway: ModelGateway | None = None,
        nl_to_sql_model: str = "mock:deterministic-v1",
    ) -> None:
        self._backend = backend
        self._guard = sql_guard or SQLGuard()
        self._gateway = gateway
        self._nl_to_sql_model = nl_to_sql_model

    @property
    def name(self) -> str:
        return "sql_query"

    @property
    def description(self) -> str:
        return (
            "Run read-only analytical SQL queries over tenant-scoped `customers` and `sales` "
            "tables protected by AST validation."
        )

    @property
    def requires_approval(self) -> bool:
        return False

    @property
    def is_write(self) -> bool:
        return False

    @property
    def is_external_sink(self) -> bool:
        return False

    async def _generate_sql_from_question(
        self,
        question: str,
        context: ToolContext,
    ) -> str:
        if self._gateway is None:
            raise ValueError("NL-to-SQL generation requires a configured ModelGateway")
        system_prompt = (
            "Generate a single read-only SQLite/PostgreSQL SELECT query using only tables "
            "`customers(customer_id, company_name, segment, country, annual_contract_value_eur, "
            "status)` and `sales(sale_id, customer_id, quarter, amount_eur, product_line)`. "
            "Do not use comments, placeholders, or write operations."
        )
        gw_result = await self._gateway.generate_structured(
            primary_model=self._nl_to_sql_model,
            system_prompt=system_prompt,
            messages=(LLMMessage(role="user", content=question),),
            response_model=GeneratedSQLQuery,
            context=GatewayContext(
                tenant_id=context.principal.tenant_id,
                run_id=context.run_id,
                agent_id="sql_analytics_tool",
            ),
        )
        return gw_result.response.parsed.sql

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        """Validate SQL (or NL-generated SQL) via SQLGuard and execute scoped to tenant."""
        raw_sql = str(arguments.get("sql", "")).strip()
        question = str(arguments.get("question", "")).strip()
        if not raw_sql:
            if not question:
                raise ValueError("sql_query requires either 'sql' or 'question'")
            raw_sql = await self._generate_sql_from_question(question, context)

        validated = self._guard.validate_and_scope(
            raw_sql,
            tenant_id=context.principal.tenant_id,
        )
        with self._backend.tenant_scoped_session(context.principal.tenant_id) as session:
            rows = session.fetchall(validated.sql, validated.params)

        evidence = EvidenceItem(
            evidence_id="SQL1",
            source=f"sql_analytics:{','.join(validated.tables)}",
            trust_level=TrustLevel.VERIFIED_INTERNAL,
            content=json.dumps(
                {"tables": list(validated.tables), "row_count": len(rows), "rows": rows},
                ensure_ascii=False,
                sort_keys=True,
            ),
            metadata={"row_count": len(rows), "limit_applied": validated.limit_applied},
        )
        return ToolOutput(
            tool_name=self.name,
            succeeded=True,
            data={
                "tenant_id": context.principal.tenant_id,
                "executed_sql": validated.sql,
                "tables": list(validated.tables),
                "row_count": len(rows),
                "rows": rows,
            },
            evidence=(evidence,),
        )
