"""Command-line interface for production-agent-platform administration."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Literal

from pydantic import ValidationError

from agent_platform import __version__
from agent_platform.auth.keys import generate_api_key
from agent_platform.auth.models import Role, TenantQuota, TenantRecord
from agent_platform.config import PlatformSettings, clear_settings_cache, get_settings
from agent_platform.cost import CostController, load_default_pricing_catalog
from agent_platform.storage.database import create_database_backend
from agent_platform.storage.migrations import render_postgres_ddl_sql
from agent_platform.storage.repositories import (
    APIKeyRepository,
    CostLedgerRepository,
    TenantRepository,
)

_DEMO_TENANTS: tuple[tuple[str, str, str], ...] = (
    ("acme", "Acme Industrial S.A.", "enterprise"),
    ("beta-corp", "Beta Corp Europe", "standard"),
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-platform",
        description="Production multi-tenant AI agent control plane CLI.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Show platform version and exit.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration and print a redacted JSON summary.",
    )

    subparsers = parser.add_subparsers(dest="command")

    init_parser = subparsers.add_parser(
        "init-db",
        help="Initialize storage tables and optional demo tenants.",
    )
    init_parser.add_argument(
        "--seed-demo-tenants",
        action="store_true",
        help="Seed demo tenants (acme and beta-corp) with default quotas.",
    )
    init_parser.add_argument(
        "--print-postgres-ddl",
        action="store_true",
        help="Print the idempotent PostgreSQL 16 + pgvector + RLS DDL script and exit.",
    )

    key_parser = subparsers.add_parser(
        "create-key",
        help="Issue a new tenant-scoped API key (shown in plaintext once).",
    )
    key_parser.add_argument(
        "--tenant",
        required=True,
        help="Tenant identifier (lowercase alphanumeric, '_' or '-').",
    )
    key_parser.add_argument(
        "--role",
        required=True,
        choices=[role.value for role in Role],
        help="RBAC role assigned to the key.",
    )
    key_parser.add_argument(
        "--name",
        default="cli-issued-key",
        help="Human-readable label for the key.",
    )
    key_parser.add_argument(
        "--mode",
        choices=["live", "test"],
        default="live",
        help="Key prefix mode (pap_live_ or pap_test_).",
    )
    key_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output.",
    )

    cost_parser = subparsers.add_parser(
        "cost-report",
        help="Show daily or monthly token and cost usage for a tenant.",
    )
    cost_parser.add_argument(
        "--tenant",
        required=True,
        help="Tenant identifier.",
    )
    cost_parser.add_argument(
        "--period",
        choices=["day", "month"],
        default="day",
        help="Aggregation period (day or month).",
    )
    cost_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output.",
    )

    serve_parser = subparsers.add_parser(
        "serve",
        help="Start the FastAPI control plane server with Uvicorn.",
    )
    serve_parser.add_argument("--host", default=None, help="Bind host override.")
    serve_parser.add_argument("--port", type=int, default=None, help="Bind port override.")
    serve_parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Seed demo tenants, business SQL rows, and synthetic KB documents on startup.",
    )

    return parser


def _default_quota_for(tenant_id: str, settings: PlatformSettings) -> TenantQuota:
    return TenantQuota(
        tenant_id=tenant_id,
        daily_budget_micro_usd=settings.default_daily_budget_micro_usd,
        monthly_budget_micro_usd=settings.default_monthly_budget_micro_usd,
        max_run_cost_micro_usd=settings.default_max_run_cost_micro_usd,
        rate_limit_requests=settings.default_rate_limit_requests,
        rate_limit_window_seconds=settings.default_rate_limit_window_seconds,
        allowed_models=(settings.llm_default_model,),
    )


def _cmd_check_config() -> int:
    clear_settings_cache()
    try:
        settings = get_settings()
    except ValidationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(settings.public_summary(), indent=2, sort_keys=True))
    return 0


def _cmd_init_db(*, seed_demo_tenants: bool, print_postgres_ddl: bool) -> int:
    if print_postgres_ddl:
        print(render_postgres_ddl_sql(), end="")
        return 0

    clear_settings_cache()
    settings = get_settings()
    backend = create_database_backend(settings)
    try:
        backend.initialize()
        if seed_demo_tenants:
            tenants = TenantRepository(backend)
            for tenant_id, name, tier in _DEMO_TENANTS:
                tenants.create_tenant(
                    TenantRecord(tenant_id=tenant_id, name=name, budget_tier=tier),
                    quota=_default_quota_for(tenant_id, settings),
                )
        summary = {
            "status": "initialized",
            "storage_backend": settings.storage_backend,
            "seeded_demo_tenants": [item[0] for item in _DEMO_TENANTS] if seed_demo_tenants else [],
        }
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        backend.close()


def _cmd_create_key(
    *,
    tenant_id: str,
    role_name: str,
    name: str,
    mode: Literal["live", "test"],
    as_json: bool,
) -> int:
    clear_settings_cache()
    settings = get_settings()
    role = Role(role_name)
    backend = create_database_backend(settings)
    try:
        backend.initialize()
        tenants = TenantRepository(backend)
        if tenants.get_tenant(tenant_id) is None:
            tenants.create_tenant(
                TenantRecord(tenant_id=tenant_id, name=tenant_id),
                quota=_default_quota_for(tenant_id, settings),
            )

        issued = generate_api_key(
            tenant_id=tenant_id,
            name=name,
            role=role,
            pepper=settings.auth_api_key_pepper.get_secret_value(),
            mode=mode,
        )
        APIKeyRepository(backend).store_key(issued.record)

        payload = {
            "key_id": issued.record.key_id,
            "tenant_id": issued.record.tenant_id,
            "role": issued.record.role.value,
            "name": issued.record.name,
            "prefix": issued.record.prefix,
            "api_key": issued.plaintext_key,
            "warning": "Store this API key securely now. It will never be shown again.",
        }
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Tenant:  {payload['tenant_id']}")
            print(f"Role:    {payload['role']}")
            print(f"Key ID:  {payload['key_id']}")
            print(f"API Key: {payload['api_key']}")
            print("Warning: Store this API key securely now. It will never be shown again.")
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        backend.close()


def _cmd_cost_report(
    *,
    tenant_id: str,
    period: Literal["day", "month"],
    as_json: bool,
) -> int:
    clear_settings_cache()
    settings = get_settings()
    backend = create_database_backend(settings)
    try:
        backend.initialize()
        controller = CostController(
            tenants=TenantRepository(backend),
            ledger=CostLedgerRepository(backend),
            pricing=load_default_pricing_catalog(),
            default_daily_budget_micro_usd=settings.default_daily_budget_micro_usd,
            default_monthly_budget_micro_usd=settings.default_monthly_budget_micro_usd,
            default_max_run_cost_micro_usd=settings.default_max_run_cost_micro_usd,
        )
        summary = controller.get_usage_summary(tenant_id, period=period)
        if as_json:
            print(summary.model_dump_json(indent=2))
        else:
            print(f"Tenant:   {summary.tenant_id} ({summary.period})")
            print(f"Calls:    {summary.total_calls} (fallbacks: {summary.fallback_calls})")
            print(
                f"Tokens:   in={summary.input_tokens} out={summary.output_tokens} "
                f"cached={summary.cached_tokens}"
            )
            print(
                f"Cost:     ${summary.total_cost_usd} USD / {summary.total_cost_eur} EUR "
                f"({summary.budget_consumed_pct}% of quota)"
            )
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        backend.close()


def _cmd_serve(*, host: str | None, port: int | None, seed_demo: bool) -> int:
    import uvicorn

    from agent_platform.api import create_app

    clear_settings_cache()
    settings = get_settings()
    app = create_app(settings=settings, seed_demo_data=seed_demo)
    uvicorn.run(
        app,
        host=host or settings.host,
        port=port or settings.port,
        log_level=settings.log_level.lower(),
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"production-agent-platform {__version__}")
        return 0

    if args.check_config:
        return _cmd_check_config()

    if args.command == "init-db":
        return _cmd_init_db(
            seed_demo_tenants=bool(args.seed_demo_tenants),
            print_postgres_ddl=bool(args.print_postgres_ddl),
        )

    if args.command == "create-key":
        mode: Literal["live", "test"] = "live" if args.mode == "live" else "test"
        return _cmd_create_key(
            tenant_id=str(args.tenant),
            role_name=str(args.role),
            name=str(args.name),
            mode=mode,
            as_json=bool(args.as_json),
        )

    if args.command == "cost-report":
        period: Literal["day", "month"] = "day" if args.period == "day" else "month"
        return _cmd_cost_report(
            tenant_id=str(args.tenant),
            period=period,
            as_json=bool(args.as_json),
        )

    if args.command == "serve":
        return _cmd_serve(
            host=str(args.host) if args.host else None,
            port=int(args.port) if args.port is not None else None,
            seed_demo=bool(args.seed_demo),
        )

    parser.print_help()
    return 0
