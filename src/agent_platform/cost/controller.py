"""Tenant budget enforcement, cost ledger accounting, and usage aggregation."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from agent_platform.auth.models import TenantQuota, utc_now, validate_tenant_id
from agent_platform.cost.pricing import PricingCatalog, micro_usd_to_usd
from agent_platform.storage.repositories import (
    CostLedgerEntry,
    CostLedgerRepository,
    TenantRepository,
)


class BudgetError(Exception):
    """Base error raised when a tenant or run cost cap would be exceeded."""

    status_code: int = 429

    def __init__(
        self,
        message: str,
        *,
        error_code: str,
        tenant_id: str,
        spent_micro_usd: int,
        limit_micro_usd: int,
        estimated_micro_usd: int = 0,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.tenant_id = tenant_id
        self.spent_micro_usd = spent_micro_usd
        self.limit_micro_usd = limit_micro_usd
        self.estimated_micro_usd = estimated_micro_usd


class QuotaExceededError(BudgetError):
    """Raised when a tenant exceeds its daily or monthly cost quota."""

    def __init__(
        self,
        *,
        tenant_id: str,
        period: Literal["day", "month"],
        spent_micro_usd: int,
        limit_micro_usd: int,
        estimated_micro_usd: int = 0,
    ) -> None:
        self.period = period
        super().__init__(
            (
                f"Tenant '{tenant_id}' exceeded {period}ly budget quota "
                f"(spent={spent_micro_usd}, estimated={estimated_micro_usd}, "
                f"limit={limit_micro_usd} micro-USD)"
            ),
            error_code="quota_exceeded",
            tenant_id=tenant_id,
            spent_micro_usd=spent_micro_usd,
            limit_micro_usd=limit_micro_usd,
            estimated_micro_usd=estimated_micro_usd,
        )


class RunBudgetExceededError(BudgetError):
    """Raised when a single run exceeds its configured `max_cost_usd` ceiling."""

    def __init__(
        self,
        *,
        tenant_id: str,
        run_id: str,
        spent_micro_usd: int,
        limit_micro_usd: int,
        estimated_micro_usd: int = 0,
    ) -> None:
        self.run_id = run_id
        super().__init__(
            (
                f"Run '{run_id}' for tenant '{tenant_id}' exceeded per-run cost cap "
                f"(spent={spent_micro_usd}, estimated={estimated_micro_usd}, "
                f"limit={limit_micro_usd} micro-USD)"
            ),
            error_code="run_budget_exceeded",
            tenant_id=tenant_id,
            spent_micro_usd=spent_micro_usd,
            limit_micro_usd=limit_micro_usd,
            estimated_micro_usd=estimated_micro_usd,
        )


class BudgetAlert(BaseModel):
    """Threshold alert emitted when tenant spend reaches alert or limit level."""

    model_config = ConfigDict(frozen=True)

    period: Literal["day", "month"]
    threshold_pct: int
    consumed_pct: float
    spent_micro_usd: int
    limit_micro_usd: int


class BudgetCheckResult(BaseModel):
    """Pre-flight budget availability evaluation."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    daily_spent_micro_usd: int
    daily_limit_micro_usd: int
    monthly_spent_micro_usd: int
    monthly_limit_micro_usd: int
    alerts: tuple[BudgetAlert, ...] = ()


class CostRecordResult(BaseModel):
    """Result of recording an LLM call into the tenant cost ledger."""

    model_config = ConfigDict(frozen=True)

    entry: CostLedgerEntry
    cost_micro_usd: int
    cost_usd: str
    cost_eur: str
    alerts: tuple[BudgetAlert, ...] = ()


class BreakdownBucket(BaseModel):
    """Aggregated token, call, fallback, and cost totals for a model or agent."""

    model_config = ConfigDict(frozen=True)

    calls: int
    fallback_calls: int
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    cost_micro_usd: int
    cost_usd: str
    cost_eur: str


class UsageSummary(BaseModel):
    """Daily or monthly cost and token summary for a tenant."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    period: Literal["day", "month"]
    period_start: datetime
    total_calls: int
    fallback_calls: int
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    total_cost_micro_usd: int
    total_cost_usd: str
    total_cost_eur: str
    budget_limit_micro_usd: int
    budget_consumed_pct: float
    by_model: dict[str, BreakdownBucket]
    by_agent: dict[str, BreakdownBucket]


def _day_start_utc(now: datetime) -> datetime:
    utc_dt = now.astimezone(UTC)
    return utc_dt.replace(hour=0, minute=0, second=0, microsecond=0)


def _month_start_utc(now: datetime) -> datetime:
    utc_dt = now.astimezone(UTC)
    return utc_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _compute_alerts(
    *,
    daily_spent: int,
    daily_limit: int,
    monthly_spent: int,
    monthly_limit: int,
    alert_threshold_pct: int,
) -> tuple[BudgetAlert, ...]:
    alerts: list[BudgetAlert] = []
    checks: tuple[tuple[Literal["day", "month"], int, int], ...] = (
        ("day", daily_spent, daily_limit),
        ("month", monthly_spent, monthly_limit),
    )
    for period, spent, limit in checks:
        pct = round((spent / limit) * 100.0, 2) if limit > 0 else 100.0
        if pct >= 100.0:
            alerts.append(
                BudgetAlert(
                    period=period,
                    threshold_pct=100,
                    consumed_pct=pct,
                    spent_micro_usd=spent,
                    limit_micro_usd=limit,
                )
            )
        elif pct >= float(alert_threshold_pct):
            alerts.append(
                BudgetAlert(
                    period=period,
                    threshold_pct=alert_threshold_pct,
                    consumed_pct=pct,
                    spent_micro_usd=spent,
                    limit_micro_usd=limit,
                )
            )
    return tuple(alerts)


class CostController:
    """Enforces pre-flight tenant/run cost caps and records immutable ledger rows."""

    def __init__(
        self,
        *,
        tenants: TenantRepository,
        ledger: CostLedgerRepository,
        pricing: PricingCatalog,
        default_daily_budget_micro_usd: int = 5_000_000,
        default_monthly_budget_micro_usd: int = 50_000_000,
        default_max_run_cost_micro_usd: int = 500_000,
        default_alert_threshold_pct: int = 80,
    ) -> None:
        self._tenants = tenants
        self._ledger = ledger
        self._pricing = pricing
        self._default_daily = default_daily_budget_micro_usd
        self._default_monthly = default_monthly_budget_micro_usd
        self._default_max_run = default_max_run_cost_micro_usd
        self._default_alert_pct = default_alert_threshold_pct

    @property
    def pricing(self) -> PricingCatalog:
        return self._pricing

    @property
    def ledger(self) -> CostLedgerRepository:
        return self._ledger

    def _effective_quota(self, tenant_id: str) -> TenantQuota:
        validated = validate_tenant_id(tenant_id)
        stored = self._tenants.get_quota(validated)
        if stored is not None:
            return stored
        return TenantQuota(
            tenant_id=validated,
            daily_budget_micro_usd=self._default_daily,
            monthly_budget_micro_usd=self._default_monthly,
            max_run_cost_micro_usd=self._default_max_run,
            alert_threshold_pct=self._default_alert_pct,
        )

    def check_budget_available(
        self,
        tenant_id: str,
        estimated_micro_usd: int,
        *,
        run_id: str | None = None,
        run_spent_micro_usd: int = 0,
        max_run_cost_micro_usd: int | None = None,
        now: datetime | None = None,
    ) -> BudgetCheckResult:
        """Perform pre-flight daily, monthly, and per-run budget verification."""
        if estimated_micro_usd < 0 or run_spent_micro_usd < 0:
            raise ValueError("Budget values cannot be negative")

        current = now or utc_now()
        quota = self._effective_quota(tenant_id)
        effective_run_cap = (
            min(max_run_cost_micro_usd, quota.max_run_cost_micro_usd)
            if max_run_cost_micro_usd is not None
            else quota.max_run_cost_micro_usd
        )
        if run_spent_micro_usd + estimated_micro_usd > effective_run_cap:
            raise RunBudgetExceededError(
                tenant_id=quota.tenant_id,
                run_id=run_id or "unspecified",
                spent_micro_usd=run_spent_micro_usd,
                limit_micro_usd=effective_run_cap,
                estimated_micro_usd=estimated_micro_usd,
            )

        daily_spent = self._ledger.sum_cost_micro_usd(
            quota.tenant_id, since=_day_start_utc(current)
        )
        if daily_spent + estimated_micro_usd > quota.daily_budget_micro_usd:
            raise QuotaExceededError(
                tenant_id=quota.tenant_id,
                period="day",
                spent_micro_usd=daily_spent,
                limit_micro_usd=quota.daily_budget_micro_usd,
                estimated_micro_usd=estimated_micro_usd,
            )

        monthly_spent = self._ledger.sum_cost_micro_usd(
            quota.tenant_id, since=_month_start_utc(current)
        )
        if monthly_spent + estimated_micro_usd > quota.monthly_budget_micro_usd:
            raise QuotaExceededError(
                tenant_id=quota.tenant_id,
                period="month",
                spent_micro_usd=monthly_spent,
                limit_micro_usd=quota.monthly_budget_micro_usd,
                estimated_micro_usd=estimated_micro_usd,
            )

        alerts = _compute_alerts(
            daily_spent=daily_spent,
            daily_limit=quota.daily_budget_micro_usd,
            monthly_spent=monthly_spent,
            monthly_limit=quota.monthly_budget_micro_usd,
            alert_threshold_pct=quota.alert_threshold_pct,
        )
        return BudgetCheckResult(
            tenant_id=quota.tenant_id,
            daily_spent_micro_usd=daily_spent,
            daily_limit_micro_usd=quota.daily_budget_micro_usd,
            monthly_spent_micro_usd=monthly_spent,
            monthly_limit_micro_usd=quota.monthly_budget_micro_usd,
            alerts=alerts,
        )

    def record_usage(
        self,
        *,
        tenant_id: str,
        run_id: str,
        agent_id: str,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        latency_ms: int = 0,
        was_fallback: bool = False,
        now: datetime | None = None,
    ) -> CostRecordResult:
        """Compute exact micro-USD cost, persist an immutable ledger entry, and check alerts."""
        current = now or utc_now()
        validated_tenant = validate_tenant_id(tenant_id)
        model_spec = (
            model if ":" in model and model.startswith(f"{provider}:") else f"{provider}:{model}"
        )
        cost_micro_usd = self._pricing.calculate_cost_micro_usd(
            model_spec=model_spec,
            provider=provider,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
        )

        entry = CostLedgerEntry(
            entry_id=f"cost_{uuid.uuid4().hex[:16]}",
            run_id=run_id,
            tenant_id=validated_tenant,
            agent_id=agent_id,
            provider=provider,
            model=model_spec,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cache_read_tokens + cache_write_tokens,
            cost_micro_usd=cost_micro_usd,
            latency_ms=max(0, latency_ms),
            was_fallback=was_fallback,
            created_at=current,
        )
        self._ledger.append_entry(validated_tenant, entry)

        quota = self._effective_quota(validated_tenant)
        daily_spent = self._ledger.sum_cost_micro_usd(
            validated_tenant, since=_day_start_utc(current)
        )
        monthly_spent = self._ledger.sum_cost_micro_usd(
            validated_tenant, since=_month_start_utc(current)
        )
        alerts = _compute_alerts(
            daily_spent=daily_spent,
            daily_limit=quota.daily_budget_micro_usd,
            monthly_spent=monthly_spent,
            monthly_limit=quota.monthly_budget_micro_usd,
            alert_threshold_pct=quota.alert_threshold_pct,
        )

        return CostRecordResult(
            entry=entry,
            cost_micro_usd=cost_micro_usd,
            cost_usd=str(micro_usd_to_usd(cost_micro_usd)),
            cost_eur=str(self._pricing.to_eur(cost_micro_usd)),
            alerts=alerts,
        )

    def get_usage_summary(
        self,
        tenant_id: str,
        *,
        period: Literal["day", "month"] = "day",
        now: datetime | None = None,
    ) -> UsageSummary:
        """Aggregate tenant tokens, calls, fallbacks, and spend by model and agent."""
        current = now or utc_now()
        quota = self._effective_quota(tenant_id)
        period_start = _day_start_utc(current) if period == "day" else _month_start_utc(current)
        budget_limit = (
            quota.daily_budget_micro_usd if period == "day" else quota.monthly_budget_micro_usd
        )
        entries = self._ledger.list_entries(quota.tenant_id, since=period_start, limit=10_000)

        total_calls = len(entries)
        fallback_calls = sum(1 for item in entries if item.was_fallback)
        total_input = sum(item.input_tokens for item in entries)
        total_output = sum(item.output_tokens for item in entries)
        total_cached = sum(item.cached_tokens for item in entries)
        total_cost = sum(item.cost_micro_usd for item in entries)

        by_model_groups: dict[str, list[CostLedgerEntry]] = defaultdict(list)
        by_agent_groups: dict[str, list[CostLedgerEntry]] = defaultdict(list)
        for item in entries:
            by_model_groups[item.model].append(item)
            by_agent_groups[item.agent_id].append(item)

        def _build_buckets(
            groups: dict[str, list[CostLedgerEntry]],
        ) -> dict[str, BreakdownBucket]:
            result: dict[str, BreakdownBucket] = {}
            for key, rows in sorted(groups.items()):
                cost = sum(r.cost_micro_usd for r in rows)
                result[key] = BreakdownBucket(
                    calls=len(rows),
                    fallback_calls=sum(1 for r in rows if r.was_fallback),
                    input_tokens=sum(r.input_tokens for r in rows),
                    output_tokens=sum(r.output_tokens for r in rows),
                    cached_tokens=sum(r.cached_tokens for r in rows),
                    cost_micro_usd=cost,
                    cost_usd=str(micro_usd_to_usd(cost)),
                    cost_eur=str(self._pricing.to_eur(cost)),
                )
            return result

        consumed_pct = round((total_cost / budget_limit) * 100.0, 2) if budget_limit > 0 else 100.0
        return UsageSummary(
            tenant_id=quota.tenant_id,
            period=period,
            period_start=period_start,
            total_calls=total_calls,
            fallback_calls=fallback_calls,
            input_tokens=total_input,
            output_tokens=total_output,
            cached_tokens=total_cached,
            total_cost_micro_usd=total_cost,
            total_cost_usd=str(micro_usd_to_usd(total_cost)),
            total_cost_eur=str(self._pricing.to_eur(total_cost)),
            budget_limit_micro_usd=budget_limit,
            budget_consumed_pct=consumed_pct,
            by_model=_build_buckets(by_model_groups),
            by_agent=_build_buckets(by_agent_groups),
        )

    def update_budget(
        self,
        tenant_id: str,
        *,
        daily_budget_micro_usd: int | None = None,
        monthly_budget_micro_usd: int | None = None,
        max_run_cost_micro_usd: int | None = None,
        alert_threshold_pct: int | None = None,
    ) -> TenantQuota:
        """Update tenant cost ceilings and alert threshold with consistency checks."""
        current_quota = self._effective_quota(tenant_id)
        new_daily = (
            daily_budget_micro_usd
            if daily_budget_micro_usd is not None
            else current_quota.daily_budget_micro_usd
        )
        new_monthly = (
            monthly_budget_micro_usd
            if monthly_budget_micro_usd is not None
            else current_quota.monthly_budget_micro_usd
        )
        new_max_run = (
            max_run_cost_micro_usd
            if max_run_cost_micro_usd is not None
            else current_quota.max_run_cost_micro_usd
        )
        new_alert = (
            alert_threshold_pct
            if alert_threshold_pct is not None
            else current_quota.alert_threshold_pct
        )
        if new_daily > new_monthly:
            raise ValueError("daily_budget_micro_usd cannot exceed monthly_budget_micro_usd")
        if new_max_run > new_daily:
            raise ValueError("max_run_cost_micro_usd cannot exceed daily_budget_micro_usd")

        updated = current_quota.model_copy(
            update={
                "daily_budget_micro_usd": new_daily,
                "monthly_budget_micro_usd": new_monthly,
                "max_run_cost_micro_usd": new_max_run,
                "alert_threshold_pct": new_alert,
                "updated_at": utc_now(),
            }
        )
        return self._tenants.upsert_quota(updated)
