"""Unit tests for micro-USD pricing arithmetic, CostController, quotas, and usage summaries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from agent_platform.auth import TenantQuota, TenantRecord
from agent_platform.cost import (
    CostController,
    PricingCatalog,
    QuotaExceededError,
    RunBudgetExceededError,
    UnknownModelPricingError,
    load_default_pricing_catalog,
    micro_usd_to_eur,
    micro_usd_to_usd,
)
from agent_platform.storage import CostLedgerRepository, SQLiteBackend, TenantRepository


def test_pricing_catalog_exact_micro_usd_and_cache_discounts(tmp_path: Path) -> None:
    catalog = load_default_pricing_catalog()
    assert catalog.version == "2026-12"

    # claude-sonnet-4-6: input=$3.00/1M, output=$15.00/1M, cache_read=$0.30/1M, cache_write=$3.75/1M
    cost_claude = catalog.calculate_cost_micro_usd(
        model_spec="anthropic:claude-sonnet-4-6",
        input_tokens=1_000,
        output_tokens=500,
        cache_read_tokens=2_000,
        cache_write_tokens=1_000,
    )
    # 3000 + 7500 + 600 + 3750 = 14_850 micro-USD ($0.014850)
    assert cost_claude == 14_850
    assert micro_usd_to_usd(cost_claude) == Decimal("0.014850")
    assert catalog.to_eur(cost_claude) == Decimal("0.013662")
    assert micro_usd_to_eur(1_000_000, eur_exchange_rate=Decimal("0.92")) == Decimal("0.920000")

    # Bedrock EU Claude with fractional $4.125/1M cache_write rate
    cost_bedrock = catalog.calculate_cost_micro_usd(
        model_spec="bedrock:eu.anthropic.claude-sonnet-4-6",
        input_tokens=1_000,
        output_tokens=1_000,
        cache_read_tokens=1_000,
        cache_write_tokens=1_000,
    )
    # 3300 + 16500 + 330 + 4125 = 24_255 micro-USD
    assert cost_bedrock == 24_255

    # Bedrock Nova Pro with extra colon in model ID
    cost_nova = catalog.calculate_cost_micro_usd(
        model_spec="amazon.nova-pro-v1:0",
        provider="bedrock",
        input_tokens=10_000,
        output_tokens=5_000,
    )
    # 8000 + 16000 = 24_000 micro-USD
    assert cost_nova == 24_000

    # OpenAI gpt-4.1-mini
    cost_mini = catalog.calculate_cost_micro_usd(
        model_spec="openai:gpt-4.1-mini",
        input_tokens=250,
        output_tokens=500,
        cache_read_tokens=1_000,
    )
    # 100 + 800 + 100 = 1_000 micro-USD
    assert cost_mini == 1_000

    with pytest.raises(UnknownModelPricingError):
        catalog.resolve("unknown:model-x")

    with pytest.raises(ValueError, match="cannot be negative"):
        catalog.calculate_cost_micro_usd(
            model_spec="mock:deterministic-v1",
            input_tokens=-1,
            output_tokens=10,
        )

    # Custom catalog file roundtrip & malformed YAML rejection
    custom_file = tmp_path / "pricing.yaml"
    custom_file.write_text(
        (
            "version: 'test'\n"
            "models:\n"
            "  mock:custom:\n"
            "    input_usd_per_1m: 1.0\n"
            "    output_usd_per_1m: 2.0\n"
        ),
        encoding="utf-8",
    )
    loaded = PricingCatalog.from_file(custom_file)
    assert (
        loaded.calculate_cost_micro_usd(
            model_spec="mock:custom", input_tokens=100, output_tokens=100
        )
        == 300
    )

    with pytest.raises(ValueError, match="Invalid pricing catalog"):
        PricingCatalog.from_yaml_text("just-a-string")


def test_cost_controller_quotas_isolation_alerts_and_summaries() -> None:
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        tenants = TenantRepository(backend)
        ledger = CostLedgerRepository(backend)
        tenants.create_tenant(
            TenantRecord(tenant_id="acme", name="Acme"),
            quota=TenantQuota(
                tenant_id="acme",
                daily_budget_micro_usd=20_000,
                monthly_budget_micro_usd=50_000,
                max_run_cost_micro_usd=18_000,
                alert_threshold_pct=80,
            ),
        )
        tenants.create_tenant(
            TenantRecord(tenant_id="beta-corp", name="Beta Corp"),
            quota=TenantQuota(
                tenant_id="beta-corp",
                daily_budget_micro_usd=100_000,
                monthly_budget_micro_usd=500_000,
                max_run_cost_micro_usd=50_000,
            ),
        )

        controller = CostController(
            tenants=tenants,
            ledger=ledger,
            pricing=load_default_pricing_catalog(),
        )
        now = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)

        # Record 17_000 micro-USD for acme (85% of daily cap -> triggers 80% alert)
        # claude-sonnet-4-6: 1_000 in (3_000) + 900 out (13_500) + 500 cache_read (150) -> 16_650
        rec1 = controller.record_usage(
            tenant_id="acme",
            run_id="run-1",
            agent_id="research_analyst",
            provider="anthropic",
            model="claude-sonnet-4-6",
            input_tokens=1_000,
            output_tokens=900,
            cache_read_tokens=500,
            latency_ms=420,
            was_fallback=False,
            now=now,
        )
        assert rec1.cost_micro_usd == 16_650
        assert any(a.period == "day" and a.threshold_pct == 80 for a in rec1.alerts)

        # Next call pushing acme over 20_000 daily budget raises QuotaExceededError
        with pytest.raises(QuotaExceededError) as exc_info:
            controller.check_budget_available("acme", 4_000, run_id="run-2", now=now)
        assert exc_info.value.period == "day"
        assert exc_info.value.status_code == 429

        # beta-corp is completely unaffected by acme exhausting its daily quota
        beta_check = controller.check_budget_available(
            "beta-corp", 10_000, run_id="run-b1", now=now
        )
        assert beta_check.daily_spent_micro_usd == 0

        # Per-run cap enforcement
        with pytest.raises(RunBudgetExceededError) as run_exc:
            controller.check_budget_available(
                "beta-corp",
                5_000,
                run_id="run-b2",
                run_spent_micro_usd=6_000,
                max_run_cost_micro_usd=10_000,
                now=now,
            )
        assert run_exc.value.run_id == "run-b2"

        # Monthly cap enforcement across previous days in the same month
        earlier_this_month = now - timedelta(days=3)
        controller.record_usage(
            tenant_id="acme",
            run_id="run-old",
            agent_id="operations_copilot",
            provider="openai",
            model="gpt-4.1",
            input_tokens=10_000,  # 20_000
            output_tokens=1_000,  # 8_000 -> 28_000 total
            was_fallback=True,
            now=earlier_this_month,
        )
        # Daily spend is still 16_650 (under 20_000), monthly spend is 44_650 (limit 50_000)
        # Estimating 3_000 fits daily (19_650 <= 20_000) and monthly (47_650 <= 50_000)
        ok_check = controller.check_budget_available("acme", 3_000, run_id="run-3", now=now)
        assert ok_check.monthly_spent_micro_usd == 44_650

        # Raise daily cap above monthly remainder to trigger monthly quota error cleanly
        controller.update_budget("acme", daily_budget_micro_usd=30_000, alert_threshold_pct=75)
        with pytest.raises(QuotaExceededError) as month_exc:
            controller.check_budget_available("acme", 6_000, run_id="run-4", now=now)
        assert month_exc.value.period == "month"

        # Usage summary breakdown by model and agent
        monthly_summary = controller.get_usage_summary("acme", period="month", now=now)
        assert monthly_summary.total_calls == 2
        assert monthly_summary.fallback_calls == 1
        assert monthly_summary.total_cost_micro_usd == 44_650
        assert set(monthly_summary.by_model.keys()) == {
            "anthropic:claude-sonnet-4-6",
            "openai:gpt-4.1",
        }
        assert set(monthly_summary.by_agent.keys()) == {
            "operations_copilot",
            "research_analyst",
        }
        assert monthly_summary.by_model["openai:gpt-4.1"].fallback_calls == 1

        # Invalid budget updates rejected
        with pytest.raises(ValueError, match="monthly_budget_micro_usd"):
            controller.update_budget(
                "acme",
                daily_budget_micro_usd=60_000,
                monthly_budget_micro_usd=50_000,
            )
        with pytest.raises(ValueError, match="daily_budget_micro_usd"):
            controller.update_budget(
                "acme",
                daily_budget_micro_usd=10_000,
                max_run_cost_micro_usd=15_000,
            )
    finally:
        backend.close()
