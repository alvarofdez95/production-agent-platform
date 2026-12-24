"""Versioned LLM pricing catalog using exact integer micro-USD arithmetic."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

MICRO_USD_PER_USD = 1_000_000
_ONE_MILLION = Decimal(1_000_000)
_SIX_DECIMALS = Decimal("0.000001")


class UnknownModelPricingError(KeyError):
    """Raised when a model is missing from the versioned pricing catalog."""


def _usd_per_1m_to_micro_usd_per_1m(value: Any) -> int:
    decimal_usd = Decimal(str(value))
    if decimal_usd < 0:
        raise ValueError("Pricing rate cannot be negative")
    scaled = (decimal_usd * _ONE_MILLION).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(scaled)


def micro_usd_to_usd(micro_usd: int) -> Decimal:
    """Convert integer micro-USD to exact 6-decimal USD amount."""
    return (Decimal(micro_usd) / _ONE_MILLION).quantize(_SIX_DECIMALS, rounding=ROUND_HALF_UP)


def micro_usd_to_eur(micro_usd: int, *, eur_exchange_rate: Decimal) -> Decimal:
    """Convert integer micro-USD to informative 6-decimal EUR amount."""
    usd = Decimal(micro_usd) / _ONE_MILLION
    return (usd * eur_exchange_rate).quantize(_SIX_DECIMALS, rounding=ROUND_HALF_UP)


class ModelPricing(BaseModel):
    """Per-1M-token rates stored as exact integer micro-USD per 1M tokens."""

    model_config = ConfigDict(frozen=True)

    model_key: str = Field(min_length=3)
    input_micro_usd_per_1m: int = Field(ge=0)
    output_micro_usd_per_1m: int = Field(ge=0)
    cache_read_micro_usd_per_1m: int = Field(ge=0)
    cache_write_micro_usd_per_1m: int = Field(ge=0)

    def calculate_cost_micro_usd(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
    ) -> int:
        """Compute exact rounded integer micro-USD cost without floating-point drift."""
        for label, count in (
            ("input_tokens", input_tokens),
            ("output_tokens", output_tokens),
            ("cache_read_tokens", cache_read_tokens),
            ("cache_write_tokens", cache_write_tokens),
        ):
            if count < 0:
                raise ValueError(f"{label} cannot be negative")

        numerator = (
            input_tokens * self.input_micro_usd_per_1m
            + output_tokens * self.output_micro_usd_per_1m
            + cache_read_tokens * self.cache_read_micro_usd_per_1m
            + cache_write_tokens * self.cache_write_micro_usd_per_1m
        )
        return (numerator + MICRO_USD_PER_USD // 2) // MICRO_USD_PER_USD


class PricingCatalog(BaseModel):
    """Versioned model pricing table loaded from YAML."""

    model_config = ConfigDict(frozen=True)

    version: str
    currency: str = "USD"
    eur_exchange_rate: Decimal = Decimal("0.92")
    models: dict[str, ModelPricing]

    @classmethod
    def from_yaml_text(cls, raw_yaml: str) -> PricingCatalog:
        """Parse and validate a pricing catalog from YAML text."""
        data = yaml.safe_load(raw_yaml)
        if not isinstance(data, dict) or not isinstance(data.get("models"), dict):
            raise ValueError("Invalid pricing catalog YAML structure")

        parsed_models: dict[str, ModelPricing] = {}
        for model_key, rates in data["models"].items():
            if not isinstance(rates, dict):
                raise ValueError(f"Invalid pricing entry for {model_key}")
            key_str = str(model_key)
            parsed_models[key_str] = ModelPricing(
                model_key=key_str,
                input_micro_usd_per_1m=_usd_per_1m_to_micro_usd_per_1m(rates["input_usd_per_1m"]),
                output_micro_usd_per_1m=_usd_per_1m_to_micro_usd_per_1m(rates["output_usd_per_1m"]),
                cache_read_micro_usd_per_1m=_usd_per_1m_to_micro_usd_per_1m(
                    rates.get("cache_read_usd_per_1m", rates["input_usd_per_1m"])
                ),
                cache_write_micro_usd_per_1m=_usd_per_1m_to_micro_usd_per_1m(
                    rates.get("cache_write_usd_per_1m", rates["input_usd_per_1m"])
                ),
            )

        return cls(
            version=str(data.get("version", "unknown")),
            currency=str(data.get("currency", "USD")),
            eur_exchange_rate=Decimal(str(data.get("eur_exchange_rate", "0.92"))),
            models=parsed_models,
        )

    @classmethod
    def from_file(cls, path: Path) -> PricingCatalog:
        """Load a pricing catalog from a YAML file path."""
        return cls.from_yaml_text(path.read_text(encoding="utf-8"))

    def resolve(self, model_spec: str, *, provider: str | None = None) -> ModelPricing:
        """Look up pricing by `provider:model` spec or explicit `(provider, model)`."""
        if model_spec in self.models:
            return self.models[model_spec]
        if provider is not None:
            qualified = f"{provider}:{model_spec}"
            if qualified in self.models:
                return self.models[qualified]
        raise UnknownModelPricingError(f"No pricing entry found for model '{model_spec}'")

    def calculate_cost_micro_usd(
        self,
        *,
        model_spec: str,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        provider: str | None = None,
    ) -> int:
        """Resolve a model and calculate exact cost in integer micro-USD."""
        pricing = self.resolve(model_spec, provider=provider)
        return pricing.calculate_cost_micro_usd(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
        )

    def estimate_cost_micro_usd(
        self,
        *,
        model_spec: str,
        estimated_input_tokens: int,
        estimated_output_tokens: int,
        provider: str | None = None,
    ) -> int:
        """Estimate pre-flight micro-USD cost before invoking an LLM provider."""
        return self.calculate_cost_micro_usd(
            model_spec=model_spec,
            input_tokens=estimated_input_tokens,
            output_tokens=estimated_output_tokens,
            provider=provider,
        )

    def to_eur(self, micro_usd: int) -> Decimal:
        """Convert micro-USD to informative EUR using catalog exchange rate."""
        return micro_usd_to_eur(micro_usd, eur_exchange_rate=self.eur_exchange_rate)


@lru_cache(maxsize=1)
def load_default_pricing_catalog() -> PricingCatalog:
    """Load the bundled wheel pricing catalog (`agent_platform/data/pricing.yaml`)."""
    resource = files("agent_platform").joinpath("data", "pricing.yaml")
    return PricingCatalog.from_yaml_text(resource.read_text(encoding="utf-8"))
