"""Unit tests for PlatformSettings dual-profile validation and secret redaction."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from agent_platform.config import PlatformSettings, clear_settings_cache, get_settings


def _prod_base(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "environment": "production",
        "storage_backend": "postgres",
        "database_url": SecretStr("postgresql://app:secret_val@aurora.internal:5432/platform"),
        "auth_api_key_pepper": SecretStr("prod-pepper-0123456789abcdef0123456789"),
        "auth_jwt_secret": SecretStr("prod-jwt-signing-secret-with-at-least-32-bytes"),
        "hitl_hmac_secret": SecretStr("prod-hitl-hmac-secret-value-strong-enough"),
        "pii_pseudonym_secret": SecretStr("prod-pii-pseudonym-secret-value-strong"),
        "cors_allowed_origins": ["https://platform.example.eu"],
        "llm_default_provider": "bedrock",
        "aws_bedrock_enabled": True,
        "aws_region": "eu-west-1",
    }
    data.update(overrides)
    return data


def test_local_defaults_are_offline_and_redacted() -> None:
    settings = PlatformSettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.environment == "local"
    assert settings.storage_backend == "sqlite"
    assert settings.llm_default_provider == "mock"
    assert settings.aws_region == "eu-west-1"
    assert settings.model_config.get("env_nested_delimiter") == "__"

    summary = settings.public_summary()
    serialized = json.dumps(summary)
    assert "local-dev-" not in serialized
    assert summary["providers_configured"] == {
        "mock": True,
        "anthropic": False,
        "openai": False,
        "bedrock": False,
    }
    assert summary["audit_logging_enabled"] is True
    assert summary["ai_act_art50_enabled"] is True


def test_cross_field_provider_and_storage_validation() -> None:
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        PlatformSettings(_env_file=None, storage_backend="postgres")  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="ANTHROPIC_API_KEY"):
        PlatformSettings(_env_file=None, llm_default_provider="anthropic")  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="OPENAI_API_KEY"):
        PlatformSettings(_env_file=None, llm_default_provider="openai")  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="AWS_BEDROCK_ENABLED"):
        PlatformSettings(_env_file=None, llm_default_provider="bedrock")  # type: ignore[call-arg]

    with pytest.raises(ValidationError, match="AWS_REGION"):
        PlatformSettings(  # type: ignore[call-arg]
            _env_file=None,
            llm_default_provider="bedrock",
            aws_bedrock_enabled=True,
            aws_region="   ",
        )

    with pytest.raises(ValidationError, match="OTEL_OTLP_ENDPOINT"):
        PlatformSettings(_env_file=None, otel_exporter="otlp")  # type: ignore[call-arg]


def test_budget_and_cors_validation() -> None:
    with pytest.raises(ValidationError, match="default_daily_budget_micro_usd"):
        PlatformSettings(  # type: ignore[call-arg]
            _env_file=None,
            default_daily_budget_micro_usd=20_000_000,
            default_monthly_budget_micro_usd=10_000_000,
        )

    with pytest.raises(ValidationError, match="default_max_run_cost_micro_usd"):
        PlatformSettings(  # type: ignore[call-arg]
            _env_file=None,
            default_daily_budget_micro_usd=1_000_000,
            default_max_run_cost_micro_usd=2_000_000,
        )

    with pytest.raises(ValidationError, match="at least one origin"):
        PlatformSettings(_env_file=None, cors_allowed_origins=["   "])  # type: ignore[call-arg]


def test_production_profile_rejects_dev_secrets_short_jwt_and_wildcard_cors() -> None:
    valid = PlatformSettings.model_validate(_prod_base())
    summary = valid.public_summary()
    assert summary["providers_configured"]["bedrock"] is True
    assert summary["database_configured"] is True
    assert "secret_val" not in json.dumps(summary)
    assert "prod-jwt-signing" not in json.dumps(summary)

    with pytest.raises(ValidationError, match="Wildcard CORS"):
        PlatformSettings.model_validate(_prod_base(cors_allowed_origins=["*"]))

    with pytest.raises(ValidationError, match="AUTH_API_KEY_PEPPER"):
        PlatformSettings.model_validate(
            _prod_base(auth_api_key_pepper=SecretStr("local-dev-pepper"))
        )

    with pytest.raises(ValidationError, match="at least 32 bytes"):
        PlatformSettings.model_validate(_prod_base(auth_jwt_secret=SecretStr("too-short-secret")))


def test_get_settings_cache_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "local")
    monkeypatch.setenv("AWS_REGION", "eu-central-1")
    clear_settings_cache()
    first = get_settings()
    second = get_settings()
    assert first is second
    assert first.aws_region == "eu-central-1"
    clear_settings_cache()
