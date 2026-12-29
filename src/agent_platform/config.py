"""Typed platform configuration supporting local and AWS production profiles."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from agent_platform import __version__

_LOCAL_DEV_SECRET_PREFIX = "local-dev-"


def _is_secret_configured(value: SecretStr | None) -> bool:
    return value is not None and bool(value.get_secret_value().strip())


class PlatformSettings(BaseSettings):
    """Application settings with strict secret handling and dual-profile validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
    )

    environment: Literal["local", "staging", "production"] = "local"
    service_name: str = "production-agent-platform"
    service_version: str = __version__
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Storage and cache
    storage_backend: Literal["sqlite", "postgres"] = "sqlite"
    sqlite_path: str = ".data/agent_platform.sqlite3"
    database_url: SecretStr | None = None
    redis_url: SecretStr | None = None

    # Authentication and cryptographic secrets
    auth_api_key_pepper: SecretStr = Field(
        default_factory=lambda: SecretStr("local-dev-api-key-pepper-change-in-production")
    )
    auth_jwt_secret: SecretStr = Field(
        default_factory=lambda: SecretStr("local-dev-jwt-secret-key-min-32-bytes-change-me")
    )
    auth_jwt_issuer: str = "production-agent-platform"
    auth_jwt_audience: str = "agent-platform-api"
    auth_jwt_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    hitl_hmac_secret: SecretStr = Field(
        default_factory=lambda: SecretStr("local-dev-hitl-hmac-secret-change-in-production")
    )
    hitl_approval_ttl_seconds: int = Field(default=900, ge=60, le=86400)
    pii_pseudonym_secret: SecretStr = Field(
        default_factory=lambda: SecretStr("local-dev-pii-pseudonym-secret-change-me")
    )

    # HTTP security
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:8000", "http://localhost:8000"]
    )

    # Default tenant limits and budgets (1 USD = 1_000_000 micro-USD)
    default_rate_limit_requests: int = Field(default=60, ge=1)
    default_rate_limit_window_seconds: int = Field(default=60, ge=1)
    default_daily_budget_micro_usd: int = Field(default=5_000_000, ge=1)
    default_monthly_budget_micro_usd: int = Field(default=50_000_000, ge=1)
    default_max_run_cost_micro_usd: int = Field(default=500_000, ge=1)

    # Multi-model LLM defaults
    llm_default_provider: Literal["mock", "anthropic", "openai", "bedrock"] = "mock"
    llm_default_model: str = "mock:deterministic-v1"
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None
    openai_base_url: str | None = None
    aws_region: str = "eu-west-1"
    aws_bedrock_enabled: bool = False
    mcp_server_url: str | None = None

    # Compliance and observability
    audit_logging_enabled: bool = True
    ai_act_art50_enabled: bool = True
    metrics_auth_token: SecretStr | None = None
    otel_exporter: Literal["none", "console", "otlp", "memory"] = "none"
    otel_otlp_endpoint: str | None = None

    @field_validator("cors_allowed_origins")
    @classmethod
    def _clean_cors_origins(cls, origins: list[str]) -> list[str]:
        cleaned = [origin.strip() for origin in origins if origin.strip()]
        if not cleaned:
            raise ValueError("cors_allowed_origins must contain at least one origin")
        return cleaned

    @model_validator(mode="after")
    def _validate_cross_field_rules(self) -> PlatformSettings:
        if self.storage_backend == "postgres" and not _is_secret_configured(self.database_url):
            raise ValueError("DATABASE_URL is required when STORAGE_BACKEND=postgres")

        if self.llm_default_provider == "anthropic" and not _is_secret_configured(
            self.anthropic_api_key
        ):
            raise ValueError("ANTHROPIC_API_KEY is required when LLM_DEFAULT_PROVIDER=anthropic")

        if self.llm_default_provider == "openai" and not _is_secret_configured(self.openai_api_key):
            raise ValueError("OPENAI_API_KEY is required when LLM_DEFAULT_PROVIDER=openai")

        if self.llm_default_provider == "bedrock":
            if not self.aws_bedrock_enabled:
                raise ValueError(
                    "AWS_BEDROCK_ENABLED must be true when LLM_DEFAULT_PROVIDER=bedrock"
                )
            if not self.aws_region.strip():
                raise ValueError("AWS_REGION is required when LLM_DEFAULT_PROVIDER=bedrock")

        if self.default_daily_budget_micro_usd > self.default_monthly_budget_micro_usd:
            raise ValueError(
                "default_daily_budget_micro_usd cannot exceed default_monthly_budget_micro_usd"
            )

        if self.default_max_run_cost_micro_usd > self.default_daily_budget_micro_usd:
            raise ValueError(
                "default_max_run_cost_micro_usd cannot exceed default_daily_budget_micro_usd"
            )

        if self.otel_exporter == "otlp" and not (
            self.otel_otlp_endpoint and self.otel_otlp_endpoint.strip()
        ):
            raise ValueError("OTEL_OTLP_ENDPOINT is required when OTEL_EXPORTER=otlp")

        if self.environment in {"staging", "production"}:
            self._validate_non_local_hardening()

        return self

    def _validate_non_local_hardening(self) -> None:
        if "*" in self.cors_allowed_origins:
            raise ValueError("Wildcard CORS origin '*' is forbidden outside local environment")

        managed_secrets = {
            "AUTH_API_KEY_PEPPER": self.auth_api_key_pepper.get_secret_value(),
            "AUTH_JWT_SECRET": self.auth_jwt_secret.get_secret_value(),
            "HITL_HMAC_SECRET": self.hitl_hmac_secret.get_secret_value(),
            "PII_PSEUDONYM_SECRET": self.pii_pseudonym_secret.get_secret_value(),
        }
        for name, value in managed_secrets.items():
            if not value.strip() or value.startswith(_LOCAL_DEV_SECRET_PREFIX):
                raise ValueError(
                    f"{name} must be overridden with a production secret in {self.environment}"
                )

        if len(self.auth_jwt_secret.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("AUTH_JWT_SECRET must be at least 32 bytes in non-local environments")

    def public_summary(self) -> dict[str, Any]:
        """Return a fully redacted operational summary safe for logs and admin endpoints."""
        return {
            "service_name": self.service_name,
            "service_version": self.service_version,
            "environment": self.environment,
            "storage_backend": self.storage_backend,
            "database_configured": (
                _is_secret_configured(self.database_url)
                if self.storage_backend == "postgres"
                else bool(self.sqlite_path.strip())
            ),
            "redis_configured": _is_secret_configured(self.redis_url),
            "aws_region": self.aws_region,
            "llm_default_provider": self.llm_default_provider,
            "llm_default_model": self.llm_default_model,
            "providers_configured": {
                "mock": True,
                "anthropic": _is_secret_configured(self.anthropic_api_key),
                "openai": _is_secret_configured(self.openai_api_key),
                "bedrock": self.aws_bedrock_enabled,
            },
            "mcp_remote_configured": bool(self.mcp_server_url and self.mcp_server_url.strip()),
            "audit_logging_enabled": self.audit_logging_enabled,
            "ai_act_art50_enabled": self.ai_act_art50_enabled,
            "metrics_auth_configured": _is_secret_configured(self.metrics_auth_token),
            "otel_exporter": self.otel_exporter,
            "cors_allowed_origins": list(self.cors_allowed_origins),
            "default_limits": {
                "rate_limit_requests": self.default_rate_limit_requests,
                "rate_limit_window_seconds": self.default_rate_limit_window_seconds,
                "daily_budget_micro_usd": self.default_daily_budget_micro_usd,
                "monthly_budget_micro_usd": self.default_monthly_budget_micro_usd,
                "max_run_cost_micro_usd": self.default_max_run_cost_micro_usd,
            },
        }


@lru_cache(maxsize=1)
def get_settings() -> PlatformSettings:
    """Return cached settings loaded from environment and optional `.env` file."""
    return PlatformSettings()


def clear_settings_cache() -> None:
    """Clear the cached settings instance (useful in tests)."""
    get_settings.cache_clear()
