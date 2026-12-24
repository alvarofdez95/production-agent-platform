"""Unit tests for the agent-platform CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_platform import __version__
from agent_platform.auth import Authenticator, InMemorySlidingWindowRateLimiter
from agent_platform.cli import main
from agent_platform.config import clear_settings_cache, get_settings
from agent_platform.storage import SQLiteBackend, StorageAuthStore


def test_cli_version_and_check_config(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "local")
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out

    assert main(["--check-config"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["environment"] == "local"
    assert payload["providers_configured"]["mock"] is True
    assert "local-dev-" not in json.dumps(payload)


def test_cli_check_config_reports_invalid_settings(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert main(["--check-config"]) == 1
    assert "Configuration error" in capsys.readouterr().err
    clear_settings_cache()


def test_cli_init_db_print_ddl_and_create_key(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "cli_test.sqlite3"
    monkeypatch.setenv("STORAGE_BACKEND", "sqlite")
    monkeypatch.setenv("SQLITE_PATH", str(db_path))

    # Print Postgres RLS DDL
    assert main(["init-db", "--print-postgres-ddl"]) == 0
    ddl_output = capsys.readouterr().out
    assert "ENABLE ROW LEVEL SECURITY" in ddl_output
    assert "CREATE EXTENSION IF NOT EXISTS vector;" in ddl_output

    # Initialize SQLite + seed demo tenants
    assert main(["init-db", "--seed-demo-tenants"]) == 0
    init_payload = json.loads(capsys.readouterr().out)
    assert init_payload["status"] == "initialized"
    assert init_payload["seeded_demo_tenants"] == ["acme", "beta-corp"]

    # Create API key in JSON mode and verify authentication works against the DB
    assert (
        main(
            [
                "create-key",
                "--tenant",
                "acme",
                "--role",
                "operator",
                "--name",
                "smoke-test",
                "--mode",
                "test",
                "--json",
            ]
        )
        == 0
    )
    key_payload = json.loads(capsys.readouterr().out)
    assert key_payload["tenant_id"] == "acme"
    assert key_payload["role"] == "operator"
    assert key_payload["api_key"].startswith("pap_test_")

    backend = SQLiteBackend(db_path)
    try:
        authenticator = Authenticator(
            settings=get_settings(),
            store=StorageAuthStore(backend),
            rate_limiter=InMemorySlidingWindowRateLimiter(),
        )
        principal = authenticator.authenticate(api_key=key_payload["api_key"])
        assert principal.tenant_id == "acme"
        assert principal.role.value == "operator"
    finally:
        backend.close()

    # Plaintext human output + auto-create missing tenant
    assert main(["create-key", "--tenant", "gamma-org", "--role", "viewer"]) == 0
    text_out = capsys.readouterr().out
    assert "Tenant:  gamma-org" in text_out
    assert "API Key: pap_live_" in text_out

    # Invalid tenant returns exit code 1
    assert main(["create-key", "--tenant", "INVALID TENANT!", "--role", "viewer"]) == 1
    assert "Error:" in capsys.readouterr().err

    # Cost report JSON and text modes
    assert main(["cost-report", "--tenant", "acme", "--period", "day", "--json"]) == 0
    report_payload = json.loads(capsys.readouterr().out)
    assert report_payload["tenant_id"] == "acme"
    assert report_payload["period"] == "day"
    assert report_payload["total_cost_micro_usd"] == 0

    assert main(["cost-report", "--tenant", "acme", "--period", "month"]) == 0
    assert "Tenant:   acme (month)" in capsys.readouterr().out

    assert main(["cost-report", "--tenant", "INVALID TENANT!"]) == 1
    assert "Error:" in capsys.readouterr().err

    # Serve command wires uvicorn cleanly (mocked so test does not block)
    called: dict[str, object] = {}

    def _fake_uvicorn_run(app: object, **kwargs: object) -> None:
        called["app"] = app
        called["kwargs"] = kwargs

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn_run)
    assert main(["serve", "--host", "127.0.0.1", "--port", "8123", "--seed-demo"]) == 0
    assert called["kwargs"] == {"host": "127.0.0.1", "port": 8123, "log_level": "info"}

    # No args prints help and exits 0
    assert main([]) == 0
    assert "usage: agent-platform" in capsys.readouterr().out
