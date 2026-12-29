"""Static CSP, anti-XSS, and endpoint wiring checks for Operations Console v2 (U1)."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr

from agent_platform.api import create_app
from agent_platform.config import PlatformSettings
from agent_platform.storage import SQLiteBackend


def test_operations_console_v2_tabs_csp_and_zero_xss_sinks(tmp_path: Path) -> None:
    db_path = tmp_path / "u1_console.sqlite3"
    settings = PlatformSettings(
        database_url=SecretStr(f"sqlite:///{db_path}"),
        auth_api_key_pepper=SecretStr("u1-console-pepper-1234567890"),
        auth_jwt_secret=SecretStr("u1-console-jwt-secret-1234567890123456"),
        hitl_hmac_secret=SecretStr("u1-console-hitl-secret-1234567890123456"),
    )
    backend = SQLiteBackend(db_path)
    backend.initialize()
    app = create_app(settings=settings, backend=backend, seed_demo_data=True)

    with TestClient(app) as client:
        html_resp = client.get("/console")
        css_resp = client.get("/console/styles.css")
        js_resp = client.get("/console/app.js")

        assert html_resp.status_code == 200
        assert css_resp.status_code == 200
        assert js_resp.status_code == 200

        csp = html_resp.headers["Content-Security-Policy"]
        assert "unsafe-inline" not in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp

        html = html_resp.text
        # All 5 workspace tabs present
        for tab_id in ("panel-runner", "panel-runs", "panel-hitl", "panel-kb", "panel-finops"):
            assert f'id="{tab_id}"' in html

        # Zero inline styles, inline scripts, or inline DOM event handlers
        assert "<style" not in html.lower()
        assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
        assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
        assert re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE) is None

        js = js_resp.text
        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "localStorage",
            "sessionStorage",
            "document.cookie",
        ):
            assert forbidden not in js

        # Every v0.2.0 console endpoint is wired cleanly
        for endpoint in (
            "/v1/runs/stream",
            "/v1/runs?limit=50",
            "/v1/admin/audit/verify",
            "/v1/tools/credit-notes",
            "/v1/kb/documents",
            "/v1/gdpr/erasure",
            "/v1/gdpr/subjects/",
            "/v1/usage/summary",
            "/v1/usage/budget",
            "/v1/admin/api-keys",
            "/v1/auth/token",
            "/ready",
        ):
            assert endpoint in js
