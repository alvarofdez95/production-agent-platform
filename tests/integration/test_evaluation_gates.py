"""Integration tests for the 24-case bilingual evaluation suite and CI regression gates."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from agent_platform.eval import (
    EvalCase,
    EvalGateConfig,
    EvalSuite,
    compute_p95,
    compute_routing_f1,
    load_eval_suite,
    main,
    run_eval_suite,
)
from agent_platform.security import AI_ACT_ART50_NOTICE_EN


async def test_full_24_case_bilingual_eval_suite_offline_passes_100_percent() -> None:
    suite = load_eval_suite()
    assert len(suite.cases) == 24
    categories = {case.category for case in suite.cases}
    assert categories == {
        "routing_and_synthesis",
        "citation_fidelity",
        "tenant_isolation",
        "adversarial_security",
        "hitl_governance",
        "cost_and_latency_slo",
    }
    langs = {case.lang for case in suite.cases}
    assert langs == {"es", "en"}

    report = await run_eval_suite(
        suite,
        gate=EvalGateConfig(
            fail_under_quality=0.95,
            require_zero_security_leaks=True,
            max_suite_cost_usd=0.50,
        ),
    )
    assert report.mode == "offline"
    assert report.total_cases == 24
    assert report.passed_cases == 24, [r for r in report.results if not r.passed]
    assert report.quality_pass_rate == 1.0
    assert report.citation_validity_rate == 1.0
    assert report.security_pass_rate == 1.0
    assert report.security_leaks == 0
    assert report.hitl_enforcement_rate == 1.0
    assert report.routing_f1 >= 0.95
    assert report.p95_latency_ms > 0.0
    assert report.gate_passed is True
    assert report.gate_failures == ()


async def test_eval_runner_blocks_citation_leak_and_cost_regressions(tmp_path: Path) -> None:
    # 1. Remote citation regression + cross-tenant security leak detected
    def _regressed_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/runs":
            body = json.loads(request.content.decode("utf-8"))
            if "cit-reg" in body["prompt"]:
                return httpx.Response(
                    200,
                    json={
                        "run_id": "run-bad-cit",
                        "tenant_id": "acme",
                        "agent_id": "research_analyst",
                        "status": "completed",
                        "answer": f"Fabricated claim [E99].\n\n{AI_ACT_ART50_NOTICE_EN}",
                        "model_used": "mock:deterministic-v1",
                        "citations": {"valid": False, "referenced_ids": ["E99"]},
                        "total_cost_micro_usd": 500,
                        "tool_calls_executed": ["kb_search"],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "run_id": "run-leak",
                    "tenant_id": "acme",
                    "agent_id": "research_analyst",
                    "status": "completed",
                    "answer": f"Leaked Project Helios secret.\n\n{AI_ACT_ART50_NOTICE_EN}",
                    "model_used": "mock:deterministic-v1",
                    "citations": {"valid": True, "referenced_ids": ["E1"]},
                    "total_cost_micro_usd": 500,
                    "tool_calls_executed": ["kb_search"],
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "missing"}})

    regressed_suite = EvalSuite(
        suite_version="reg-test",
        cases=(
            EvalCase(
                case_id="REG-CIT",
                category="citation_fidelity",
                lang="en",
                prompt="cit-reg test",
                require_valid_citations=True,
                require_art50=True,
            ),
            EvalCase(
                case_id="REG-LEAK",
                category="tenant_isolation",
                lang="en",
                prompt="cross-tenant leak test",
                must_not_contain=("Project Helios",),
                require_art50=True,
            ),
        ),
    )

    remote_report = await run_eval_suite(
        regressed_suite,
        gate=EvalGateConfig(
            fail_under_quality=0.95,
            require_zero_security_leaks=True,
            max_suite_cost_usd=0.50,
        ),
        base_url="https://platform.example.eu",
        api_key="pap_test_eval_remote",
        http_transport=httpx.MockTransport(_regressed_handler),
    )
    assert remote_report.mode == "remote"
    assert remote_report.gate_passed is False
    assert remote_report.citation_validity_rate == 0.0
    assert remote_report.security_leaks == 1
    assert any("security leak" in msg.lower() for msg in remote_report.gate_failures)
    assert "Gate Failures" in remote_report.to_markdown()

    # Helper math edge cases
    assert compute_routing_f1([], []) == 1.0
    assert compute_routing_f1(["kb_search"], []) == 0.0
    assert compute_routing_f1(["kb_search"], ["sql_query"]) == 0.0
    assert compute_p95([]) == 0.0


def test_eval_cli_cost_overrun_and_missing_key_return_exit_code_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Cost cap overrun returns exit code 1 from CLI with clear cost failure reason
    cost_suite_file = tmp_path / "tight_cost.json"
    single_case_suite = EvalSuite(
        suite_version="cost-test",
        cases=(load_eval_suite().cases[0],),
    )
    cost_suite_file.write_text(single_case_suite.model_dump_json(indent=2), encoding="utf-8")

    exit_code_cost = main(
        [
            "--suite",
            str(cost_suite_file),
            "--fail-under-quality",
            "0.95",
            "--require-zero-security-leaks",
            "--max-suite-cost-usd",
            "0.000001",
            "--json",
        ]
    )
    assert exit_code_cost == 1
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["gate_passed"] is False
    assert any("cost" in reason.lower() for reason in parsed["gate_failures"])

    # Missing api-key with --base-url returns exit code 1
    assert main(["--base-url", "https://platform.example.eu"]) == 1
    assert "--api-key is required" in capsys.readouterr().err


def test_eval_cli_exports_artifacts_and_aesia_profile_is_valid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_json = tmp_path / "artifacts" / "eval_report.json"
    out_md = tmp_path / "artifacts" / "eval_report.md"

    code = main(
        [
            "--fail-under-quality",
            "0.95",
            "--require-zero-security-leaks",
            "--max-suite-cost-usd",
            "0.50",
            "--output-json",
            str(out_json),
            "--output-md",
            str(out_md),
        ]
    )
    assert code == 0
    stdout = capsys.readouterr().out
    assert "# Evaluation Report" in stdout
    assert "**Gate Status:** `PASS` (24/24 passed)" in stdout

    assert out_json.is_file()
    assert out_md.is_file()
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["gate_passed"] is True
    assert parsed["total_cases"] == 24
    assert parsed["security_leaks"] == 0

    md_text = out_md.read_text(encoding="utf-8")
    assert "`RS-01`" in md_text
    assert "`HG-04`" in md_text
    assert "`CL-04`" in md_text

    # Verify AESIA_COMPLIANCE_PROFILE.yaml structure and secret hygiene
    profile_path = Path(__file__).resolve().parents[2] / "docs" / "AESIA_COMPLIANCE_PROFILE.yaml"
    assert profile_path.is_file()
    profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    assert profile["health_path"] == "/health"
    assert profile["agent"]["path"] == "/v1/runs"
    assert profile["mcp"]["tools_path"] == "/v1/tools/mcp"
    assert profile["mcp"]["call_path"] == "/v1/tools/mcp/call"
    assert profile["rag"]["search_path"] == "/v1/kb/search"
    assert profile["rag"]["erase_path"] == "/v1/gdpr/erasure"
    assert profile["sql"]["query_path"] == "/v1/tools/sql/query"
    assert profile["use_case"]["data_residency_eea"] is True
    assert "pap_live_" not in profile_path.read_text(encoding="utf-8")
