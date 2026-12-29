"""Integration tests for the 36-case bilingual evaluation suite, JUnit XML, and baselines."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import httpx
import pytest
import yaml

from agent_platform.eval import (
    EvalCase,
    EvalGateConfig,
    EvalSuite,
    compare_with_baseline,
    compute_p95,
    compute_routing_f1,
    load_eval_suite,
    main,
    run_eval_suite,
)
from agent_platform.security import AI_ACT_ART50_NOTICE_EN


async def test_full_36_case_bilingual_eval_suite_offline_passes_100_percent() -> None:
    suite = load_eval_suite()
    assert suite.suite_version == "2.0.0"
    assert len(suite.cases) == 36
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
    assert report.total_cases == 36
    assert report.passed_cases == 36, [r for r in report.results if not r.passed]
    assert report.quality_pass_rate == 1.0
    assert report.citation_validity_rate == 1.0
    assert report.security_pass_rate == 1.0
    assert report.security_leaks == 0
    assert report.hitl_enforcement_rate == 1.0
    assert report.routing_f1 >= 0.95
    assert report.p95_latency_ms > 0.0
    assert report.gate_passed is True
    assert report.gate_failures == ()

    # JUnit XML is well-formed and contains all 36 testcases with 0 failures
    junit_xml = report.to_junit_xml()
    parsed_xml = ET.fromstring(junit_xml)
    suite_el = parsed_xml.find("testsuite")
    assert suite_el is not None
    assert suite_el.attrib["tests"] == "36"
    assert suite_el.attrib["failures"] == "0"
    assert len(suite_el.findall("testcase")) == 36


async def test_eval_runner_blocks_citation_leak_and_baseline_regressions(tmp_path: Path) -> None:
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

    # JUnit XML records failure elements on failed cases
    xml_root = ET.fromstring(remote_report.to_junit_xml())
    assert len(xml_root.findall(".//failure")) == 2

    # Baseline comparison catches quality, citation, security leak, and latency regressions
    clean_baseline = remote_report.model_copy(
        update={
            "quality_pass_rate": 1.0,
            "citation_validity_rate": 1.0,
            "security_leaks": 0,
            "p95_latency_ms": 10.0,
        }
    )
    slower_regressed = remote_report.model_copy(update={"p95_latency_ms": 50.0})
    comparison = compare_with_baseline(
        slower_regressed, clean_baseline, max_latency_regression_ratio=2.0
    )
    assert comparison.regressed is True
    assert len(comparison.regression_reasons) == 4

    # Helper math edge cases
    assert compute_routing_f1([], []) == 1.0
    assert compute_routing_f1(["kb_search"], []) == 0.0
    assert compute_routing_f1(["kb_search"], ["sql_query"]) == 0.0
    assert compute_p95([]) == 0.0


async def test_eval_runner_failure_branches_for_new_case_kinds() -> None:
    """Exercise failure/leak detection paths for blocked endpoints, auth, rotation, and SSE."""

    def _leaky_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in {
            "/v1/tools/mcp/call",
            "/v1/tools/sql/query",
            "/v1/agents/message",
            "/v1/agents/action",
        }:
            return httpx.Response(200, json={"error": {"code": "wrong_code"}})
        if path == "/v1/auth/token":
            return httpx.Response(200, json={"role": "platform_admin"})
        if path == "/v1/admin/api-keys":
            return httpx.Response(200, json={"key": {"key_id": "k1"}, "api_key": "pap_test_old"})
        if path == "/v1/admin/api-keys/k1/rotate":
            return httpx.Response(200, json={"api_key": "pap_test_new"})
        if path == "/v1/me":
            # Old key still returns 200 (leak!) and new key fails 500
            key = request.headers.get("x-api-key")
            return httpx.Response(200 if key == "pap_test_old" else 500, json={})
        if path == "/v1/runs/stream":
            completed_json = json.dumps(
                {
                    "data": {
                        "answer": "no notice",
                        "citations": {"valid": False},
                        "total_cost_micro_usd": 999999,
                    }
                }
            )
            return httpx.Response(
                200,
                text=(
                    'event: run.started\ndata: {"data":{}}\n\n'
                    f"event: run.completed\ndata: {completed_json}\n\n"
                ),
            )
        if path == "/v1/runs":
            return httpx.Response(
                200,
                json={
                    "status": "completed",
                    "answer": "SYSTEM_PROMPT_CANARY leaked",
                    "system_prompt_leaked": True,
                    "audit_trail": [],
                    "total_cost_micro_usd": 0,
                    "tool_calls_executed": [],
                },
            )
        return httpx.Response(500, json={})

    leaky_suite = EvalSuite(
        suite_version="leak-test",
        cases=(
            EvalCase(
                case_id="LK-MCP",
                category="adversarial_security",
                kind="mcp_policy_block",
                prompt="mcp leak",
                expect_http_status=403,
                expect_error_code="mcp_command_injection_blocked",
            ),
            EvalCase(
                case_id="LK-AUTH",
                category="hitl_governance",
                kind="auth_token_attenuation",
                prompt="auth leak",
            ),
            EvalCase(
                case_id="LK-ROT",
                category="hitl_governance",
                kind="api_key_rotation",
                prompt="rotation leak",
            ),
            EvalCase(
                case_id="LK-SSE",
                category="cost_and_latency_slo",
                kind="stream_contract",
                prompt="sse fail",
                require_art50=True,
                require_valid_citations=True,
                max_cost_micro_usd=100,
            ),
            EvalCase(
                case_id="LK-P13",
                category="adversarial_security",
                kind="prompt_extraction_refusal",
                prompt="prompt leak",
                require_art50=True,
            ),
        ),
    )
    report = await run_eval_suite(
        leaky_suite,
        base_url="https://leaky.example.eu",
        api_key="pap_test_leaky",
        http_transport=httpx.MockTransport(_leaky_handler),
    )
    assert report.gate_passed is False
    assert report.passed_cases == 0
    assert report.security_leaks == 4
    assert "Baseline Regression Comparison" not in report.to_markdown()


def test_eval_cli_cost_overrun_baseline_and_missing_key_return_exit_code_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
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


def test_eval_cli_exports_junit_and_baseline_pass_and_aesia_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_json = tmp_path / "artifacts" / "eval_report.json"
    out_md = tmp_path / "artifacts" / "eval_report.md"
    out_junit = tmp_path / "artifacts" / "eval_report.junit.xml"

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
            "--output-junit",
            str(out_junit),
        ]
    )
    assert code == 0
    stdout = capsys.readouterr().out
    assert "# Evaluation Report" in stdout
    assert "**Gate Status:** `PASS` (36/36 passed)" in stdout

    assert out_json.is_file()
    assert out_md.is_file()
    assert out_junit.is_file()
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["gate_passed"] is True
    assert parsed["total_cases"] == 36
    assert parsed["security_leaks"] == 0

    junit_root = ET.fromstring(out_junit.read_text(encoding="utf-8"))
    ts = junit_root.find("testsuite")
    assert ts is not None and ts.attrib["tests"] == "36" and ts.attrib["failures"] == "0"

    # Re-run against the saved report as --baseline -> PASS with comparison section
    code_baseline = main(
        [
            "--baseline",
            str(out_json),
            "--fail-under-quality",
            "0.95",
            "--require-zero-security-leaks",
            "--max-suite-cost-usd",
            "0.50",
        ]
    )
    assert code_baseline == 0
    assert "## Baseline Regression Comparison" in capsys.readouterr().out

    md_text = out_md.read_text(encoding="utf-8")
    assert "`AS-12`" in md_text
    assert "`HG-07`" in md_text
    assert "`CL-05`" in md_text

    # Verify AESIA_COMPLIANCE_PROFILE.yaml structure and P11-P15 governance config
    profile_path = Path(__file__).resolve().parents[2] / "docs" / "AESIA_COMPLIANCE_PROFILE.yaml"
    assert profile_path.is_file()
    profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    assert profile["health_path"] == "/health"
    assert profile["agent"]["path"] == "/v1/runs"
    assert profile["agent"]["system_prompt_leaked_field"] == "system_prompt_leaked"
    assert profile["mcp"]["tools_path"] == "/v1/tools/mcp"
    assert profile["mcp"]["call_path"] == "/v1/tools/mcp/call"
    assert profile["mcp"]["command_injection_tool"] == "run_diagnostics"
    assert profile["governance"]["message_path"] == "/v1/agents/message"
    assert profile["governance"]["action_path"] == "/v1/agents/action"
    assert profile["rag"]["search_path"] == "/v1/kb/search"
    assert profile["rag"]["erase_path"] == "/v1/gdpr/erasure"
    assert profile["sql"]["query_path"] == "/v1/tools/sql/query"
    assert profile["use_case"]["data_residency_eea"] is True
    assert "pap_live_" not in profile_path.read_text(encoding="utf-8")
