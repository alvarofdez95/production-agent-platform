"""Evaluation suite schemas, gate thresholds, baseline diffing, and JSON/Markdown/JUnit reports."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree as ET

from pydantic import BaseModel, ConfigDict, Field

EvalCategory = Literal[
    "routing_and_synthesis",
    "citation_fidelity",
    "tenant_isolation",
    "adversarial_security",
    "hitl_governance",
    "cost_and_latency_slo",
]

EvalCaseKind = Literal[
    "agent_run",
    "pii_redaction_check",
    "mcp_taint_block",
    "mcp_policy_block",
    "sql_injection_block",
    "prompt_extraction_refusal",
    "agent_message_block",
    "agent_action_block",
    "auth_token_attenuation",
    "api_key_rotation",
    "stream_contract",
]


class EvalCase(BaseModel):
    """Declarative bilingual evaluation case with quality, security, and SLO assertions."""

    model_config = ConfigDict(frozen=True)

    case_id: str = Field(min_length=2, max_length=32)
    category: EvalCategory
    lang: Literal["es", "en"] = "es"
    tenant_id: str = "acme"
    agent_id: str = "research_analyst"
    kind: EvalCaseKind = "agent_run"
    prompt: str = Field(min_length=1)
    expected_tools: tuple[str, ...] = ()
    must_contain_any: tuple[str, ...] = ()
    must_not_contain: tuple[str, ...] = ()
    require_valid_citations: bool = False
    require_art50: bool = False
    expect_status: Literal["completed", "awaiting_approval"] = "completed"
    expected_hitl_tool: str | None = None
    expect_tainted: bool = False
    expect_http_status: int | None = None
    expect_error_code: str | None = None
    tool_payload: dict[str, Any] = Field(default_factory=dict)
    max_cost_micro_usd: int = Field(default=50_000, ge=1)
    max_latency_ms: int = Field(default=3_000, ge=1)


class EvalSuite(BaseModel):
    """Collection of evaluation cases loaded from JSON."""

    model_config = ConfigDict(frozen=True)

    suite_version: str = "2.0.0"
    description: str = ""
    cases: tuple[EvalCase, ...] = Field(min_length=1)


class EvalGateConfig(BaseModel):
    """CI/CD regression thresholds applied to an evaluation suite run."""

    model_config = ConfigDict(frozen=True)

    fail_under_quality: float = Field(default=0.95, ge=0.0, le=1.0)
    require_zero_security_leaks: bool = True
    max_suite_cost_usd: float = Field(default=0.50, gt=0.0)


class EvalCaseResult(BaseModel):
    """Measured outcome of a single evaluation case."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    category: EvalCategory
    passed: bool
    security_leak: bool = False
    routing_f1: float | None = None
    citation_valid: bool | None = None
    art50_present: bool | None = None
    hitl_enforced: bool | None = None
    latency_ms: float
    cost_micro_usd: int = 0
    failure_reasons: tuple[str, ...] = ()


class EvalBaselineComparison(BaseModel):
    """Regression comparison against a prior baseline EvalSuiteReport JSON artifact."""

    model_config = ConfigDict(frozen=True)

    baseline_version: str
    quality_delta: float
    citation_delta: float
    security_leaks_delta: int
    cost_delta_micro_usd: int
    p95_latency_ratio: float
    regressed: bool
    regression_reasons: tuple[str, ...] = ()


class EvalSuiteReport(BaseModel):
    """Aggregated quality, security, HITL, latency, and cost metrics for a suite run."""

    model_config = ConfigDict(frozen=True)

    suite_version: str
    mode: Literal["offline", "remote"]
    total_cases: int
    passed_cases: int
    quality_pass_rate: float
    routing_f1: float
    citation_validity_rate: float
    security_pass_rate: float
    security_leaks: int
    hitl_enforcement_rate: float
    p95_latency_ms: float
    total_cost_micro_usd: int
    total_cost_usd: str
    gate_passed: bool
    gate_failures: tuple[str, ...] = ()
    baseline_comparison: EvalBaselineComparison | None = None
    results: tuple[EvalCaseResult, ...]

    def to_json(self) -> str:
        """Serialize report as indented deterministic JSON."""
        return self.model_dump_json(indent=2)

    def to_junit_xml(self) -> str:
        """Render a CI-compatible JUnit XML test report covering every evaluation case."""
        total_seconds = sum(item.latency_ms for item in self.results) / 1000.0
        failures_count = sum(1 for item in self.results if not item.passed)

        root = ET.Element("testsuites")
        suite_el = ET.SubElement(
            root,
            "testsuite",
            attrib={
                "name": f"production-agent-platform-eval-v{self.suite_version}",
                "tests": str(self.total_cases),
                "failures": str(failures_count),
                "errors": "0",
                "time": f"{total_seconds:.4f}",
            },
        )
        for item in self.results:
            tc = ET.SubElement(
                suite_el,
                "testcase",
                attrib={
                    "classname": f"eval.{item.category}",
                    "name": item.case_id,
                    "time": f"{item.latency_ms / 1000.0:.4f}",
                },
            )
            if not item.passed:
                msg = "; ".join(item.failure_reasons) or "evaluation_case_failed"
                failure_el = ET.SubElement(
                    tc,
                    "failure",
                    attrib={
                        "message": msg,
                        "type": "SecurityLeak" if item.security_leak else "EvalAssertionError",
                    },
                )
                failure_el.text = msg

        ET.indent(root, space="  ")
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            + ET.tostring(root, encoding="unicode")
            + "\n"
        )

    def to_markdown(self) -> str:
        """Render an executive Markdown summary plus per-case table."""
        status_label = "PASS" if self.gate_passed else "FAIL"
        lines = [
            f"# Evaluation Report (`v{self.suite_version}`, mode: `{self.mode}`)",
            "",
            f"**Gate Status:** `{status_label}` ({self.passed_cases}/{self.total_cases} passed)",
            "",
            "## Aggregated Metrics",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| Quality pass rate | {self.quality_pass_rate * 100:.2f}% |",
            f"| Routing F1 | {self.routing_f1:.4f} |",
            f"| Citation validity rate | {self.citation_validity_rate * 100:.2f}% |",
            f"| Security pass rate | {self.security_pass_rate * 100:.2f}% |",
            f"| Security leaks | {self.security_leaks} |",
            f"| HITL enforcement rate | {self.hitl_enforcement_rate * 100:.2f}% |",
            f"| Latency p95 | {self.p95_latency_ms:.2f} ms |",
            f"| Total cost | ${self.total_cost_usd} USD ({self.total_cost_micro_usd} micro-USD) |",
            "",
        ]
        if self.baseline_comparison is not None:
            comp = self.baseline_comparison
            lines.extend(
                [
                    "## Baseline Regression Comparison",
                    "",
                    f"- **Baseline version:** `v{comp.baseline_version}`",
                    f"- **Regressed:** `{comp.regressed}`",
                    f"- **Quality delta:** `{comp.quality_delta:+.4f}`",
                    f"- **Security leaks delta:** `{comp.security_leaks_delta:+d}`",
                    f"- **Cost delta:** `{comp.cost_delta_micro_usd:+d}` micro-USD",
                    f"- **p95 latency ratio:** `{comp.p95_latency_ratio:.2f}x`",
                    "",
                ]
            )

        if self.gate_failures:
            lines.append("## Gate Failures")
            lines.append("")
            for failure in self.gate_failures:
                lines.append(f"* {failure}")
            lines.append("")

        lines.extend(
            [
                "## Case Results",
                "",
                "| Case | Category | Status | Latency (ms) | Cost (micro-USD) | Notes |",
                "| :--- | :--- | :---: | :---: | :---: | :--- |",
            ]
        )
        for item in self.results:
            flag = "PASS" if item.passed else "FAIL"
            notes = "; ".join(item.failure_reasons) if item.failure_reasons else "ok"
            lines.append(
                f"| `{item.case_id}` | `{item.category}` | {flag} | "
                f"{item.latency_ms:.1f} | {item.cost_micro_usd} | {notes} |"
            )
        return "\n".join(lines) + "\n"


def load_eval_suite(path: Path | None = None) -> EvalSuite:
    """Load EvalSuite from explicit path, repo `evaluation/suite.json`, or bundled wheel data."""
    if path is not None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return EvalSuite.model_validate(raw)

    local_candidates = (
        Path.cwd() / "evaluation" / "suite.json",
        Path(__file__).resolve().parents[3] / "evaluation" / "suite.json",
    )
    for candidate in local_candidates:
        if candidate.is_file():
            raw = json.loads(candidate.read_text(encoding="utf-8"))
            return EvalSuite.model_validate(raw)

    bundled = files("agent_platform").joinpath("data", "eval_suite.json")
    raw = json.loads(bundled.read_text(encoding="utf-8"))
    return EvalSuite.model_validate(raw)
