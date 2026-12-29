"""Security and FinOps invariant tests for Dockerfile, docker-compose, Terraform, and CI/CD."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = REPO_ROOT / "infra" / "terraform"


def _extract_hcl_block(content: str, header_prefix: str) -> str:
    start = content.find(header_prefix)
    assert start != -1, f"HCL block '{header_prefix}' not found"
    brace_start = content.find("{", start)
    assert brace_start != -1
    depth = 0
    for idx in range(brace_start, len(content)):
        ch = content[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[start : idx + 1]
    raise AssertionError(f"Unclosed HCL block starting with '{header_prefix}'")


def test_dockerfile_and_dockerignore_security_invariants() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")

    # Multi-stage Python 3.12 slim build with pinned uv and extras
    assert "FROM python:3.12-slim AS builder" in dockerfile
    assert "FROM python:3.12-slim AS runtime" in dockerfile
    assert "ghcr.io/astral-sh/uv:" in dockerfile
    assert "--no-editable" in dockerfile
    assert "--extra postgres" in dockerfile
    assert "--extra aws" in dockerfile

    # Non-root UID 10001, OCI labels, and /health HEALTHCHECK
    assert "ARG APP_VERSION=" in dockerfile
    assert "org.opencontainers.image.version" in dockerfile
    assert "appuser" in dockerfile
    assert "10001" in dockerfile
    assert re.search(r"^USER\s+(?:10001:10001|appuser)", dockerfile, re.MULTILINE) is not None
    assert "HEALTHCHECK" in dockerfile
    assert "/health" in dockerfile

    # Secrets and local runtime files excluded from build context
    for ignored in (".env", ".git", ".venv", "*.sqlite3"):
        assert ignored in dockerignore


def test_docker_compose_and_prometheus_topology_hardening() -> None:
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    assert set(services.keys()) == {"postgres", "valkey", "migrate", "api", "prometheus"}
    assert services["postgres"]["image"] == "pgvector/pgvector:pg16"
    assert "healthcheck" in services["postgres"]
    assert services["valkey"]["image"] == "valkey/valkey:8-alpine"
    assert "healthcheck" in services["valkey"]

    api = services["api"]
    assert api["read_only"] is True
    assert api["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in api["security_opt"]
    assert api["ports"] == ["127.0.0.1:8000:8000"]
    assert api["environment"]["STORAGE_BACKEND"] == "postgres"
    assert api["environment"]["AWS_REGION"] == "eu-west-1"

    assert services["prometheus"]["ports"] == ["127.0.0.1:9090:9090"]

    prom_cfg = yaml.safe_load(
        (REPO_ROOT / "infra" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
    )
    assert prom_cfg["scrape_configs"][0]["metrics_path"] == "/metrics"
    assert "api:8000" in prom_cfg["scrape_configs"][0]["static_configs"][0]["targets"]


def test_terraform_modules_eu_residency_encryption_least_privilege_and_finops() -> None:
    expected_modules = (
        "networking",
        "data",
        "security_iam",
        "compute_ecs",
        "observability_finops",
    )
    for module in expected_modules:
        mod_dir = TERRAFORM_DIR / "modules" / module
        assert (mod_dir / "main.tf").is_file()
        assert (mod_dir / "variables.tf").is_file()
        assert (mod_dir / "outputs.tf").is_file()

    root_vars = (TERRAFORM_DIR / "variables.tf").read_text(encoding="utf-8")
    assert 'default     = "eu-west-1"' in root_vars
    assert 'startswith(var.aws_region, "eu-")' in root_vars
    assert "default     = 25" in root_vars
    assert 'default     = "alvarofdez95/production-agent-platform"' in root_vars

    # Both environment profiles exist and enforce EU region + expected cost profiles
    dev_tfvars = (TERRAFORM_DIR / "environments" / "dev-cost-optimized.tfvars").read_text(
        encoding="utf-8"
    )
    prod_tfvars = (TERRAFORM_DIR / "environments" / "prod-eu-ha.tfvars").read_text(encoding="utf-8")
    assert 'aws_region           = "eu-west-1"' in dev_tfvars
    assert "aurora_min_acu       = 0.5" in dev_tfvars
    assert "monthly_budget_usd   = 25" in dev_tfvars
    assert 'aws_region           = "eu-west-1"' in prod_tfvars
    assert 'cost_profile         = "prod_ha"' in prod_tfvars
    assert "enable_waf           = true" in prod_tfvars

    # Networking: ZERO 0.0.0.0/0 ingress on data_sg or ecs_sg
    net_tf = (TERRAFORM_DIR / "modules" / "networking" / "main.tf").read_text(encoding="utf-8")
    data_sg_block = _extract_hcl_block(net_tf, 'resource "aws_security_group" "data"')
    assert "0.0.0.0/0" not in data_sg_block
    assert "aws_security_group.ecs.id" in data_sg_block

    ecs_sg_block = _extract_hcl_block(net_tf, 'resource "aws_security_group" "ecs"')
    ecs_ingress = _extract_hcl_block(ecs_sg_block, "ingress")
    assert "0.0.0.0/0" not in ecs_ingress
    assert "aws_security_group.alb.id" in ecs_ingress

    # Data tier: KMS rotation, encrypted Aurora PG16 Serverless v2, private instances, Valkey
    data_tf = (TERRAFORM_DIR / "modules" / "data" / "main.tf").read_text(encoding="utf-8")
    assert "enable_key_rotation     = true" in data_tf
    assert "storage_encrypted               = true" in data_tf
    assert "publicly_accessible = false" in data_tf
    assert 'engine               = "valkey"' in data_tf

    # Compute tier: ECR scan_on_push, non-root 10001:10001, read-only rootfs, /ready healthcheck
    ecs_tf = (TERRAFORM_DIR / "modules" / "compute_ecs" / "main.tf").read_text(encoding="utf-8")
    assert "scan_on_push = true" in ecs_tf
    assert 'path                = "/ready"' in ecs_tf
    assert 'user                   = "10001:10001"' in ecs_tf
    assert "readonlyRootFilesystem = true" in ecs_tf
    assert "secrets" in ecs_tf

    # IAM & OIDC: separated execution/task roles, scoped Bedrock + ECR ARN, OIDC locked to repo
    iam_tf = (TERRAFORM_DIR / "modules" / "security_iam" / "main.tf").read_text(encoding="utf-8")
    assert 'resource "aws_iam_role" "ecs_execution"' in iam_tf
    assert 'resource "aws_iam_role" "ecs_task"' in iam_tf
    assert "bedrock:InvokeModel" in iam_tf
    assert "bedrock:InvokeModelWithResponseStream" in iam_tf
    assert "token.actions.githubusercontent.com" in iam_tf
    assert 'values   = ["repo:${var.github_repository}:*"]' in iam_tf
    assert "ECRPushScopedRepository" in iam_tf
    assert ":repository/${var.name_prefix}" in iam_tf

    # Observability & FinOps: CloudWatch dashboard + aws_budgets_budget guardrail
    obs_tf = (TERRAFORM_DIR / "modules" / "observability_finops" / "main.tf").read_text(
        encoding="utf-8"
    )
    assert 'resource "aws_cloudwatch_dashboard" "main"' in obs_tf
    assert 'resource "aws_budgets_budget" "monthly_cost"' in obs_tf
    assert "retention_in_days = var.log_retention_days" in obs_tf

    # Balanced braces across all .tf and .tfvars files
    for tf_file in sorted(TERRAFORM_DIR.rglob("*.tf*")):
        text = tf_file.read_text(encoding="utf-8")
        assert text.count("{") == text.count("}"), f"Unbalanced braces in {tf_file}"


def test_ci_and_oidc_deploy_workflows_enforce_keyless_security() -> None:
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_text)
    assert {
        "quality-and-tests",
        "dependency-audit",
        "postgres-valkey-integration",
        "terraform-validate",
        "docker-build",
    }.issubset(ci["jobs"].keys())
    assert ci["jobs"]["quality-and-tests"]["strategy"]["matrix"]["python-version"] == [
        "3.12",
        "3.13",
    ]
    assert "pgvector/pgvector:pg16" in ci_text
    assert "valkey/valkey:8-alpine" in ci_text
    assert "uv audit --locked" in ci_text
    assert "--read-only" in ci_text

    deploy_text = (REPO_ROOT / ".github" / "workflows" / "deploy-aws.yml").read_text(
        encoding="utf-8"
    )
    deploy = yaml.safe_load(deploy_text)
    assert deploy["permissions"]["id-token"] == "write"
    assert "aws-actions/configure-aws-credentials@v4" in deploy_text
    assert "AWS_ACCESS_KEY_ID" not in deploy_text
    assert "AWS_SECRET_ACCESS_KEY" not in deploy_text
    assert "agent-platform-eval" in deploy_text
    assert "APP_VERSION=" in deploy_text
