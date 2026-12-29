# AWS Deployment Guide (`eu-west-1` EU Residency)

This guide covers end-to-end deployment of `production-agent-platform` to AWS using the Terraform modules in `infra/terraform/` and the keyless GitHub Actions OIDC workflow in `.github/workflows/deploy-aws.yml`.

> **Safety Notice:** Do not run `terraform apply` until you have reviewed `terraform plan` and confirmed your target AWS account and budget limits (`monthly_budget_usd`).

## 1. Prerequisites

* AWS account with permissions to provision VPC, ECS, ECR, RDS Aurora, ElastiCache Valkey, IAM OIDC, KMS, Secrets Manager, CloudWatch, and AWS Budgets in **`eu-west-1` (Ireland)**.
* Terraform `>= 1.8.0` (recommended `1.10+` for native S3 state locking with `use_lockfile = true`).
* AWS CLI v2 authenticated to your target account (`aws sts get-caller-identity`).
* Model access enabled in **Amazon Bedrock (`eu-west-1`)** for EU inference profiles (for example `eu.anthropic.claude-sonnet-4-6` or `amazon.nova-pro-v1:0`).

## 2. Bootstrap Remote Terraform State (One-Time)

Create an encrypted, versioned, private S3 bucket in `eu-west-1` to store Terraform state safely:

```bash
export AWS_REGION="eu-west-1"
export TFSTATE_BUCKET="pap-tfstate-$(aws sts get-caller-identity --query Account --output text)-eu-west-1"

aws s3api create-bucket \
  --bucket "$TFSTATE_BUCKET" \
  --region "$AWS_REGION" \
  --create-bucket-configuration LocationConstraint="$AWS_REGION"

aws s3api put-bucket-versioning \
  --bucket "$TFSTATE_BUCKET" \
  --versioning-configuration Status=Enabled

aws s3api put-bucket-encryption \
  --bucket "$TFSTATE_BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

aws s3api put-public-access-block \
  --bucket "$TFSTATE_BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

Uncomment the `backend "s3"` block in `infra/terraform/versions.tf` and set `bucket = "<your-tfstate-bucket>"`.

## 3. Provision Infrastructure with Terraform

Choose one of the two provided profiles:

* `environments/dev-cost-optimized.tfvars`: 1x Fargate Spot task (`0.5 vCPU / 1 GB`), Aurora Serverless v2 `0.5` ACU, no NAT Gateway, no WAF, FinOps budget cap `25 USD/month`.
* `environments/prod-eu-ha.tfvars`: 2x Fargate On-Demand tasks (`1 vCPU / 2 GB`), Aurora writer + reader (`1.0-8.0` ACU), NAT Gateway + VPC Endpoints, AWS WAFv2 OWASP/SQLi WebACL, FinOps budget cap `250 USD/month`.

```bash
cd infra/terraform
terraform init
terraform fmt -check -recursive
terraform validate

# Always inspect the plan first
terraform plan \
  -var-file="environments/dev-cost-optimized.tfvars" \
  -var="budget_alert_email=you@example.eu" \
  -out=tfplan

# Apply only after verifying resources and costs
terraform apply tfplan
```

Capture the outputs needed for GitHub Actions OIDC deployment:

```bash
terraform output
```

Key outputs:
* `github_deploy_role_arn`: IAM Role ARN assumed by GitHub Actions via OIDC (zero static IAM keys).
* `ecr_repository_url`: Amazon ECR repository URL.
* `ecs_cluster_name`, `ecs_service_name`, `alb_dns_name`.
* `cloudwatch_dashboard_url`: direct link to the CloudWatch operations dashboard.

## 4. Configure Keyless GitHub Actions OIDC CD

The workflow `.github/workflows/deploy-aws.yml` authenticates using GitHub's OIDC token (`id-token: write`). **Never create static `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` secrets.**

In GitHub Repository Settings -> Environments (`dev` or `prod`), configure:

| Kind | Name | Value |
| :--- | :--- | :--- |
| Secret | `AWS_OIDC_DEPLOY_ROLE_ARN` | Value of `terraform output -raw github_deploy_role_arn` |
| Secret | `PLATFORM_EVAL_API_KEY` | Optional `operator` API key for post-deploy `agent-platform-eval` |
| Variable | `AWS_DEPLOY_ENABLED` | `true` (enables automatic deploys on `v*` tags) |
| Variable | `ECR_REPOSITORY_NAME` | `agent-platform-dev` (or `agent-platform-prod`) |
| Variable | `ECS_CLUSTER_NAME` | Value of `terraform output -raw ecs_cluster_name` |
| Variable | `ECS_TASK_DEFINITION_FAMILY` | `agent-platform-dev-api` |
| Variable | `ECS_SERVICE_NAME` | Value of `terraform output -raw ecs_service_name` |
| Variable | `ECS_PRIVATE_SUBNET_IDS` | Comma-separated private subnet IDs from AWS/Terraform |
| Variable | `ECS_SECURITY_GROUP_ID` | ECS task security group ID |
| Variable | `PLATFORM_BASE_URL` | `https://<your-alb-or-domain>` (optional post-deploy eval gate) |

Trigger a manual deployment from GitHub Actions -> **Deploy AWS ECS (OIDC)** -> **Run workflow** (`dev` or `prod`). The pipeline:
1. Assumes `AWS_OIDC_DEPLOY_ROLE_ARN` via OIDC.
2. Builds the multi-stage non-root container (`Dockerfile`) and pushes an immutable image tag to ECR.
3. Runs a one-shot Fargate task executing `agent-platform init-db` to apply idempotent PostgreSQL 16 `pgvector` and Row-Level Security (RLS) policies.
4. Triggers a rolling ECS service update protected by the deployment circuit breaker with automatic rollback.
5. Runs `agent-platform-eval --base-url ... --fail-under-quality 0.95 --require-zero-security-leaks` when `PLATFORM_BASE_URL` is configured.

## 5. Post-Deployment Smoke Checks and Tenant Bootstrap

Run a one-shot ECS task to seed initial tenants or issue your first `tenant_admin` key:

```bash
aws ecs run-task \
  --region eu-west-1 \
  --cluster "$ECS_CLUSTER_NAME" \
  --launch-type FARGATE \
  --task-definition "$ECS_TASK_DEFINITION_FAMILY" \
  --network-configuration "awsvpcConfiguration={subnets=[$ECS_PRIVATE_SUBNET_IDS],securityGroups=[$ECS_SECURITY_GROUP_ID],assignPublicIp=DISABLED}" \
  --overrides '{"containerOverrides":[{"name":"api","command":["agent-platform","init-db","--seed-demo-tenants"]}]}'
```

Verify health and readiness through the ALB:

```bash
curl -fsS "https://<your-alb-domain>/health"
curl -fsS "https://<your-alb-domain>/ready"
```

### Hardening Checklist for Staging and Production (`v0.2.0`)

* **Dedicated `NOBYPASSRLS` Runtime Database Role:** Run `agent-platform init-db` migrations with the Aurora owner credentials in the one-shot migration task, then bind ECS runtime `DATABASE_URL` to a least-privilege `NOSUPERUSER NOBYPASSRLS` application role granted only `SELECT, INSERT, UPDATE, DELETE` on `public` tables. `create_app()` automatically detects pre-initialized schemas via `to_regclass('public.tenants')` and skips DDL on startup, ensuring PostgreSQL enforces Row-Level Security unconditionally.
* **Protected Prometheus Metrics:** Set `METRICS_AUTH_TOKEN` in Secrets Manager so `GET /metrics` requires `X-Metrics-Token` or `Authorization: Bearer <token>` (compared in constant time) when scraped by managed Prometheus or ADOT collectors.
* **OTLP Tracing & JSON Logs:** Set `OTEL_EXPORTER=otlp` and `OTEL_OTLP_ENDPOINT=http://127.0.0.1:4318` (AWS Distro for OpenTelemetry sidecar) to ship non-blocking fail-open traces correlated with `X-Trace-ID` and redacted structured JSON logs in CloudWatch.
* **Post-Deploy Continuous Evaluation:** `.github/workflows/deploy-aws.yml` runs the 36-case `agent-platform-eval` gate (`--fail-under-quality 0.95 --require-zero-security-leaks --max-suite-cost-usd 0.50`) against `PLATFORM_BASE_URL` automatically after ECS service stability.

## 6. Clean Teardown (Zero Residual Billing)

When finishing a demo or staging test, destroy all resources cleanly so no hourly Aurora, ALB, or VPC Endpoint charges remain:

```bash
# 1. Remove images in ECR first if repository is non-empty
aws ecr batch-delete-image \
  --region eu-west-1 \
  --repository-name agent-platform-dev \
  --image-ids "$(aws ecr list-images --region eu-west-1 --repository-name agent-platform-dev --query 'imageIds[*]' --output json)" || true

# 2. Destroy all Terraform-managed AWS resources
cd infra/terraform
terraform destroy \
  -var-file="environments/dev-cost-optimized.tfvars" \
  -var="budget_alert_email=you@example.eu"
```

After `terraform destroy` completes, verify in the AWS Console (or `aws rds describe-db-clusters`, `aws elbv2 describe-load-balancers`, `aws ec2 describe-vpc-endpoints`) that zero billable resources remain in `eu-west-1`.
