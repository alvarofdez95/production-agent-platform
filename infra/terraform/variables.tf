variable "project_name" {
  description = "Short resource prefix for the multi-tenant agent control plane."
  type        = string
  default     = "agent-platform"
}

variable "aws_region" {
  description = "Primary EU AWS region (default eu-west-1 Ireland for EU data residency)."
  type        = string
  default     = "eu-west-1"

  validation {
    condition     = startswith(var.aws_region, "eu-")
    error_message = "aws_region must be a European Union AWS region (eu-*) for EU data residency."
  }
}

variable "environment" {
  description = "Target environment name (dev, staging, or prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "cost_profile" {
  description = "Infrastructure sizing profile: cost_optimized or prod_ha."
  type        = string
  default     = "cost_optimized"

  validation {
    condition     = contains(["cost_optimized", "prod_ha"], var.cost_profile)
    error_message = "cost_profile must be either cost_optimized or prod_ha."
  }
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated 2-AZ VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "image_tag" {
  description = "Container image tag deployed to ECS Fargate."
  type        = string
  default     = "v0.1.0"
}

variable "desired_count" {
  description = "Desired number of ECS Fargate tasks (set 0 in dev when idle)."
  type        = number
  default     = 1
}

variable "min_capacity" {
  description = "Minimum ECS AutoScaling task count."
  type        = number
  default     = 1
}

variable "max_capacity" {
  description = "Maximum ECS AutoScaling task count."
  type        = number
  default     = 4
}

variable "task_cpu" {
  description = "Fargate task CPU units (512 = 0.5 vCPU, 1024 = 1 vCPU)."
  type        = number
  default     = 512
}

variable "task_memory" {
  description = "Fargate task memory in MiB."
  type        = number
  default     = 1024
}

variable "enable_fargate_spot" {
  description = "Prefer FARGATE_SPOT capacity provider to lower non-production compute cost."
  type        = bool
  default     = true
}

variable "aurora_min_acu" {
  description = "Minimum Aurora PostgreSQL 16 Serverless v2 ACUs (0.5 in dev)."
  type        = number
  default     = 0.5
}

variable "aurora_max_acu" {
  description = "Maximum Aurora PostgreSQL 16 Serverless v2 ACUs."
  type        = number
  default     = 2.0
}

variable "enable_nat_gateway" {
  description = "Provision a NAT Gateway for private subnet egress (optional when VPC endpoints suffice)."
  type        = bool
  default     = false
}

variable "enable_vpc_endpoints" {
  description = "Provision private AWS VPC Endpoints for ECR, Logs, Secrets Manager, Bedrock, and S3."
  type        = bool
  default     = true
}

variable "enable_waf" {
  description = "Attach AWS WAFv2 WebACL with OWASP common and SQLi rule sets to the ALB."
  type        = bool
  default     = false
}

variable "acm_certificate_arn" {
  description = "Optional ACM TLS certificate ARN for HTTPS listener on port 443."
  type        = string
  default     = ""
}

variable "cors_allowed_origins" {
  description = "Strict CORS allow-list origins passed to the application."
  type        = list(string)
  default     = ["https://console.example.eu"]
}

variable "github_repository" {
  description = "GitHub repository (owner/repo) allowed to assume the OIDC deployment role."
  type        = string
  default     = "alvarofdez95/production-agent-platform"
}

variable "bedrock_allowed_model_arns" {
  description = "Explicit Bedrock foundation model and inference profile ARNs allowed in EU regions."
  type        = list(string)
  default = [
    "arn:aws:bedrock:eu-*::foundation-model/anthropic.claude-*",
    "arn:aws:bedrock:eu-*::foundation-model/amazon.nova-*",
    "arn:aws:bedrock:eu-*:*:inference-profile/eu.anthropic.*"
  ]
}

variable "monthly_budget_usd" {
  description = "Monthly AWS Budgets threshold in USD (FinOps guardrail)."
  type        = number
  default     = 25
}

variable "budget_alert_email" {
  description = "Email address receiving AWS Budgets 80% and 100% spend alerts."
  type        = string
  default     = "finops-alerts@example.eu"
}
