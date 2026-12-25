variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "aws_region" {
  description = "EU AWS region."
  type        = string
}

variable "environment" {
  description = "Application ENVIRONMENT value (staging or production)."
  type        = string
}

variable "cost_profile" {
  description = "Sizing profile (cost_optimized or prod_ha)."
  type        = string
}

variable "vpc_id" {
  description = "Target VPC ID."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs for ALB."
  type        = list(string)
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for ECS tasks."
  type        = list(string)
}

variable "alb_sg_id" {
  description = "ALB Security Group ID."
  type        = string
}

variable "ecs_sg_id" {
  description = "ECS task Security Group ID."
  type        = string
}

variable "kms_key_arn" {
  description = "KMS key ARN encrypting ECR repository."
  type        = string
}

variable "ecs_execution_role" {
  description = "IAM ARN for ECS task execution role."
  type        = string
}

variable "ecs_task_role" {
  description = "IAM ARN for ECS runtime task role."
  type        = string
}

variable "db_secret_arn" {
  description = "Secrets Manager ARN containing DATABASE_URL."
  type        = string
}

variable "app_secret_arn" {
  description = "Secrets Manager ARN containing platform signing secrets."
  type        = string
}

variable "valkey_endpoint" {
  description = "Private host:port endpoint for ElastiCache Serverless Valkey."
  type        = string
}

variable "log_group_name" {
  description = "CloudWatch Logs group name."
  type        = string
}

variable "image_tag" {
  description = "Container image tag deployed to ECS."
  type        = string
}

variable "desired_count" {
  description = "Desired task count."
  type        = number
}

variable "min_capacity" {
  description = "AutoScaling minimum tasks."
  type        = number
}

variable "max_capacity" {
  description = "AutoScaling maximum tasks."
  type        = number
}

variable "task_cpu" {
  description = "Fargate CPU units."
  type        = number
}

variable "task_memory" {
  description = "Fargate memory in MiB."
  type        = number
}

variable "enable_fargate_spot" {
  description = "Prefer FARGATE_SPOT capacity provider."
  type        = bool
}

variable "enable_waf" {
  description = "Attach AWS WAFv2 WebACL to ALB."
  type        = bool
}

variable "acm_certificate_arn" {
  description = "Optional ACM TLS certificate ARN for port 443."
  type        = string
}

variable "cors_allowed_origins" {
  description = "Allowed CORS origins."
  type        = list(string)
}
