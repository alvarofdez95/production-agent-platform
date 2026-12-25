variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "aws_region" {
  description = "EU AWS region."
  type        = string
}

variable "log_group_name" {
  description = "CloudWatch Log Group name."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention window in days."
  type        = number
}

variable "kms_key_arn" {
  description = "KMS key ARN encrypting logs."
  type        = string
}

variable "alb_arn_suffix" {
  description = "ALB ARN suffix for CloudWatch metrics."
  type        = string
}

variable "ecs_cluster_name" {
  description = "ECS cluster name."
  type        = string
}

variable "ecs_service_name" {
  description = "ECS service name."
  type        = string
}

variable "aurora_cluster_id" {
  description = "Aurora cluster identifier."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly FinOps cost budget cap in USD."
  type        = number
}

variable "budget_alert_email" {
  description = "Email address for FinOps budget threshold alerts."
  type        = string
}
