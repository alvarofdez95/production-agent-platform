output "alb_dns_name" {
  description = "Public DNS name of the Application Load Balancer."
  value       = module.compute_ecs.alb_dns_name
}

output "ecr_repository_url" {
  description = "ECR repository URL for container image pushes."
  value       = module.compute_ecs.ecr_repository_url
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = module.compute_ecs.ecs_cluster_name
}

output "ecs_service_name" {
  description = "ECS Fargate service name."
  value       = module.compute_ecs.ecs_service_name
}

output "aurora_cluster_endpoint" {
  description = "Private writer endpoint for Aurora PostgreSQL 16 (pgvector + RLS)."
  value       = module.data.aurora_cluster_endpoint
}

output "valkey_endpoint" {
  description = "Private endpoint for ElastiCache Serverless Valkey."
  value       = module.data.valkey_endpoint
}

output "github_deploy_role_arn" {
  description = "IAM Role ARN assumed by GitHub Actions via OIDC (no static keys)."
  value       = module.security_iam.github_deploy_role_arn
}

output "cloudwatch_dashboard_url" {
  description = "Direct AWS Console URL for the CloudWatch operations dashboard."
  value       = module.observability_finops.cloudwatch_dashboard_url
}
