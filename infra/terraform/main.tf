locals {
  name_prefix        = "${var.project_name}-${var.environment}"
  log_group_name     = "/ecs/${var.project_name}-${var.environment}"
  log_retention_days = var.environment == "prod" ? 90 : 14
  app_environment    = var.environment == "prod" ? "production" : "staging"
}

module "networking" {
  source = "./modules/networking"

  name_prefix          = local.name_prefix
  aws_region           = var.aws_region
  vpc_cidr             = var.vpc_cidr
  enable_nat_gateway   = var.enable_nat_gateway
  enable_vpc_endpoints = var.enable_vpc_endpoints
}

module "data" {
  source = "./modules/data"

  name_prefix        = local.name_prefix
  environment        = var.environment
  cost_profile       = var.cost_profile
  private_subnet_ids = module.networking.private_subnet_ids
  data_sg_id         = module.networking.data_sg_id
  aurora_min_acu     = var.aurora_min_acu
  aurora_max_acu     = var.aurora_max_acu
}

module "security_iam" {
  source = "./modules/security_iam"

  name_prefix                = local.name_prefix
  github_repository          = var.github_repository
  secret_arns                = module.data.secret_arns
  kms_key_arn                = module.data.kms_key_arn
  bedrock_allowed_model_arns = var.bedrock_allowed_model_arns
}

module "compute_ecs" {
  source = "./modules/compute_ecs"

  name_prefix          = local.name_prefix
  aws_region           = var.aws_region
  environment          = local.app_environment
  cost_profile         = var.cost_profile
  vpc_id               = module.networking.vpc_id
  public_subnet_ids    = module.networking.public_subnet_ids
  private_subnet_ids   = module.networking.private_subnet_ids
  alb_sg_id            = module.networking.alb_sg_id
  ecs_sg_id            = module.networking.ecs_sg_id
  kms_key_arn          = module.data.kms_key_arn
  ecs_execution_role   = module.security_iam.ecs_execution_role_arn
  ecs_task_role        = module.security_iam.ecs_task_role_arn
  db_secret_arn        = module.data.db_secret_arn
  app_secret_arn       = module.data.app_secret_arn
  valkey_endpoint      = module.data.valkey_endpoint
  log_group_name       = local.log_group_name
  image_tag            = var.image_tag
  desired_count        = var.desired_count
  min_capacity         = var.min_capacity
  max_capacity         = var.max_capacity
  task_cpu             = var.task_cpu
  task_memory          = var.task_memory
  enable_fargate_spot  = var.enable_fargate_spot
  enable_waf           = var.enable_waf
  acm_certificate_arn  = var.acm_certificate_arn
  cors_allowed_origins = var.cors_allowed_origins
}

module "observability_finops" {
  source = "./modules/observability_finops"

  name_prefix        = local.name_prefix
  aws_region         = var.aws_region
  log_group_name     = local.log_group_name
  log_retention_days = local.log_retention_days
  kms_key_arn        = module.data.kms_key_arn
  alb_arn_suffix     = module.compute_ecs.alb_arn_suffix
  ecs_cluster_name   = module.compute_ecs.ecs_cluster_name
  ecs_service_name   = module.compute_ecs.ecs_service_name
  aurora_cluster_id  = module.data.aurora_cluster_id
  monthly_budget_usd = var.monthly_budget_usd
  budget_alert_email = var.budget_alert_email
}
