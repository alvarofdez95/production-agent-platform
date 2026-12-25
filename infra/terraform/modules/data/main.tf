resource "aws_kms_key" "data" {
  description             = "KMS key encrypting Aurora PostgreSQL, Valkey, ECR, Logs, and Secrets Manager."
  deletion_window_in_days = 14
  enable_key_rotation     = true

  tags = {
    Name = "${var.name_prefix}-kms"
  }
}

resource "aws_kms_alias" "data" {
  name          = "alias/${var.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

resource "random_password" "db_password" {
  length  = 32
  special = false
}

resource "random_password" "api_key_pepper" {
  length  = 48
  special = false
}

resource "random_password" "jwt_secret" {
  length  = 48
  special = false
}

resource "random_password" "hitl_hmac_secret" {
  length  = 48
  special = false
}

resource "random_password" "pii_pseudonym_secret" {
  length  = 48
  special = false
}

resource "aws_db_subnet_group" "aurora" {
  name       = "${var.name_prefix}-aurora-subnets"
  subnet_ids = var.private_subnet_ids

  tags = {
    Name = "${var.name_prefix}-aurora-subnets"
  }
}

resource "aws_rds_cluster" "aurora" {
  cluster_identifier              = "${var.name_prefix}-aurora-pg16"
  engine                          = "aurora-postgresql"
  engine_mode                     = "provisioned"
  engine_version                  = "16.4"
  database_name                   = "agent_platform"
  master_username                 = "agent_app"
  master_password                 = random_password.db_password.result
  db_subnet_group_name            = aws_db_subnet_group.aurora.name
  vpc_security_group_ids          = [var.data_sg_id]
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.data.arn
  backup_retention_period         = var.environment == "prod" ? 14 : 3
  deletion_protection             = var.environment == "prod"
  skip_final_snapshot             = var.environment != "prod"
  final_snapshot_identifier       = var.environment == "prod" ? "${var.name_prefix}-final-snapshot" : null
  enabled_cloudwatch_logs_exports = ["postgresql"]

  serverlessv2_scaling_configuration {
    min_capacity = var.aurora_min_acu
    max_capacity = var.aurora_max_acu
  }
}

resource "aws_rds_cluster_instance" "aurora_instances" {
  count = var.cost_profile == "prod_ha" ? 2 : 1

  identifier          = "${var.name_prefix}-aurora-${count.index + 1}"
  cluster_identifier  = aws_rds_cluster.aurora.id
  instance_class      = "db.serverless"
  engine              = aws_rds_cluster.aurora.engine
  engine_version      = aws_rds_cluster.aurora.engine_version
  publicly_accessible = false
}

resource "aws_elasticache_serverless_cache" "valkey" {
  engine               = "valkey"
  name                 = "${var.name_prefix}-valkey"
  major_engine_version = "8"
  kms_key_id           = aws_kms_key.data.arn
  subnet_ids           = var.private_subnet_ids
  security_group_ids   = [var.data_sg_id]

  cache_usage_limits {
    data_storage {
      maximum = var.cost_profile == "prod_ha" ? 5 : 1
      unit    = "GB"
    }
    ecpu_per_second {
      maximum = var.cost_profile == "prod_ha" ? 5000 : 1000
    }
  }
}

resource "aws_secretsmanager_secret" "db_url" {
  name                    = "${var.name_prefix}/database-url"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = var.environment == "prod" ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "db_url" {
  secret_id = aws_secretsmanager_secret.db_url.id
  secret_string = jsonencode({
    DATABASE_URL = "postgresql://${aws_rds_cluster.aurora.master_username}:${random_password.db_password.result}@${aws_rds_cluster.aurora.endpoint}:5432/${aws_rds_cluster.aurora.database_name}?sslmode=require"
  })
}

resource "aws_secretsmanager_secret" "app_signing" {
  name                    = "${var.name_prefix}/signing-secrets"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = var.environment == "prod" ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "app_signing" {
  secret_id = aws_secretsmanager_secret.app_signing.id
  secret_string = jsonencode({
    AUTH_API_KEY_PEPPER  = random_password.api_key_pepper.result
    AUTH_JWT_SECRET      = random_password.jwt_secret.result
    HITL_HMAC_SECRET     = random_password.hitl_hmac_secret.result
    PII_PSEUDONYM_SECRET = random_password.pii_pseudonym_secret.result
  })
}
