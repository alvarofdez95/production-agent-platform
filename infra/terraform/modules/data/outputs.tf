output "kms_key_arn" {
  value = aws_kms_key.data.arn
}

output "aurora_cluster_id" {
  value = aws_rds_cluster.aurora.cluster_identifier
}

output "aurora_cluster_endpoint" {
  value = aws_rds_cluster.aurora.endpoint
}

output "valkey_endpoint" {
  value = "${aws_elasticache_serverless_cache.valkey.endpoint[0].address}:${aws_elasticache_serverless_cache.valkey.endpoint[0].port}"
}

output "db_secret_arn" {
  value = aws_secretsmanager_secret.db_url.arn
}

output "app_secret_arn" {
  value = aws_secretsmanager_secret.app_signing.arn
}

output "secret_arns" {
  value = [
    aws_secretsmanager_secret.db_url.arn,
    aws_secretsmanager_secret.app_signing.arn,
  ]
}
