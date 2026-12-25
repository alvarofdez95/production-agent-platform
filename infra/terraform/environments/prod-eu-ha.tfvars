# Production High-Availability EU profile (multi-AZ eu-west-1 + WAF + Aurora reader)
aws_region           = "eu-west-1"
environment          = "prod"
cost_profile         = "prod_ha"
desired_count        = 2
min_capacity         = 2
max_capacity         = 10
task_cpu             = 1024
task_memory          = 2048
enable_fargate_spot  = false
aurora_min_acu       = 1.0
aurora_max_acu       = 8.0
enable_nat_gateway   = true
enable_vpc_endpoints = true
enable_waf           = true
monthly_budget_usd   = 250
budget_alert_email   = "finops-prod@example.eu"
cors_allowed_origins = ["https://platform.example.eu"]
