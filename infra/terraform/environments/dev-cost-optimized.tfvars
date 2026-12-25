# Cost-optimized development / demo profile in EU (Ireland)
aws_region           = "eu-west-1"
environment          = "dev"
cost_profile         = "cost_optimized"
desired_count        = 1
min_capacity         = 0
max_capacity         = 2
task_cpu             = 512
task_memory          = 1024
enable_fargate_spot  = true
aurora_min_acu       = 0.5
aurora_max_acu       = 2.0
enable_nat_gateway   = false
enable_vpc_endpoints = true
enable_waf           = false
monthly_budget_usd   = 25
budget_alert_email   = "finops-dev@example.eu"
cors_allowed_origins = ["https://dev-console.example.eu"]
