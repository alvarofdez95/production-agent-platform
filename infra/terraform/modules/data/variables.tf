variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string
}

variable "cost_profile" {
  description = "Sizing profile (cost_optimized or prod_ha)."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for Aurora and Valkey."
  type        = list(string)
}

variable "data_sg_id" {
  description = "Private data tier Security Group ID."
  type        = string
}

variable "aurora_min_acu" {
  description = "Minimum Aurora Serverless v2 ACUs."
  type        = number
}

variable "aurora_max_acu" {
  description = "Maximum Aurora Serverless v2 ACUs."
  type        = number
}
