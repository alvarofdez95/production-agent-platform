variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository (owner/repo) allowed to assume the OIDC deploy role."
  type        = string
}

variable "secret_arns" {
  description = "Secrets Manager ARNs readable exclusively by the ECS execution role."
  type        = list(string)
}

variable "kms_key_arn" {
  description = "KMS key ARN used to decrypt application secrets."
  type        = string
}

variable "bedrock_allowed_model_arns" {
  description = "Explicit EU Bedrock model and inference profile ARNs permitted for the ECS task role."
  type        = list(string)
}
