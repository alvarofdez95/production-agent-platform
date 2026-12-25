variable "name_prefix" {
  description = "Resource name prefix."
  type        = string
}

variable "aws_region" {
  description = "EU AWS region."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC CIDR block."
  type        = string
}

variable "enable_nat_gateway" {
  description = "Whether to provision a NAT Gateway for private subnet internet egress."
  type        = bool
}

variable "enable_vpc_endpoints" {
  description = "Whether to provision AWS interface and S3 gateway VPC endpoints."
  type        = bool
}
