terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }

  # Configure remote S3 state during bootstrap (see docs/AWS_DEPLOYMENT.md):
  # backend "s3" {
  #   bucket       = "replace-with-tfstate-bucket"
  #   key          = "production-agent-platform/terraform.tfstate"
  #   region       = "eu-west-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project       = var.project_name
      Environment   = var.environment
      CostProfile   = var.cost_profile
      DataResidency = "EU"
      ManagedBy     = "terraform"
      Repository    = var.github_repository
    }
  }
}
