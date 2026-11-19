terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }

  # Local state is fine to try this out. For a team, keep state in S3 (+ DynamoDB lock) so it
  # is shared, versioned and encrypted - uncomment and fill in after creating the bucket:
  #
  # backend "s3" {
  #   bucket         = "my-company-tfstate"
  #   key            = "socpilot/terraform.tfstate"
  #   region         = "us-east-1"
  #   dynamodb_table = "tfstate-lock"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "socpilot"
      ManagedBy = "terraform"
    }
  }
}
