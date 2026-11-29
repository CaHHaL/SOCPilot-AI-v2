terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.33"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    http = {
      source  = "hashicorp/http"
      version = "~> 3.4"
    }
  }

  # Local state is fine for a demo (apply, show, destroy). For a team, keep state in S3
  # (+ DynamoDB lock) so it is shared, versioned and encrypted - uncomment after creating the bucket:
  #
  # backend "s3" {
  #   bucket         = "my-company-tfstate"
  #   key            = "socpilot/terraform.tfstate"
  #   region         = "ap-south-1"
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

# Talks to the new cluster using your AWS credentials (needs the AWS CLI for `eks get-token`).
provider "kubernetes" {
  host                   = module.eks.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks.cluster_certificate_authority_data)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", module.eks.cluster_name, "--region", var.region]
  }
}
