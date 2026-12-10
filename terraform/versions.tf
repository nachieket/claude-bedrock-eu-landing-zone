terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
  }

  # Demo: local state, git-ignored. Production: remote state with encryption and locking.
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project            = "northbridge-claude-landing-zone"
      DataClassification = "confidential"
      Environment        = "demo"
      Fictional          = "true"
    }
  }
}
