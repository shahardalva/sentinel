terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # Exact, like the modules: a later apply never picks up new
      # defaults unreviewed. Bump on purpose.
      version = "6.75.0"
    }
  }

  # Local state: this stack is a demo that lives for hours and is
  # destroyed. A long-lived one would keep state in S3 with locking.
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "sentinel"
      ManagedBy = "terraform"
    }
  }
}
