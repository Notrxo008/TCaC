###############################################################################
# Non-compliant example — intentionally violates multiple policies.
#
# Violations:
#   POL-001: S3 bucket has no encryption configuration.
#   POL-002: S3 bucket ACL is public-read and no public_access_block exists.
#   POL-003: Missing required tags on multiple resources.
#   POL-004: IAM policy grants Action "*" on Resource "*".
#   POL-005: No aws_cloudtrail resource is defined.
###############################################################################

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "acme-customer-data-dev"
  acl    = "public-read"

  tags = {
    Environment = "dev"
  }
}

resource "aws_iam_policy" "full_admin" {
  name = "dev-full-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "FullAdmin"
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })

  tags = {
    Owner = "dev-team@acme.com"
  }
}

resource "aws_security_group" "web" {
  name = "web-sg"
  # No tags at all.
}
