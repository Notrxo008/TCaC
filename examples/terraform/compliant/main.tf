###############################################################################
# Compliant example — passes all five Policy-as-Code rules.
#
# Demonstrates: encrypted S3 bucket with full public_access_block, an IAM
# policy scoped to specific actions/resources, a multi-region CloudTrail, and
# the three required governance tags on every taggable resource.
###############################################################################

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

locals {
  required_tags = {
    Owner              = "data-platform@acme.com"
    Environment        = "prod"
    DataClassification = "Confidential"
  }
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "acme-customer-data-prod"
  tags   = local.required_tags
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_data" {
  bucket = aws_s3_bucket.customer_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "customer_data" {
  bucket                  = aws_s3_bucket.customer_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_iam_policy" "read_only_analytics" {
  name = "read-only-analytics"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadOnlyAnalytics"
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [
        aws_s3_bucket.customer_data.arn,
        "${aws_s3_bucket.customer_data.arn}/*"
      ]
    }]
  })
  tags = local.required_tags
}

resource "aws_cloudtrail" "org_audit" {
  name                          = "org-audit-trail"
  s3_bucket_name                = aws_s3_bucket.customer_data.id
  enable_logging                = true
  is_multi_region_trail         = true
  include_global_service_events = true
  tags                          = local.required_tags
}
