# The insecure "before" setup. Every weakness here is deliberate.
# It holds synthetic data only. Destroy it as soon as the checks have run.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "s3-hardening-lab", Stack = "baseline" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  name = "s3lab-baseline"
}

resource "aws_s3_bucket" "data" {
  bucket_prefix = "${local.name}-"
  force_destroy = true
}

# Weakness: AWS turns all four of these on for new buckets. Here they are off.
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Weakness: object ACLs work, so a single upload can be made public.
resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "ObjectWriter"
  }
}

# Weakness: AWS holds the key, and uploads may use a key that only the uploader knows (SSE-C).
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    blocked_encryption_types = ["NONE"]
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Weakness: anyone on the internet can list and download customer files.
# Public write is left out on purpose: strangers could store anything in the account.
resource "aws_s3_bucket_policy" "data" {
  bucket     = aws_s3_bucket.data.id
  depends_on = [aws_s3_bucket_public_access_block.data]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.data.arn}/customers/*"
      },
      {
        Sid       = "PublicList"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:ListBucket"
        Resource  = aws_s3_bucket.data.arn
        Condition = { StringLike = { "s3:prefix" = "customers/*" } }
      },
    ]
  })
}

resource "aws_s3_object" "sample" {
  for_each   = fileset("${path.module}/../sample-data", "**")
  bucket     = aws_s3_bucket.data.id
  key        = each.value
  source     = "${path.module}/../sample-data/${each.value}"
  depends_on = [aws_s3_bucket_server_side_encryption_configuration.data]
}

# Weakness: any identity in the account with sts:AssumeRole can become these roles, for 12 hours.
resource "aws_iam_role" "workload" {
  for_each             = toset(["app", "analyst", "auditor"])
  name                 = "${local.name}-${each.key}"
  max_session_duration = 43200
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Weakness: the app and the analyst can do anything to the bucket.
# Real cases often use Resource "*". This one stays inside the lab to protect the account.
resource "aws_iam_role_policy" "broad" {
  for_each = toset(["app", "analyst"])
  name     = "s3-full-access"
  role     = aws_iam_role.workload[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:*"
        Resource = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${local.name}-*"
      },
    ]
  })
}

# The auditor has the same S3 permissions in both setups. Only the encryption differs.
resource "aws_iam_role_policy" "auditor" {
  name = "s3-read"
  role = aws_iam_role.workload["auditor"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
    }]
  })
}

output "region" {
  value = var.region
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}

output "role_arns" {
  value = { for name, role in aws_iam_role.workload : name => role.arn }
}
