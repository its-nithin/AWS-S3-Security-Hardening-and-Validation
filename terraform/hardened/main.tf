# The "after" setup: the same bucket, data and roles, with the weaknesses fixed.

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

variable "old_version_days" {
  type        = number
  default     = 90
  description = "How long replaced or deleted versions stay recoverable."
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "s3-hardening-lab", Stack = "hardened" }
  }
}

data "aws_caller_identity" "current" {}

# Resolves an SSO or assumed-role session to the role behind it.
data "aws_iam_session_context" "operator" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  name       = "s3lab-hardened"
  account_id = data.aws_caller_identity.current.account_id
  trail_arn  = "arn:aws:cloudtrail:${var.region}:${local.account_id}:trail/${local.name}"
}

# ---------- Encryption key ----------

resource "aws_kms_key" "data" {
  description             = "Encrypts the lab data bucket"
  enable_key_rotation     = true
  deletion_window_in_days = 7 # The minimum, because this is a lab. Use 30 for real data.
}

# ---------- Data bucket ----------

resource "aws_s3_bucket" "data" {
  bucket_prefix = "${local.name}-data-"
  force_destroy = true # Lets the lab be removed. Leave this off for real data.
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    bucket_key_enabled       = true
    blocked_encryption_types = ["SSE-C"]
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket     = aws_s3_bucket.data.id
  depends_on = [aws_s3_bucket_versioning.data]
  rule {
    id     = "limit-storage-growth"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = var.old_version_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket     = aws_s3_bucket.data.id
  depends_on = [aws_s3_bucket_public_access_block.data]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyPlainHttp"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # A pre-signed link stops working 10 minutes after signing, whatever expiry it was given.
        Sid       = "DenyOldSignatures"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = { NumericGreaterThan = { "s3:signatureAge" = "600000" } }
      },
      # The next three let uploads leave encryption to the bucket default or name the right key.
      # The Null checks matter: StringNotEquals also matches when the header is missing.
      {
        Sid       = "DenyOtherEncryptionTypes"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = {
          Null            = { "s3:x-amz-server-side-encryption" = "false" }
          StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
        }
      },
      {
        Sid       = "DenyOtherKmsKeys"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = {
          Null            = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "false" }
          StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.data.arn }
        }
      },
      {
        # Asking for KMS without naming a key would fall back to the AWS managed key.
        Sid       = "DenyUnnamedKmsKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = {
          Null = {
            "s3:x-amz-server-side-encryption"                = "false"
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = "true"
          }
        }
      },
      {
        Sid       = "DenyCustomerProvidedKeys"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.data.arn}/*"
        Condition = { Null = { "s3:x-amz-server-side-encryption-customer-algorithm" = "false" } }
      },
    ]
  })
}

resource "aws_s3_object" "sample" {
  for_each = fileset("${path.module}/../sample-data", "**")
  bucket   = aws_s3_bucket.data.id
  key      = each.value
  source   = "${path.module}/../sample-data/${each.value}"
  # Changing the default encryption does not touch existing objects, so it has to come first.
  depends_on = [
    aws_s3_bucket_server_side_encryption_configuration.data,
    aws_s3_bucket_versioning.data,
  ]
}

# ---------- Roles ----------

resource "aws_iam_role" "workload" {
  for_each             = toset(["app", "analyst", "auditor"])
  name                 = "${local.name}-${each.key}"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = data.aws_iam_session_context.operator.issuer_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

locals {
  # The key works only for requests that come through S3.
  via_s3 = { StringEquals = { "kms:ViaService" = "s3.${var.region}.amazonaws.com" } }

  role_statements = {
    app = [
      {
        Sid      = "UseUploads"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
        Resource = ["${aws_s3_bucket.data.arn}/uploads/*"]
      },
      {
        Sid       = "ListUploads"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = [aws_s3_bucket.data.arn]
        Condition = { StringLike = { "s3:prefix" = "uploads/*" } }
      },
      {
        Sid       = "UseKeyThroughS3"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = [aws_kms_key.data.arn]
        Condition = local.via_s3
      },
    ]
    analyst = [
      {
        Sid      = "ReadReports"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.data.arn}/reports/*"]
      },
      {
        Sid       = "ListReports"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = [aws_s3_bucket.data.arn]
        Condition = { StringLike = { "s3:prefix" = "reports/*" } }
      },
      {
        Sid       = "UseKeyThroughS3"
        Effect    = "Allow"
        Action    = ["kms:Decrypt"]
        Resource  = [aws_kms_key.data.arn]
        Condition = local.via_s3
      },
    ]
    # Same S3 permissions as in the baseline, and no key permissions.
    auditor = [
      {
        Sid      = "ReadBucket"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      },
    ]
  }

  # Encoded one by one because the statements have different shapes.
  role_policies = {
    app     = jsonencode({ Version = "2012-10-17", Statement = local.role_statements.app })
    analyst = jsonencode({ Version = "2012-10-17", Statement = local.role_statements.analyst })
    auditor = jsonencode({ Version = "2012-10-17", Statement = local.role_statements.auditor })
  }
}

resource "aws_iam_role_policy" "workload" {
  for_each = aws_iam_role.workload
  name     = "least-privilege"
  role     = each.value.id
  policy   = local.role_policies[each.key]
}

output "region" {
  value = var.region
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}

output "log_bucket" {
  value = aws_s3_bucket.logs.id
}

output "trail_name" {
  value = aws_cloudtrail.main.name
}

output "kms_key_arn" {
  value = aws_kms_key.data.arn
}

output "role_arns" {
  value = { for name, role in aws_iam_role.workload : name => role.arn }
}
