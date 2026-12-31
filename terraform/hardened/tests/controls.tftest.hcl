# Checks the design without an AWS account: every AWS answer here is made up.
# Whether the controls work is decided by the live checks in validation/.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
      arn        = "arn:aws:iam::123456789012:user/operator"
    }
  }
  mock_data "aws_iam_session_context" {
    defaults = { issuer_arn = "arn:aws:iam::123456789012:user/operator" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::example" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/example" }
  }
}

run "controls" {
  command = apply

  assert {
    condition = alltrue(flatten([
      for block in [aws_s3_bucket_public_access_block.data, aws_s3_bucket_public_access_block.logs] : [
        block.block_public_acls, block.block_public_policy,
        block.ignore_public_acls, block.restrict_public_buckets,
      ]
    ]))
    error_message = "Block Public Access must be fully on for both buckets."
  }

  assert {
    condition     = aws_s3_bucket_versioning.data.versioning_configuration[0].status == "Enabled"
    error_message = "The data bucket must keep old versions."
  }

  assert {
    condition     = aws_kms_key.data.enable_key_rotation && aws_kms_key.logs.enable_key_rotation
    error_message = "Both keys must rotate."
  }

  assert {
    condition = alltrue([
      for policy in values(aws_iam_role_policy.workload) : alltrue([
        for statement in jsondecode(policy.policy).Statement :
        !anytrue([for action in statement.Action : strcontains(action, "*")])
      ])
    ])
    error_message = "No workload role may use a wildcard action."
  }

  assert {
    condition = alltrue([
      for role in values(aws_iam_role.workload) :
      jsondecode(role.assume_role_policy).Statement[0].Principal.AWS == "arn:aws:iam::123456789012:user/operator"
    ])
    error_message = "Only the operator may assume the workload roles."
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(aws_s3_bucket_policy.data.policy).Statement : statement.Effect == "Deny"
    ])
    error_message = "The data bucket policy must only refuse access, never grant it."
  }

  assert {
    condition     = aws_cloudtrail.main.is_multi_region_trail && aws_cloudtrail.main.enable_log_file_validation
    error_message = "The trail must cover every Region and validate its files."
  }
}
