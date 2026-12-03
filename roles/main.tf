terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# Least-privilege audit role. Deploy it in each account you want to scan.
# It allows only the read actions the checks call (the same list as ALLOWED_OPERATIONS in
# checks/common.py), and no managed policy. An explicit Deny on data-content reads is kept as
# defence in depth, so a later edit that widens the Allow still cannot read secrets or objects.

data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "AuditorAssumesRole"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.auditor_principal_arn]
    }
    dynamic "condition" {
      for_each = var.external_id == "" ? [] : [var.external_id]
      content {
        test     = "StringEquals"
        variable = "sts:ExternalId"
        values   = [condition.value]
      }
    }
  }
}

resource "aws_iam_role" "audit" {
  name                 = var.role_name
  description          = "Governance audit (cost + security): allows only the reads the checks use."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags                 = var.tags
}

data "aws_iam_policy_document" "audit" {
  statement {
    sid = "AuditReads"
    actions = [
      # cost lane + security groups
      "ec2:DescribeInstances",
      "ec2:DescribeVolumes",
      "ec2:DescribeAddresses",
      "ec2:DescribeSnapshots",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeRegions",
      "ce:GetCostAndUsage",
      # S3 configuration (s3:ListBucket covers HeadBucket for region lookup)
      "s3:ListAllMyBuckets",
      "s3:ListBucket",
      "s3:GetLifecycleConfiguration",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketAcl",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetAccountPublicAccessBlock",
      # IAM
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:ListPolicies",
      "iam:GetPolicyVersion",
      "iam:ListEntitiesForPolicy",
      # Access Analyzer, KMS, CloudTrail
      "access-analyzer:ListAnalyzers",
      "access-analyzer:ListFindings",
      "kms:ListKeys",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyDataReads"
    effect = "Deny"
    actions = [
      "s3:GetObject*",
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter*",
      "kms:Decrypt",
      "dynamodb:GetItem",
      "dynamodb:BatchGetItem",
      "dynamodb:Query",
      "dynamodb:Scan",
      "dynamodb:PartiQLSelect",
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
      "logs:GetLogRecord",
      "logs:GetQueryResults",
      "athena:GetQueryResults",
      "lambda:GetFunction",
      "kinesis:GetRecords",
      "ec2:GetPasswordData",
      "ec2:GetConsoleOutput",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "audit" {
  name   = "governance-audit-reads"
  role   = aws_iam_role.audit.id
  policy = data.aws_iam_policy_document.audit.json
}
