output "role_arn" {
  description = "Pass this to the runner: python -m runner.scan --role-arn <role_arn>"
  value       = aws_iam_role.audit.arn
}
