variable "auditor_principal_arn" {
  description = "ARN of the IAM user or role that runs the audit and may assume this role."
  type        = string
}

variable "external_id" {
  description = "Optional external ID the auditor must pass. Leave empty for a single personal account."
  type        = string
  default     = ""
}

variable "role_name" {
  description = "Name of the audit role (same name in every account keeps the runner simple)."
  type        = string
  default     = "governance-audit-readonly"
}

variable "tags" {
  description = "Tags for the role."
  type        = map(string)
  default     = { Purpose = "governance-audit" }
}
