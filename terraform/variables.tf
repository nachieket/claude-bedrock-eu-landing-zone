variable "region" {
  description = "Home region for Northbridge's AI workload."
  type        = string
  default     = "eu-west-2"
}

variable "approved_regions" {
  description = <<-EOT
    Regions Bedrock calls may be made in. UK-only stance: ["eu-west-2"].
    EU-wide stance (eu.* cross-region profile): add the profile's destination regions,
    and record the transfer assessment in ADR-001.
  EOT
  type        = list(string)
  default     = ["eu-west-2"]
}

variable "allowed_model_arns" {
  description = <<-EOT
    Exact foundation-model and/or inference-profile ARNs the workload may invoke.
    Fill these in from tonight's model check. No wildcards, no global.* profiles.
  EOT
  type        = list(string)

  validation {
    condition     = length(var.allowed_model_arns) > 0 && alltrue([for a in var.allowed_model_arns : !strcontains(a, "*")])
    error_message = "allowed_model_arns must list exact ARNs, without wildcards."
  }

  validation {
    condition     = alltrue([for a in var.allowed_model_arns : !strcontains(a, "inference-profile/global.")])
    error_message = "global.* inference profiles route outside approved regions and are not allowed."
  }
}

variable "model_id" {
  description = "Model or inference-profile ID the model service calls (must correspond to an allowed ARN)."
  type        = string
}

variable "allowed_model_ids" {
  description = "Model or profile IDs a caller may request instead of model_id. Defaults to model_id only."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for m in var.allowed_model_ids : !strcontains(m, "global.") && !strcontains(m, "*")])
    error_message = "allowed_model_ids must not contain global.* profiles or wildcards."
  }
}

variable "vpc_cidr" {
  type    = string
  default = "10.40.0.0/24"
}

variable "availability_zone_count" {
  description = "1 for the demo (cost). Production: 2 or 3."
  type        = number
  default     = 1
}

variable "extra_interface_endpoints" {
  description = "Further AWS service endpoints (e.g. [\"logs\", \"kms\", \"sts\"]). Each one bills hourly per AZ."
  type        = list(string)
  default     = []
}

variable "log_prompt_text" {
  description = <<-EOT
    Whether Bedrock invocation logs include prompt and response text. This is the audit vs data
    minimisation trade-off recorded in ADR-001. Default false: metadata only.
  EOT
  type        = bool
  default     = false
}

variable "enable_bedrock_data_events" {
  description = "Add CloudTrail data-event selectors for Bedrock. Verify the resource type names against current AWS docs first."
  type        = bool
  default     = false
}

variable "demo_force_destroy" {
  description = "Let terraform destroy delete log buckets that contain logs. Set true only in a throwaway demo account."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "Days to keep audit logs. Demo: 30. Production: set from the bank's records-retention policy."
  type        = number
  default     = 30
}
