variable "region" {
  description = "Region to deploy the detector in. Console sign-in events for the account arrive in us-east-1."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "cloud-siem-detector"
}

variable "alert_email" {
  description = "Email address subscribed to the alert topic. Leave empty to skip."
  type        = string
  default     = ""
}

variable "min_alert_severity" {
  description = "Lowest severity sent to SNS. Lower severities are still logged."
  type        = string
  default     = "medium"
  validation {
    condition     = contains(["low", "medium", "high", "critical"], var.min_alert_severity)
    error_message = "Must be low, medium, high or critical."
  }
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail logs in S3."
  type        = number
  default     = 365
}

variable "force_destroy_logs" {
  description = "Allow terraform destroy to delete a non-empty log bucket. Keep false outside a lab."
  type        = bool
  default     = false
}
