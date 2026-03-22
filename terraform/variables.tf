variable "project_id" {
  description = "GCP project ID for the Forensic Email add-on. Must be globally unique (e.g. forensic-email-prod-abc123)."
  type        = string
}

variable "project_name" {
  description = "Human-readable display name shown in the GCP Console and OAuth consent screen."
  type        = string
  default     = "Forensic Email"
}

variable "billing_account" {
  description = "GCP billing account ID (e.g. 01ABCD-234EFG-567HJK). Required only when create_project = true."
  type        = string
  default     = ""
}

variable "create_project" {
  description = "When true, Terraform creates a new GCP project. Set to false to configure APIs on an already-existing project."
  type        = bool
  default     = false
}

variable "region" {
  description = "Default GCP region. Apps Script itself is global; this is used for any regional ancillary resources."
  type        = string
  default     = "us-central1"
}

variable "support_email" {
  description = "Developer support email address shown on the OAuth consent screen. Must be a Google Account or Google Group email."
  type        = string
}

variable "developer_email" {
  description = "Developer contact email reported to Google for policy compliance. Can be the same as support_email."
  type        = string
}

variable "test_user_emails" {
  description = <<-EOT
    Google Account email addresses permitted to install the add-on while the
    OAuth consent screen is in Testing status. Maximum 100 test users. Users
    outside this list will see an 'app not verified' error when attempting to
    authorize. Leave empty to rely solely on the account that owns the project.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.test_user_emails) <= 100
    error_message = "Google limits OAuth test deployments to 100 test users."
  }
}

variable "apps_script_id" {
  description = <<-EOT
    Apps Script project ID from .clasp.json (the scriptId field). This is not
    managed by Terraform — it is used only to surface the value as an output
    and to link it to the GCP project via the Apps Script API if needed.
  EOT
  type    = string
  default = "1qLitJLe1f-o-2vLRBME0c8iTIzVWkOtKpUunq5fRuT_rldSu2s7v9j8H"
}
