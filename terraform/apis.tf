# ---------------------------------------------------------------------------
# Google API enablement
# ---------------------------------------------------------------------------
# All APIs that Forensic Email requires. Disabling an API on destroy is set
# to false so a `terraform destroy` for a config-only change does not turn
# off an API the running extension still depends on.

locals {
  required_apis = toset([
    # Gmail message access — backs the gmail.readonly OAuth scope the Chrome
    # extension uses to fetch the raw content of the message being viewed.
    "gmail.googleapis.com",

    # IAP — must be enabled to create the OAuth brand (consent screen) via
    # the google_iap_brand Terraform resource below.
    "iap.googleapis.com",
  ])
}

resource "google_project_service" "forensic_email_apis" {
  for_each = local.required_apis

  project = local.project_id
  service = each.key

  disable_on_destroy = false

  depends_on = [google_project.forensic_email]
}
