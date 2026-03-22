# ---------------------------------------------------------------------------
# Google API enablement
# ---------------------------------------------------------------------------
# All APIs that Forensic Email requires. Disabling an API on destroy is set
# to false to avoid breaking the linked Apps Script project if you ever
# run `terraform destroy` for a config-only change.

locals {
  required_apis = toset([
    # Core Apps Script runtime — required to push, deploy, and execute add-ons.
    "script.googleapis.com",

    # Gmail message access — backs the gmail.readonly and
    # gmail.addons.execute OAuth scopes declared in appsscript.json.
    "gmail.googleapis.com",

    # Calendar read access — backs the calendar.readonly OAuth scope
    # declared in appsscript.json.
    "calendar.googleapis.com",

    # Google Drive — Apps Script runtime requires Drive access for project
    # file storage even when the add-on itself does not use Drive directly.
    "drive.googleapis.com",

    # Google Workspace Add-ons API — required to register and manage the
    # add-on deployment programmatically (used by Apps Script / CLASP).
    "gsuiteaddons.googleapis.com",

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
