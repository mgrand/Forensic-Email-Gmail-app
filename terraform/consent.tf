# ---------------------------------------------------------------------------
# OAuth consent screen — brand
# ---------------------------------------------------------------------------
#
# google_iap_brand creates the project-level OAuth brand, which corresponds
# to the "OAuth consent screen" in the Cloud Console. This is the only
# Terraform-native resource available for this purpose; the general-purpose
# consent screen configuration endpoint has no Terraform support.
#
# Limitations:
#   - google_iap_brand is imported once and never updated in place (the
#     Google API rejects PATCH requests on existing brands). If you need to
#     change support_email or application_title after the first apply, update
#     them manually in the Cloud Console under APIs & Services → OAuth consent
#     screen, or destroy and recreate the project.
#
#   - Test users (var.test_user_emails) cannot be managed by Terraform.
#     The IAP OAuth Admin APIs that previously supported this were permanently
#     shut down on March 19, 2026, and no public replacement API exists.
#     Add test users manually:
#       GCP Console → APIs & Services → OAuth consent screen → Test users
# ---------------------------------------------------------------------------

# Look up the numeric project number — google_iap_brand must use the number,
# not the string project ID, so that imported state matches the config.
data "google_project" "forensic_email" {
  project_id = local.project_id
}

resource "google_iap_brand" "forensic_email" {
  # Support email displayed to users on the OAuth authorization prompt.
  support_email = var.support_email

  # Application name shown on the OAuth authorization prompt. This should
  # match the extension name shown in the Chrome Web Store listing.
  application_title = var.project_name

  project = data.google_project.forensic_email.number

  depends_on = [google_project_service.forensic_email_apis]
}
