# ---------------------------------------------------------------------------
# OAuth consent screen — brand and test-user list
# ---------------------------------------------------------------------------
#
# google_iap_brand creates the project-level OAuth brand, which corresponds
# to the "OAuth consent screen" in the Cloud Console. This is the only
# Terraform-native resource available for this purpose; the general-purpose
# consent screen configuration endpoint has no Terraform support.
#
# Limitation: google_iap_brand is imported once and never updated in place
# (the Google API rejects PATCH requests on existing brands). If you need to
# change support_email or application_title after the first apply, update
# them manually in the Cloud Console under APIs & Services → OAuth consent
# screen, or destroy and recreate the project.
# ---------------------------------------------------------------------------

resource "google_iap_brand" "forensic_email" {
  # Support email displayed to users on the OAuth authorization prompt.
  support_email = var.support_email

  # Application name shown on the OAuth authorization prompt. This must
  # match or be recognizable as the add-on name in appsscript.json.
  application_title = var.project_name

  project = local.project_id

  depends_on = [google_project_service.forensic_email_apis]
}

# ---------------------------------------------------------------------------
# Test user list
#
# The Terraform Google provider has no resource for adding test users to an
# OAuth consent screen. This null_resource runs gcloud to patch the consent
# screen via the Google Identity Platform REST API. It re-runs whenever the
# list of test users changes (tracked by the trigger hash).
#
# Prerequisites on the machine running `terraform apply`:
#   - gcloud CLI installed and authenticated (gcloud auth login)
#   - The authenticated account must have Project Editor or
#     roles/oauthconfig.editor on the project
# ---------------------------------------------------------------------------

locals {
  # Serialize the test user list into a gcloud-compatible JSON fragment and
  # a stable trigger string that causes re-apply on any list change.
  test_users_json    = jsonencode([for email in var.test_user_emails : { email = email }])
  test_users_trigger = join(",", sort(var.test_user_emails))
}

resource "null_resource" "oauth_test_users" {
  # Re-run whenever the set of test users or the consent screen brand changes.
  triggers = {
    test_users    = local.test_users_trigger
    brand_name    = google_iap_brand.forensic_email.name
    support_email = var.support_email
  }

  provisioner "local-exec" {
    # Patch the consent screen's testUsers field via the Google OAuth2 API.
    # The brand name returned by google_iap_brand has the form
    # projects/{project_number}/brands/{brand_id}; we extract project_number
    # from it to build the correct API path.
    command = <<-EOT
      PROJECT_ID="${local.project_id}"
      ACCESS_TOKEN=$(gcloud auth print-access-token)

      # Resolve the numeric project number from the project ID.
      PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" \
        --format="value(projectNumber)")

      # PATCH the OAuth brand to set testUsers. The audience is "EXTERNAL"
      # and status stays "TESTING" (the default for new external brands).
      curl --silent --fail --show-error \
        --request PATCH \
        --header "Authorization: Bearer $ACCESS_TOKEN" \
        --header "Content-Type: application/json" \
        --data '{
          "testUsers": ${local.test_users_json},
          "applicationTitle": "${var.project_name}",
          "supportEmail": "${var.support_email}",
          "developerContactEmail": "${var.developer_email}"
        }' \
        "https://iap.googleapis.com/v1/projects/$PROJECT_NUMBER/brands/$PROJECT_NUMBER:updateBrand"
    EOT

    interpreter = ["bash", "-c"]
  }

  depends_on = [google_iap_brand.forensic_email]
}
