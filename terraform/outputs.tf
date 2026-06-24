output "project_id" {
  description = "GCP project ID where the Gmail API and OAuth consent screen are configured."
  value       = local.project_id
}

output "oauth_brand_name" {
  description = "Fully-qualified IAP brand resource name (projects/{number}/brands/{id}). Useful for debugging OAuth consent screen issues."
  value       = google_iap_brand.forensic_email.name
}

output "enabled_apis" {
  description = "Set of Google API service names enabled on the project by this configuration."
  value       = [for svc in google_project_service.forensic_email_apis : svc.service]
}

output "next_steps" {
  description = "Manual steps required after terraform apply to finish OAuth setup."
  value       = <<-EOT

    ── Post-apply steps ───────────────────────────────────────────────────

    1. Add test users manually (cannot be automated — the IAP OAuth Admin
       API that supported this was shut down March 19, 2026):
         GCP Console → APIs & Services → OAuth consent screen → Test users
         → Add the email addresses from var.test_user_emails

    2. Confirm the OAuth client for the Chrome extension exists and its
       Item ID matches the published extension ID:
         GCP Console → APIs & Services → Credentials → OAuth 2.0 Client IDs

    ── Promoting to production ────────────────────────────────────────────

    When ready to publish publicly (beyond test users), update the OAuth
    consent screen status from Testing → In production in the Cloud Console:
      APIs & Services → OAuth consent screen → PUBLISH APP

    Because gmail.readonly is a restricted scope, submit the consent screen
    for Google OAuth verification (scope justification + demo video).
    Terraform does not manage the verification submission.

  EOT
}
