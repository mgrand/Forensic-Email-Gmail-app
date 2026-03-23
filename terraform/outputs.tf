output "project_id" {
  description = "GCP project ID where the add-on APIs and OAuth consent screen are configured."
  value       = local.project_id
}

output "apps_script_id" {
  description = "Apps Script project ID from variables (not managed by Terraform). Use this with CLASP commands."
  value       = var.apps_script_id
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
  description = "Manual steps required after terraform apply to complete the test deployment."
  value       = <<-EOT

    ── Post-apply steps ───────────────────────────────────────────────────

    1. Link the Apps Script project to this GCP project (one-time, in the
       Apps Script editor):
         script.google.com → Project Settings → Google Cloud Platform project
         → Change project → enter: ${local.project_id}

    2. Push the add-on source to Apps Script:
         cd .. && clasp push

    3. Add test users manually (cannot be automated — the IAP OAuth Admin
       API that supported this was shut down March 19, 2026):
         GCP Console → APIs & Services → OAuth consent screen → Test users
         → Add the email addresses from var.test_user_emails

    4. Create a test deployment in the Apps Script editor:
         Deploy → Test deployments → Install

       Each test user must repeat step 4 in their own Gmail account to
       install the sidebar add-on.

    5. Verify in Gmail:
         Open Gmail → right-hand sidebar → Forensic Email icon should appear.
         Open any email to trigger onGmailMessage and see the result card.

    ── Promoting to production ────────────────────────────────────────────

    When ready to publish publicly (beyond test users), update the OAuth
    consent screen status from Testing → In production in the Cloud Console:
      APIs & Services → OAuth consent screen → PUBLISH APP

    Then submit the add-on for Google Workspace Marketplace review. Terraform
    does not manage the Marketplace listing.

  EOT
}
