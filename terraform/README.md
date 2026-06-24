# Forensic Email — Terraform Configuration

This directory contains Terraform configuration that provisions the Google Cloud
Platform infrastructure required for Forensic Email's OAuth flow — primarily the
OAuth consent screen and the Gmail API enablement that the Chrome extension's
`gmail.readonly` sign-in depends on.

> **Note:** Earlier revisions of this configuration also targeted a Gmail
> Workspace Add-on (deployed via CLASP). The add-on has been removed and the
> Chrome extension is the only surface. The GCP resources here (project, API
> enablement, OAuth consent screen brand) remain required for the extension.

## Table of contents

- [What Terraform manages](#what-terraform-manages)
- [What Terraform does not manage](#what-terraform-does-not-manage)
- [File layout](#file-layout)
- [Prerequisites](#prerequisites)
- [Configuration](#configuration)
  - [Variable reference](#variable-reference)
  - [Scenario A — existing GCP project](#scenario-a--existing-gcp-project)
  - [Scenario B — create a new GCP project](#scenario-b--create-a-new-gcp-project)
  - [Remote state backend (optional)](#remote-state-backend-optional)
- [Running Terraform](#running-terraform)
  - [1. Authenticate](#1-authenticate)
  - [2. Initialize](#2-initialize)
  - [3. Plan](#3-plan)
  - [4. Apply](#4-apply)
- [Post-apply steps](#post-apply-steps)
- [Updating the configuration](#updating-the-configuration)
  - [Adding or removing test users](#adding-or-removing-test-users)
  - [Changing support email or app name](#changing-support-email-or-app-name)
- [Known limitations](#known-limitations)
- [Promoting to production](#promoting-to-production)

---

## What Terraform manages

| Resource | Terraform resource |
|---|---|
| GCP project (optional) | `google_project` |
| Google API enablement | `google_project_service` (×2) |
| OAuth consent screen brand | `google_iap_brand` |

## What Terraform does not manage

The following must be completed manually after `terraform apply`:

- **OAuth client for the Chrome extension** — created in the Cloud Console
  (Credentials → Create OAuth client ID → Chrome Extension). Its Item ID must
  match the published extension ID.
- **Test users** — added manually on the OAuth consent screen (the API that
  automated this was shut down March 19, 2026).
- **OAuth verification submission** — `gmail.readonly` is a restricted scope, so
  publishing to production requires Google verification (scope justification and
  demo video), submitted through the Cloud Console.
- **Chrome Web Store listing** — required for public distribution; not covered by
  this configuration.

---

## File layout

```
terraform/
  main.tf                   Provider config; optional GCP project creation
  variables.tf              All input variables with descriptions and validation
  apis.tf                   Enables the 2 required Google APIs
  consent.tf                OAuth consent screen brand
  outputs.tf                Key values printed after apply; post-apply guide
  terraform.tfvars.example  Template — copy to terraform.tfvars and fill in
  README.md                 This file
```

`terraform.tfvars` and all state files (`*.tfstate`, `.terraform/`) are
gitignored. Never commit them.

---

## Prerequisites

Before running Terraform you need the following installed and configured on
your machine:

1. **Terraform >= 1.5**
   Download from https://developer.hashicorp.com/terraform/downloads

2. **Google Cloud SDK (gcloud)**
   Required for authentication.
   Download from https://cloud.google.com/sdk/docs/install

3. **A Google account with sufficient IAM permissions on the target project**

   | Task | Minimum IAM role |
   |---|---|
   | Enable APIs | `roles/serviceusage.serviceUsageAdmin` |
   | Create OAuth brand | `roles/iap.admin` |
   | Create GCP project | `roles/resourcemanager.projectCreator` (only if `create_project = true`) |

   The simplest approach for a personal project is to use the account that
   owns the GCP project — it has Owner access by default.

---

## Configuration

### Variable reference

Copy `terraform.tfvars.example` to `terraform.tfvars` and set all required
values before running `terraform apply`.

| Variable | Required | Default | Description |
|---|---|---|---|
| `project_id` | Yes | — | Globally unique GCP project ID (e.g. `forensic-email-yourname-001`) |
| `project_name` | No | `"Forensic Email"` | Display name shown in Cloud Console and on the OAuth consent screen |
| `create_project` | No | `false` | Set to `true` to have Terraform create the GCP project |
| `billing_account` | Only if `create_project = true` | `""` | GCP billing account ID (e.g. `01ABCD-234EFG-567HJK`) |
| `region` | No | `"us-central1"` | Default GCP region (affects ancillary resources only) |
| `support_email` | Yes | — | Email shown to users on the OAuth authorization prompt; must be a Google Account or Group |
| `developer_email` | Yes | — | Developer contact reported to Google for policy compliance; can match `support_email` |
| `test_user_emails` | No | `[]` | Up to 100 Google Account addresses that may sign in while the consent screen is in Testing status |

### Scenario A — existing GCP project

Use this when the GCP project already exists (the most common case).

```hcl
# terraform.tfvars
project_id      = "your-existing-project-id"
create_project  = false   # default — can be omitted
support_email   = "you@example.com"
developer_email = "you@example.com"

test_user_emails = [
  "tester@example.com",
]
```

### Scenario B — create a new GCP project

Use this when you want Terraform to create the project from scratch.

```hcl
# terraform.tfvars
project_id      = "forensic-email-yourname-001"
project_name    = "Forensic Email"
create_project  = true
billing_account = "01ABCD-234EFG-567HJK"   # find in Cloud Console → Billing
support_email   = "you@example.com"
developer_email = "you@example.com"

test_user_emails = [
  "you@example.com",
  "tester@example.com",
]
```

To find your billing account ID:
```
gcloud billing accounts list
```

### Remote state backend (optional)

By default Terraform writes state to `terraform.tfstate` on disk. For team use,
store state in a GCS bucket instead. Uncomment and fill in the `backend "gcs"`
block in `main.tf`:

```hcl
# main.tf — inside the terraform {} block
backend "gcs" {
  bucket = "your-tf-state-bucket"
  prefix = "forensic-email/state"
}
```

Create the bucket once with:
```bash
gcloud storage buckets create gs://your-tf-state-bucket \
  --project=your-project-id \
  --location=US
```

Then re-run `terraform init` to migrate local state to the bucket.

---

## Running Terraform

### 1. Authenticate

Authenticate the gcloud CLI and create Application Default Credentials (ADC)
that both gcloud and the Terraform Google provider will use:

```bash
gcloud auth login
gcloud auth application-default login
```

Set the active project:

```bash
gcloud config set project YOUR_PROJECT_ID
```

### 2. Initialize

Download the required providers:

```bash
cd terraform
terraform init
```

Expected output ends with:
```
Terraform has been successfully initialized!
```

### 3. Plan

Preview every change Terraform will make without touching any real resources:

```bash
terraform plan
```

Review the output carefully. You should see:

- `google_project` — only if `create_project = true`
- `google_project_service` — 2 resources (one per API)
- `google_iap_brand` — the OAuth consent screen brand

If anything unexpected appears, check your `terraform.tfvars` values before
continuing.

### 4. Apply

Apply the plan. Terraform will prompt for confirmation before making changes:

```bash
terraform apply
```

Type `yes` at the prompt. The apply typically completes in under two minutes.

When it finishes, Terraform prints all outputs, including a `next_steps` block.

---

## Post-apply steps

These steps are completed manually in the Cloud Console after `terraform apply`.

**Step 1 — Add test users**

While the consent screen is in Testing status, only allowlisted users can sign
in. Add the addresses from `test_user_emails`:

1. Open the Cloud Console → **APIs & Services → OAuth consent screen**
2. Scroll to **Test users → Add users**
3. Add each address and save

**Step 2 — Confirm the OAuth client**

The Chrome extension authenticates against an OAuth client of type
**Chrome Extension**. Confirm it exists and its **Item ID** matches the
published extension ID:

   Cloud Console → **APIs & Services → Credentials → OAuth 2.0 Client IDs**

**Step 3 — Verify**

Load the extension, sign in with a test-user account, and confirm the popup
shows the signed-in email and that opening a Gmail message renders the risk
assessment card.

---

## Updating the configuration

### Adding or removing test users

Test users are managed manually in the Cloud Console (the API that automated
this was shut down March 19, 2026). Keep `test_user_emails` in
`terraform.tfvars` as the source-of-truth list, and mirror any change under
**APIs & Services → OAuth consent screen → Test users**.

Removing a user takes effect immediately; they will see an "app not verified"
error on their next authorization attempt.

### Changing support email or app name

`google_iap_brand` cannot be updated in place — the Google API rejects PATCH
requests on existing brands. To change `support_email` or `project_name` after
the initial apply:

1. Update the value in the Cloud Console manually:
   **APIs & Services → OAuth consent screen → Edit App**
2. Update `terraform.tfvars` to keep it in sync
3. The next `terraform plan` will show a diff but `apply` will result in a
   no-op for the brand itself (the provider will detect it already exists)

Alternatively, if the project is new and has no users, destroy and recreate it:
```bash
terraform destroy
terraform apply
```

---

## Known limitations

**`google_iap_brand` is create-only.** The Google IAP API does not support
updating an existing brand via the API. Once created, the brand's
`support_email` and `application_title` can only be changed in the Cloud
Console.

**Test users cannot be managed by Terraform.** The IAP OAuth Admin APIs that
previously supported this were permanently shut down on March 19, 2026, and no
public replacement API exists. Add and remove test users manually under
**APIs & Services → OAuth consent screen → Test users**.

**The OAuth client is not managed by Terraform.** The Chrome Extension OAuth
client (and its Item ID binding to the published extension) is created and
maintained in the Cloud Console.

---

## Promoting to production

When you are ready to make the extension available to all Gmail users (not just
the test list):

1. In the Cloud Console, go to **APIs & Services → OAuth consent screen**
2. Click **PUBLISH APP** to move the consent screen from Testing to In production
3. Because `gmail.readonly` is a restricted scope, submit the consent screen for
   **Google OAuth verification** (scope justification + demo video). Terraform
   does not manage the verification submission.

Once the consent screen is In production and verified, the `test_user_emails`
variable no longer has any effect and can be left empty.
