# Forensic Email — Terraform Configuration

This directory contains Terraform configuration that provisions the Google Cloud
Platform infrastructure required for Forensic Email's OAuth flow — primarily the
OAuth consent screen and the Gmail API enablement that the Chrome extension's
`gmail.readonly` sign-in depends on.

> **Note:** Earlier revisions of this configuration also targeted a Gmail
> Workspace Add-on (deployed via CLASP). The add-on has been removed; some of
> the post-apply steps below still reference CLASP and should be ignored. The
> GCP resources (project, API enablement, OAuth consent screen brand, test-user
> list) remain required for the Chrome extension and are unchanged.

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
- [Post-apply steps (CLASP)](#4-post-apply-steps-clasp)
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
| Google API enablement | `google_project_service` (×6) |
| OAuth consent screen brand | `google_iap_brand` |
| Test user list on consent screen | `null_resource` + gcloud REST call |

## What Terraform does not manage

The following must be completed manually or via CLASP after `terraform apply`:

- **Apps Script project** — created once by `clasp create`; the script ID is
  already in `.clasp.json`.
- **Linking the Apps Script project to the GCP project** — done once in the
  Apps Script editor UI.
- **Pushing source code** — `clasp push` from the repo root.
- **Test deployment** — each user installs the add-on from
  `Deploy → Test deployments → Install` in the Apps Script editor.
- **Google Workspace Marketplace listing** — required for public (non-test)
  distribution; not covered by this configuration.

---

## File layout

```
terraform/
  main.tf                   Provider config; optional GCP project creation
  variables.tf              All input variables with descriptions and validation
  apis.tf                   Enables the 6 required Google APIs
  consent.tf                OAuth consent screen brand + test-user list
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
   Required for authentication and for the test-user REST call in `consent.tf`.
   Download from https://cloud.google.com/sdk/docs/install

3. **A Google account with sufficient IAM permissions on the target project**

   | Task | Minimum IAM role |
   |---|---|
   | Enable APIs | `roles/serviceusage.serviceUsageAdmin` |
   | Create OAuth brand | `roles/iap.admin` |
   | Update test users | `roles/oauthconfig.editor` |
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
| `region` | No | `"us-central1"` | Default GCP region (Apps Script is global; this affects ancillary resources only) |
| `support_email` | Yes | — | Email shown to users on the OAuth authorization prompt; must be a Google Account or Group |
| `developer_email` | Yes | — | Developer contact reported to Google for policy compliance; can match `support_email` |
| `test_user_emails` | No | `[]` | Up to 100 Google Account addresses that may install the add-on in Testing status |
| `apps_script_id` | No | *(value from .clasp.json)* | Apps Script project ID — surfaced as an output only; not managed by Terraform |

### Scenario A — existing GCP project

Use this when the GCP project already exists (the most common case if you
have been developing with CLASP).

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

Set the active project so gcloud commands in `consent.tf` resolve correctly:

```bash
gcloud config set project YOUR_PROJECT_ID
```

### 2. Initialize

Download the required providers (hashicorp/google and hashicorp/null):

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
- `google_project_service` — 6 resources (one per API)
- `google_iap_brand` — the OAuth consent screen brand
- `null_resource.oauth_test_users` — the test-user REST call

If anything unexpected appears, check your `terraform.tfvars` values before
continuing.

### 4. Apply

Apply the plan. Terraform will prompt for confirmation before making changes:

```bash
terraform apply
```

Type `yes` at the prompt. The apply typically completes in under two minutes.

When it finishes, Terraform prints all outputs, including a `next_steps` block
with the exact CLASP commands to run.

---

## Post-apply steps (CLASP)

These steps must be completed after every fresh `terraform apply` on a new
project. For subsequent re-applies (e.g. updating test users) they are not
needed again.

**Step 1 — Link the Apps Script project to the GCP project**

The Apps Script project must know which GCP project to use for its OAuth
consent screen. Do this once in the browser:

1. Open [script.google.com](https://script.google.com)
2. Open the Forensic Email project
3. Click the gear icon → **Project Settings**
4. Scroll to **Google Cloud Platform (GCP) Project**
5. Click **Change project**
6. Enter the `project_id` from your `terraform.tfvars` and click **Set project**

**Step 2 — Push the source code**

From the repo root (one directory above `terraform/`):

```bash
clasp push
```

**Step 3 — Install the test deployment**

Each user who wants to test the add-on must do this in their own Gmail account:

1. Open [script.google.com](https://script.google.com) and open the project
2. Click **Deploy → Test deployments**
3. Click **Install** next to the Head deployment
4. Open Gmail — the Forensic Email icon should appear in the right sidebar
5. Open any email to trigger analysis

**Step 4 — Verify**

Open an email in Gmail. The sidebar should show the Forensic Email analysis
card. Check Apps Script execution logs if it does not appear:

```bash
clasp logs
```

---

## Updating the configuration

### Adding or removing test users

Edit `test_user_emails` in `terraform.tfvars` and re-apply:

```bash
terraform apply
```

Terraform detects the trigger change and re-runs only the
`null_resource.oauth_test_users` provisioner — the IAP brand and API resources
are not touched.

Removing a user from the list takes effect immediately; they will see an
"app not verified" error on their next authorization attempt.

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

**Test-user PATCH uses a `null_resource`.** The Terraform Google provider has
no native resource for managing OAuth consent screen test users. The
`null_resource` in `consent.tf` invokes a `curl` REST call authenticated by
`gcloud auth print-access-token`. This requires `gcloud` to be installed and
authenticated on the machine running `terraform apply`.

**Apps Script deployment is out of scope.** The actual add-on code, its
versions, and its test deployments are managed entirely by CLASP and the Apps
Script UI. Terraform only provisions the GCP-side infrastructure that the
add-on depends on.

---

## Promoting to production

When you are ready to make the add-on available to all Gmail users (not just
the test list):

1. In the Cloud Console, go to **APIs & Services → OAuth consent screen**
2. Click **PUBLISH APP** to move the consent screen from Testing to In production
3. Submit the add-on to the **Google Workspace Marketplace** for review
   (required for public distribution — Terraform does not manage this)

Once the consent screen is In production, the `test_user_emails` variable no
longer has any effect and can be left empty or removed.
