terraform {
  required_version = ">= 1.5"

  required_providers {
    # Google Cloud provider — manages GCP project, APIs, and IAP brand.
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }

    # Null provider — used to run gcloud commands for resources that have
    # no native Terraform support (OAuth consent screen test-user list).
    null = {
      source  = "hashicorp/null"
      version = "~> 3.0"
    }
  }

  # Local state is the default. For team use, replace this block with a
  # remote backend (GCS bucket recommended for GCP projects):
  #
  #   backend "gcs" {
  #     bucket = "your-tf-state-bucket"
  #     prefix = "forensic-email/state"
  #   }
}

provider "google" {
  project = local.project_id
  region  = var.region
}

# ---------------------------------------------------------------------------
# Project
# ---------------------------------------------------------------------------

# Only created when create_project = true. When working with an existing
# project, set create_project = false and supply project_id directly.
resource "google_project" "forensic_email" {
  count = var.create_project ? 1 : 0

  name            = var.project_name
  project_id      = var.project_id
  billing_account = var.billing_account

  # Prevent accidental project deletion — this would also delete the linked
  # Apps Script project and all its deployments.
  lifecycle {
    prevent_destroy = true
  }
}

locals {
  project_id = var.create_project ? google_project.forensic_email[0].project_id : var.project_id
}
