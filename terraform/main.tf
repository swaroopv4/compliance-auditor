terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.30.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  description = "GCP project ID."
  type        = string
  default     = "concise-metrics-485907-q1"
}

variable "region" {
  description = "GCP region for regional resources."
  type        = string
  default     = "us-central1"
}

variable "service_name" {
  description = "Cloud Run service name."
  type        = string
  default     = "compliance-auditor"
}

variable "service_account_id" {
  description = "Service account ID used by Cloud Run."
  type        = string
  default     = "compliance-auditor-sa"
}

variable "image" {
  description = "Container image to deploy."
  type        = string
  default     = "gcr.io/concise-metrics-485907-q1/compliance-auditor:latest"
}

locals {
  service_account_email = "${var.service_account_id}@${var.project_id}.iam.gserviceaccount.com"
  required_services = [
    "aiplatform.googleapis.com",
    "bigquery.googleapis.com",
    "cloudbuild.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
  ]
}

resource "google_project_service" "apis" {
  for_each           = toset(local.required_services)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "compliance_auditor" {
  account_id   = var.service_account_id
  display_name = "Compliance Auditor Service Account"
  description  = "Runs the Autonomous Compliance Auditor Cloud Run service."

  depends_on = [google_project_service.apis]
}

resource "google_bigquery_dataset" "compliance_audits" {
  dataset_id                 = "compliance_audits"
  friendly_name              = "Compliance Audits"
  description                = "Stores autonomous compliance audit reports and findings."
  location                   = "US"
  delete_contents_on_destroy = false

  depends_on = [google_project_service.apis]
}

resource "google_bigquery_table" "audit_results" {
  dataset_id = google_bigquery_dataset.compliance_audits.dataset_id
  table_id   = "audit_results"

  schema = jsonencode([
    { name = "audit_id", type = "STRING", mode = "REQUIRED", description = "Unique audit identifier." },
    { name = "project_id", type = "STRING", mode = "REQUIRED", description = "Audited GCP project ID." },
    { name = "frameworks", type = "STRING", mode = "REPEATED", description = "Compliance frameworks included." },
    { name = "executive_summary", type = "STRING", mode = "NULLABLE", description = "Executive summary." },
    { name = "findings_json", type = "STRING", mode = "NULLABLE", description = "Serialized AuditFinding list." },
    { name = "risk_scores_json", type = "STRING", mode = "NULLABLE", description = "Serialized RiskScore list." },
    { name = "recommendations", type = "STRING", mode = "REPEATED", description = "Remediation recommendations." },
    { name = "generated_at", type = "TIMESTAMP", mode = "NULLABLE", description = "Report generation timestamp." },
    { name = "raw_report", type = "STRING", mode = "NULLABLE", description = "Rendered audit report." }
  ])
}

resource "google_firestore_database" "default" {
  project                     = var.project_id
  name                        = "(default)"
  location_id                 = var.region
  type                        = "FIRESTORE_NATIVE"
  concurrency_mode            = "OPTIMISTIC"
  app_engine_integration_mode = "DISABLED"

  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret" "langchain_api_key" {
  secret_id = "langchain-api-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "runtime_secret_access" {
  secret_id = google_secret_manager_secret.langchain_api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.compliance_auditor.email}"
}

resource "google_project_iam_member" "runtime_roles" {
  for_each = toset([
    "roles/aiplatform.user",
    "roles/bigquery.dataEditor",
    "roles/bigquery.jobUser",
    "roles/datastore.user",
    "roles/iam.securityReviewer",
    "roles/logging.viewer",
    "roles/run.invoker",
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.compliance_auditor.email}"
}

resource "google_cloud_run_v2_service" "compliance_auditor" {
  name     = var.service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.compliance_auditor.email

    scaling {
      min_instance_count = 1
      max_instance_count = 10
    }

    containers {
      image = var.image

      ports {
        container_port = 8080
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }

      env {
        name  = "GCP_REGION"
        value = var.region
      }

      env {
        name  = "VERTEX_AI_MODEL"
        value = "gemini-1.5-pro"
      }

      env {
        name  = "LANGCHAIN_TRACING_V2"
        value = "true"
      }

      env {
        name  = "LANGCHAIN_PROJECT"
        value = "compliance-auditor"
      }

      env {
        name  = "ENVIRONMENT"
        value = "production"
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }

      startup_probe {
        http_get {
          path = "/health"
          port = 8080
        }
        initial_delay_seconds = 10
        timeout_seconds       = 5
        period_seconds        = 10
        failure_threshold     = 6
      }

      liveness_probe {
        http_get {
          path = "/health"
          port = 8080
        }
        timeout_seconds   = 5
        period_seconds    = 30
        failure_threshold = 3
      }
    }
  }

  depends_on = [
    google_bigquery_table.audit_results,
    google_firestore_database.default,
    google_project_iam_member.runtime_roles,
    google_secret_manager_secret_iam_member.runtime_secret_access,
  ]
}

output "cloud_run_url" {
  description = "Cloud Run service URL."
  value       = google_cloud_run_v2_service.compliance_auditor.uri
}

output "service_account_email" {
  description = "Runtime service account email."
  value       = google_service_account.compliance_auditor.email
}

