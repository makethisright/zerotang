locals {
  project_id = var.create_project ? google_project.zerotang[0].project_id : var.project_id

  required_apis = toset([
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "iam.googleapis.com",
  ])

  image_repo_base = "${var.region}-docker.pkg.dev/${local.project_id}/${var.artifact_registry_repo}/${var.service_name}"
  effective_image = var.image != "" ? var.image : "${local.image_repo_base}:latest"
}

resource "google_project" "zerotang" {
  count = var.create_project ? 1 : 0

  name            = "ZeroTang"
  project_id      = var.project_id
  billing_account = var.billing_account
  org_id          = var.org_id
  folder_id       = var.folder_id
}

resource "google_project_service" "apis" {
  for_each = local.required_apis

  project            = local.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "zerotang" {
  project       = local.project_id
  location      = var.region
  repository_id = var.artifact_registry_repo
  description   = "ZeroTang Nix-built OCI container images"
  format        = "DOCKER"

  depends_on = [google_project_service.apis["artifactregistry.googleapis.com"]]
}

# Secret Manager containers only — secret versions are seeded out-of-band via
# `nix run .#seed-secrets` so Tang private JWKs and TANG_SECRET_PREFIX never
# enter OpenTofu state.
resource "google_secret_manager_secret" "tang_keys" {
  project   = local.project_id
  secret_id = var.tang_keys_secret_id

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "tang_secret_prefix" {
  project   = local.project_id
  secret_id = var.tang_secret_prefix_secret_id

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

# Dedicated least-privilege runtime identity for Cloud Run.
resource "google_service_account" "zerotang" {
  project      = local.project_id
  account_id   = "${var.service_name}-run"
  display_name = "ZeroTang Cloud Run Runtime"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_secret_manager_secret_iam_member" "tang_keys_accessor" {
  project   = local.project_id
  secret_id = google_secret_manager_secret.tang_keys.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.zerotang.email}"
}

resource "google_secret_manager_secret_iam_member" "tang_secret_prefix_accessor" {
  project   = local.project_id
  secret_id = google_secret_manager_secret.tang_secret_prefix.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.zerotang.email}"
}

resource "google_cloud_run_v2_service" "zerotang" {
  count = var.deploy_service ? 1 : 0

  project             = local.project_id
  name                = var.service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account                  = google_service_account.zerotang.email
    timeout                          = var.timeout
    max_instance_request_concurrency = var.max_concurrency

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    containers {
      image = local.effective_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
        cpu_idle          = true
        startup_cpu_boost = false
      }

      env {
        name = "TANG_KEYS_JSON"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.tang_keys.secret_id
            version = "latest"
          }
        }
      }

      env {
        name = "TANG_SECRET_PREFIX"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.tang_secret_prefix.secret_id
            version = "latest"
          }
        }
      }

      startup_probe {
        tcp_socket {
          port = 8080
        }
        initial_delay_seconds = 0
        timeout_seconds       = 3
        period_seconds        = 5
        failure_threshold     = 3
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_artifact_registry_repository.zerotang,
    google_secret_manager_secret_iam_member.tang_keys_accessor,
    google_secret_manager_secret_iam_member.tang_secret_prefix_accessor,
  ]
}

# Stock clevis-pin-tang cannot send GCP IAM Authorization headers; access control
# is enforced by TANG_SECRET_PREFIX path gating inside tang-server (404 on / and /adv).
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count = var.deploy_service ? 1 : 0

  project  = local.project_id
  location = google_cloud_run_v2_service.zerotang[0].location
  name     = google_cloud_run_v2_service.zerotang[0].name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
