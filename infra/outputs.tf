output "project_id" {
  description = "GCP project ID."
  value       = local.project_id
}

output "region" {
  description = "GCP region."
  value       = var.region
}

output "artifact_registry_image_base" {
  description = "Artifact Registry image base path (without tag or digest)."
  value       = local.image_repo_base
}

output "service_url" {
  description = "Deployed Cloud Run service HTTPS URL (null when deploy_service = false)."
  value       = var.deploy_service ? google_cloud_run_v2_service.zerotang[0].uri : null
}

output "service_account_email" {
  description = "Least-privilege Cloud Run runtime service account."
  value       = google_service_account.zerotang.email
}

output "tang_keys_secret_id" {
  description = "Secret Manager secret ID for Tang JWK keys."
  value       = google_secret_manager_secret.tang_keys.secret_id
}

output "tang_secret_prefix_secret_id" {
  description = "Secret Manager secret ID for TANG_SECRET_PREFIX."
  value       = google_secret_manager_secret.tang_secret_prefix.secret_id
}
