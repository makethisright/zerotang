variable "project_id" {
  description = "Target GCP project ID (existing project, or new ID when create_project = true)."
  type        = string
}

variable "billing_account" {
  description = "GCP billing account ID linked to the project."
  type        = string
  default     = "0116B5-78515E-C55893"
}

variable "create_project" {
  description = "Set to true to create a new GCP project and link billing_account via OpenTofu."
  type        = bool
  default     = false
}

variable "org_id" {
  description = "Optional Cloud Identity organization ID when create_project = true (mutually exclusive with folder_id)."
  type        = string
  default     = null
}

variable "folder_id" {
  description = "Optional GCP folder ID when create_project = true (mutually exclusive with org_id)."
  type        = string
  default     = null
}

variable "region" {
  description = "GCP region for Artifact Registry and Cloud Run."
  type        = string
  default     = "europe-west1"
}

variable "service_name" {
  description = "Cloud Run service name and container image name."
  type        = string
  default     = "zerotang"
}

variable "artifact_registry_repo" {
  description = "Artifact Registry Docker repository ID."
  type        = string
  default     = "zerotang"
}

variable "tang_keys_secret_id" {
  description = "Secret Manager secret ID holding the Tang ES512 + ECMR JWK Set JSON."
  type        = string
  default     = "tang-keys"
}

variable "tang_secret_prefix_secret_id" {
  description = "Secret Manager secret ID holding the random URL path prefix (TANG_SECRET_PREFIX)."
  type        = string
  default     = "tang-secret-prefix"
}

variable "image" {
  description = "Full Artifact Registry image reference (preferably pinned with @sha256:...). Defaults to :latest in the managed repository."
  type        = string
  default     = ""
}

variable "deploy_service" {
  description = "Deploy the Cloud Run service. Set to false during initial bootstrap before secrets are seeded and the Nix OCI image is pushed."
  type        = bool
  default     = true
}

variable "min_instances" {
  description = "Minimum Cloud Run instances (0 keeps monthly cost at ~€0.00)."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Maximum Cloud Run instances."
  type        = number
  default     = 1
}

variable "memory" {
  description = "Cloud Run container memory limit."
  type        = string
  default     = "128Mi"
}

variable "cpu" {
  description = "Cloud Run container CPU limit."
  type        = string
  default     = "1"
}

variable "max_concurrency" {
  description = "Maximum concurrent requests per Cloud Run instance."
  type        = number
  default     = 16
}

variable "timeout" {
  description = "Cloud Run request timeout."
  type        = string
  default     = "30s"
}
