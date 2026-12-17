# The lrd-bootstrap Artifact Registry repository: the toolchain-only
# store (the lrd bootstrap image and the lrd-appliance services image
# — this repo's own CI output, no private content). The split from
# lrd-staging (the private store: the repository tree and every
# dispatch's staged input repos) is ADR-0006's registry-isolation
# layer: a token scoped to lrd-bootstrap reaches nothing private.
#
# WHY IT LIVES HERE (and not in the shared platform project like the WIF
# pool): the same argument as lrd-cache — the content policy is this
# repo's tested surface (the image-build job and its digest-pin commit
# are the consumer contract; infra/ssh-poc's reader bindings consume
# it per run). The shared project keeps its existing
# imperative lrd-staging precedent for the consumer-supplied private
# class; this repo owns the toolchain class.
#
# This module is OPERATOR-APPLIED, ONCE (like infra/lrd-cache): it
# is NOT part of the per-run infra/ssh-poc module that `lrd run`
# applies per dispatch — a shared repository must not be managed by
# N concurrent per-run states. The per-run IAM bindings (the narrow
# pull identity, the dev VM / appliance readers) live in
# infra/ssh-poc, exactly like the existing lrd-staging and lrd-cache
# reader bindings.
terraform {

  # Shared remote state for the baseline-apply CI job: same bucket the
  # shared project's prod state lives in, distinct prefix tree per
  # module. The state was local (operator's machine) before this
  # backend landed; the one-time lift for modules applied before is
  # `tofu init -migrate-state` on the applying machine (documented in
  # docs/dispatch-reference.md, "Baseline infrastructure").
  backend "gcs" {
    bucket = "REPLACE_ME_TFSTATE_BUCKET"
    prefix = "forge-agent-infra/infra/lrd-bootstrap"
  }
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project" {
  description = "The GCP project hosting the repository (REPLACE_ME_PROJECT)."
  type        = string
  default     = "REPLACE_ME_PROJECT"
}

variable "region" {
  description = "The repository's region — us-east1, same as lrd-staging and lrd-cache."
  type        = string
  default     = "us-east1"
}

variable "name" {
  description = "Repository id (a name, not a path — the full registry base is <location>-docker.pkg.dev/<project>/<name>)."
  type        = string
  default     = "lrd-bootstrap"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,62}[a-z0-9]$", var.name))
    error_message = "Repository id: 3-63 lowercase letters/digits/hyphens, starting and ending alphanumeric."
  }
}

variable "builder_sa_email" {
  description = "The CI builder SA's email (the forge-agent-infra CI push identity) — granted writer on THIS repository only, in addition to lrd-staging."
  type        = string
  default     = "lrd-image-builder@REPLACE_ME_PROJECT.iam.gserviceaccount.com"
}

provider "google" {
  project = var.project
  region  = var.region
}

resource "google_artifact_registry_repository" "bootstrap" {
  project       = var.project
  location      = var.region
  repository_id = var.name
  format        = "DOCKER"
  mode          = "STANDARD_REPOSITORY"
  description   = "Bootstrap toolchain only (lrd, lrd-appliance); no private content; see ADR-0006 in forge-agent-infra"
}

# The CI image builder pushes the toolchain images here alongside
# lrd-staging (the login is host-scoped; one docker login serves both
# repos). Repo-scoped grant (never project-wide).
resource "google_artifact_registry_repository_iam_member" "builder_writer" {
  project    = var.project
  location   = var.region
  repository = google_artifact_registry_repository.bootstrap.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${var.builder_sa_email}"
}

output "repository_full_path" {
  description = "Full registry base for the image-build job (<location>-docker.pkg.dev/<project>/<name>)."
  value       = "${var.region}-docker.pkg.dev/${var.project}/${google_artifact_registry_repository.bootstrap.name}"
}
