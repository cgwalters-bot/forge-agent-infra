# The lrd-cache Artifact Registry repository: the cache store of
# the runner pivot (docs/research/runner-pivot.md §3b) — build-env
# OCI layers today, tool-native caches later. One storage primitive,
# content-addressed, and EPHEMERAL BY POLICY: nothing here is
# durable state, and every consumer must tolerate its disappearance.
#
# WHY THIS LIVES HERE (and not in the shared platform project like the WIF
# pool): the repository's content policy (the cleanup policies, the
# catalog-keyed tag scheme in environments/build-envs.toml) is part
# of THIS repo's tested surface — the catalog self-test in
# crates/lrd/tests/buildenv.rs is the consumer contract, and the
# same argument that moved modules/runner-host the OTHER way (control
# plane of the shared project) applies in reverse: lrd-cache is
# project-local job data, not shared control plane. Lift-wholesale
# to the shared platform project if the runner pivot ever needs it shared.
#
# This module is OPERATOR-APPLIED, ONCE (like scripts/setup-gcp-wif.sh
# is operator-run): it is NOT part of the per-run infra/ssh-poc
# module that `lrd run` applies per dispatch — a shared repository
# must not be managed by N concurrent per-run states. The per-run
# IAM bindings (the dev VM reader grants) live in infra/ssh-poc,
# exactly like the existing lrd-staging reader bindings.
terraform {

  # Shared remote state for the baseline-apply CI job: same bucket the
  # shared project's prod state lives in, distinct prefix tree per
  # module. The state was local (operator's machine) before this
  # backend landed; the one-time lift for modules applied before is
  # `tofu init -migrate-state` on the applying machine (documented in
  # docs/dispatch-reference.md, "Baseline infrastructure").
  backend "gcs" {
    bucket = "REPLACE_ME_TFSTATE_BUCKET"
    prefix = "forge-agent-infra/infra/lrd-cache"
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
  description = "The GCP project hosting the cache repository (REPLACE_ME_PROJECT)."
  type        = string
  default     = "REPLACE_ME_PROJECT"
}

variable "region" {
  description = "The repository's region — us-east1, same as lrd-staging, so the dev VM's Private Google Access path and pull latency match."
  type        = string
  default     = "us-east1"
}

provider "google" {
  project = var.project
  region  = var.region
}

# The cache repository. DOCKER format: the cache is consumed as OCI
# image layers (tag-per-content-key), the mechanism the input-staging
# and registry-cache slices already proved.
resource "google_artifact_registry_repository" "cache" {
  project       = var.project
  location      = var.region
  repository_id = "lrd-cache"
  description   = "lrd ephemeral cache store: build-env OCI layers (tag-per-content-key). Nothing here is durable; the cleanup policies are the expiry contract."
  format        = "DOCKER"

  # The MUST-expire requirement (owner decision 3, runner-pivot §3b),
  # ENCODED, not just documented: cache data must expire. Two
  # policies:
  #  - everything expires after 30 days. The layers are rebuildable
  #    from the checked-in catalog (the build-env-push CI job), so
  #    expiry costs a rebuild, never data loss; consumers pin by
  #    digest for the life of a run and tolerate disappearance.
  #  - untagged versions go after 1 day: re-pushing the same content
  #    key is a no-op (content addressing), but repush-after-expiry
  #    races can strand untagged manifests.
  # AR cleanup policies are evaluated on Google's schedule (roughly
  # daily); the time bound is a floor, not a wall-clock guarantee.
  cleanup_policies {
    id     = "expire-all-versions"
    action = "DELETE"
    condition {
      tag_state  = "ANY"
      older_than = "2592000s" # 30 days
    }
  }
  cleanup_policies {
    id     = "delete-untagged-quickly"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "86400s" # 1 day
    }
  }
}

# The push identity: lrd-image-builder (the WIF-reachable SA the
# image-build and agent-run CI jobs impersonate — the only AR writer
# precedent in the project). The build-env-push job pushes under
# this identity; job VMs pull with their own per-run reader SAs (the
# bindings for those live in infra/ssh-poc, per-run).
resource "google_artifact_registry_repository_iam_member" "builder_writer" {
  project    = var.project
  location   = var.region
  repository = google_artifact_registry_repository.cache.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:lrd-image-builder@${var.project}.iam.gserviceaccount.com"
}

output "repository" {
  description = "The cache repository's full name (us-east1-docker.pkg.dev/<project>/lrd-cache)."
  value       = "${var.region}-docker.pkg.dev/${var.project}/lrd-cache"
}
