# The lrd run registry (work item #20, slice 1 — the lifecycle
# binding design, docs/research/lifecycle-binding.md): the GCS
# bucket holding the trusted run-generation record, plus the sweep
# service account and its fenced delete authority — the layer the
# reconciliation loop (later slices) reads and acts on. Slice 1 is
# the STORE and the IDENTITY only: nothing here writes leases,
# runs passes, or is referenced by the per-run infra/ssh-poc stack
# (`lrd run`'s lease ops are gcloud-storage calls under the
# provisioner WIF credential, not tf resources).
#
# The object layout (the design's record shape):
#   runs/<run-id>/lease                 — the active lease
#                                         (precondition-0 create;
#                                         deleted on release)
#   runs/<run-id>/records/<gen>.json    — append-only terminal
#                                         history, one per generation
#   reports/drift                       — the sweep's never-registered
#                                         dedup state
#
# WHY THIS IS OPERATOR-APPLIED, ONCE (the lrd-cache /
# lrd-vm-launcher-role pattern): the registry is a SHARED object —
# every dispatched run's lease and every pass's records land in one
# bucket — so it must not be managed by N concurrent per-run states;
# and the sweep SA's custom roles are iam.roles.*-shaped authority
# the CI provisioner identity deliberately does not hold (the
# round-1 lesson, pipeline 3144476889: a per-run custom role died
# with 403 iam.roles.get). One apply serves every run and every
# pass; the permission lists are trust-model changes — the sweep
# SA's row in docs/architecture.md moves in the same commit as any
# edit to the roles below.
#
# ONE-TIME APPLY (operator, with operator gcloud credentials — the
# AGENTS.md operator-setup exception):
#
#   cd infra/lrd-run-registry && tofu init && tofu apply
#
# ORDERING (like lrd-cache's reader bindings): build-list items 2-4
# (the lease in `lrd run`, `lrd reconcile`, the CI job) require this
# module applied BEFORE their first run — otherwise the lease
# create 404s on the missing bucket (a loud failure naming this
# module), and the reconcile job fails loudly at its WIF exchange
# (the sweep SA below does not exist yet — there is NO fallback to
# the provisioner identity, by design); the operator's path is the
# enable sequence in docs/dispatch-reference.md's "The
# reconciliation loop".
terraform {

  # Shared remote state for the baseline-apply CI job: same bucket the
  # shared project's prod state lives in, distinct prefix tree per
  # module. The state was local (operator's machine) before this
  # backend landed; the one-time lift for modules applied before is
  # `tofu init -migrate-state` on the applying machine (documented in
  # docs/dispatch-reference.md, "Baseline infrastructure").
  backend "gcs" {
    bucket = "REPLACE_ME_TFSTATE_BUCKET"
    prefix = "forge-agent-infra/infra/lrd-run-registry"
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
  description = "The GCP project hosting the registry (REPLACE_ME_PROJECT)."
  type        = string
  default     = "REPLACE_ME_PROJECT"
}

variable "region" {
  description = "The bucket's region — us-east1, same as lrd-staging and lrd-cache, so the registry rides the same region as every other lrd store."
  type        = string
  default     = "us-east1"
}

variable "bucket_name" {
  description = "The registry bucket's name. GCS names are globally unique: if the default is taken, a create fails loudly and this variable picks another — the IAM conditions below reference the created bucket, never this literal, so a rename is contained here."
  type        = string
  default     = "lrd-run-registry"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be a valid GCS bucket name: 3-222 chars of lowercase letters, digits, '-', '_' and '.', alphanumeric first and last."
  }
}

variable "records_retention_days" {
  description = "Days a terminal record (runs/<id>/records/<gen>.json) survives before the bucket's lifecycle rule deletes it — the design's 'ages the records prefix out' config. History only: leases and the drift report are never lifecycle-deleted (the reclaim owns lease deletion; a lifecycle lease-delete would break the record-first crash-safety order — a lease gone with no record is a never-registered run whose stragglers are kept forever). The age-out hole is fail-safe by the design's own never-registered stance: a straggler that outlives its terminal record reclassifies as never-registered (KEEP + drift, never a silent miss), and reaching it requires surviving ~2,160 consecutive missed hourly passes (90 days x 24) — the scheduler dark for the whole retention window."
  type        = number
  default     = 90

  validation {
    condition     = var.records_retention_days >= 1 && var.records_retention_days == floor(var.records_retention_days)
    error_message = "records_retention_days must be a whole number of at least 1."
  }
}

variable "sweep_zones" {
  description = "The zones whose lrd-* instances/disks the sweep SA may delete. GCP conditions match full resource names (projects/<p>/zones/<z>/instances/<name>), and the zone sits between the project and the resource name, so a name-prefix fence cannot be zone-agnostic — each zone needs its own binding arm. Fail-closed: a run provisioned in an UNLISTED zone has its orphans undeletable by the sweep (loud — the pass's deletes fail and are reported) until the zone is added here and the module re-applied. Every checked-in spec pins us-east1-b today."
  type        = list(string)
  default     = ["us-east1-b"]

  validation {
    condition = length(var.sweep_zones) > 0 && alltrue([
      for z in var.sweep_zones :
      can(regex("^[a-z]+-[a-z]+[0-9]-[a-z]$", z))
    ])
    error_message = "sweep_zones must be a non-empty list of GCP zone names (e.g. us-east1-b)."
  }
}

provider "google" {
  project = var.project
  region  = var.region
}

# The registry bucket. Uniform bucket-level access is required for
# the conditional IAM members below (GCS conditions ride UBLA) and
# is the design's ask. NO object versioning and NO soft delete,
# deliberately — the two mechanisms that would leave restorable
# copies of a deleted object. Versioning is simply absent (the
# precondition fence needs only object generations, which exist
# independent of it; history lives in the records prefix instead),
# and soft delete is DISABLED because GCS turns it ON by default
# for new buckets (a 7-day restorable, billable retention — the
# exact "noncurrent copies to pay for" class the design refuses):
# every delete in this registry is preconditioned and deliberate,
# never an accident to undo, and restorability has no consumer — a
# restored lease whose id has since been re-leased fails to
# restore (conflict), and a lost terminal record degrades
# fail-safe (never-registered → KEEP + drift).
#
# The lifecycle rule ages the records history ONLY. GCS lifecycle
# conditions have no 'contains', so the rule pins the records by the
# layout's one invariant that prefix+suffix CAN express: the
# terminal records are the only .json objects under runs/ (the
# lease is the extensionless 'lease' object; the drift report lives
# under reports/). A future object class under runs/ must therefore
# either not end in .json or extend this rule — naming a non-record
# object runs/<id>/<x>.json would silently enroll it in the age-out.
# GCS evaluates lifecycle on its own schedule (roughly daily); the
# bound is a floor, not a wall-clock guarantee.
resource "google_storage_bucket" "registry" {
  project                     = var.project
  name                        = var.bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  labels = {
    app = "lrd"
  }

  # 0 = disabled: GCS's default is a 7-day restorable, billable
  # soft-delete retention — see the comment above for why the
  # registry's deletes must be real deletes.
  soft_delete_policy {
    retention_duration_seconds = 0
  }

  lifecycle_rule {
    condition {
      age            = var.records_retention_days
      matches_prefix = ["runs/"]
      matches_suffix = [".json"]
    }
    action {
      type = "Delete"
    }
  }
}

# The sweep SA — the reconciliation loop's identity, and the
# dead-mans-switch design's CI-side actor (that doc's `lrd-deadman`
# is this same SA: one, not two). It holds NO authority by existing:
# every grant below is a binding, and the fence is the bindings, not
# the SA.
resource "google_service_account" "sweep" {
  account_id   = "lrd-sweep"
  display_name = "lrd run-registry sweep (reconcile loop)"
}

# --- The sweep's compute authority: read-and-delete, nothing else ---
#
# The design asks for one custom role with exactly
# compute.instances.{get,list,delete} + compute.disks.{get,list,delete},
# each binding name-conditioned on the lrd- prefix per resource
# type. Two mechanical facts force a split into an inventory role
# and a reaper role:
#
#  1. Name-conditioned bindings DENY list: list operations carry no
#     per-resource resource.name, so a startsWith condition
#     evaluates false for every list call — observed live, twice,
#     in the ROADMAP's vm-launcher proving-run records (403 on
#     instances.list through the conditioned binding, "no
#     per-instance resource.name"), with infra/ssh-poc's
#     vm-launcher comment documenting the same effect as read-only
#     degradation. The sweep's step 1 lists the
#     WHOLE project with no name filter (the never-registered rule
#     needs every lrd-* resource, registered or not), so list must
#     ride an UNCONDITIONED binding — and any role bound
#     unconditionally must not carry a destructive verb.
#  2. Deleting in any zone requires per-zone condition arms (the
#     zone sits inside the resource name), so the reaper binding is
#     generated per var.sweep_zones entry.
#
# The reaper's condition deliberately mirrors the vm-launcher's
# two-arm startsWith shape (instances and disks both — a stray
# unattached disk matters as much as an instance), minus the zone
# baking the per-run stack gets for free. The leading arm never
# appears here in the docs' resource.type-guarded form: this role
# holds only instance/disk verbs, but the inventory lesson above
# and the vm-launcher comment both stand — the bare startsWith form
# fails closed for every name that does not carry the lrd- prefix,
# which is the property the fence wants.
#
# Deliberately absent, with reasons:
#  - NO create, NO setMetadata: the sweep ENDS runs, it never
#    shapes them.
#  - NO IAM verbs (serviceAccountAdmin/User, setIamPolicy): the
#    design's own line — member cleanup needs serviceAccountAdmin,
#    "an authority the sweep SA must not hold". The network layer
#    (VPC, per-run SAs and bindings) is the stated residual, swept
#    by no one until the gated follow-up.
#  - NO compute.forwardingRules/addresses.delete (the
#    dead-mans-switch doc's wider set): this slice's scope is the
#    reaper's own resource kinds — instances and disks.
#  - NO storage verbs here: the bucket grants are separate bindings
#    below, scoped to this bucket only.

# The inventory half: read-only, project-wide, unconditioned. A
# compromised sweep can enumerate instance/disk names (which the
# drift report needs anyway) but change nothing.
resource "google_project_iam_custom_role" "lrd_sweep_inventory" {
  role_id     = "lrd_sweep_inventory"
  title       = "lrd sweep inventory"
  description = "lrd reconcile pass: project-wide instance/disk LISTING, unconditioned (name-conditioned bindings deny list, and the never-registered rule needs the whole project). Read-only; the delete fence is lrd_sweep_reaper."
  stage       = "GA"
  permissions = [
    "compute.instances.list",
    "compute.disks.list",
  ]
}

# The reaper half: get+delete on lrd-* instances and disks only,
# name-conditioned per resource type per zone. get rides here (not
# in the inventory role) because single-resource gets DO carry
# resource.name, so the fence holds for reads too.
resource "google_project_iam_custom_role" "lrd_sweep_reaper" {
  role_id     = "lrd_sweep_reaper"
  title       = "lrd sweep reaper"
  description = "lrd reconcile pass: get+delete on lrd-* instances/disks only, name-conditioned per resource type per zone. No create, no setMetadata, no IAM verbs — read-and-delete only."
  stage       = "GA"
  permissions = [
    "compute.instances.get",
    "compute.instances.delete",
    "compute.disks.get",
    "compute.disks.delete",
  ]
}

resource "google_project_iam_member" "sweep_inventory" {
  project = var.project
  role    = google_project_iam_custom_role.lrd_sweep_inventory.id
  member  = "serviceAccount:${google_service_account.sweep.email}"
}

# One binding per zone: re-scoping a zone is a for_each key change,
# which destroys the old member before creating the new (the
# wif-gitlab re-scope note) — apply zone edits in a quiet window.
resource "google_project_iam_member" "sweep_reaper" {
  for_each = toset(var.sweep_zones)
  project  = var.project
  role     = google_project_iam_custom_role.lrd_sweep_reaper.id
  member   = "serviceAccount:${google_service_account.sweep.email}"

  condition {
    title       = "lrd_sweep_reaper_namespace_${replace(each.value, "-", "_")}"
    description = "Scope the sweep to lrd-* instances and disks in ${each.value} only — the ownership marker in this shared project. Fails closed for every other name."
    expression  = "resource.name.startsWith(\"projects/${var.project}/zones/${each.value}/instances/lrd-\") || resource.name.startsWith(\"projects/${var.project}/zones/${each.value}/disks/lrd-\")"
  }
}

# --- The sweep's WIF reach (the image-builder pattern) ---
#
# tokenCreator on the sweep SA for the repo's principalSet — the
# same binding shape image-build and the agent phase jobs ride
# (the shared platform project's WIF module — see the internal
# engineering knowledge base (not public); the pool is referenced by
# its literal resource name, the same cross-repo literal discipline
# lrd-cache uses for lrd-image-builder). The reconcile job (build
# item 4) exchanges its GitLab OIDC token for sweep SA credentials
# exactly the way agent-provision impersonates the provisioner.
#
# HONEST RESIDUAL, stated the design's way — UPDATED 2026-12-15:
# this member now rides attribute.trusted_project (protected default
# branch + eligible pipeline sources, the same re-scope the
# provisioner/builder bindings took in the shared platform project
# (see the internal engineering knowledge base (not public)), merged
# 2026-12-14). The re-scope this comment used to defer ("when it
# lands, re-scope this member in the same recorded step") is landed —
# this is that step. The prior project_path pin admitted EVERY
# branch of the project; a hostile branch could have impersonated
# the sweep SA and deleted lrd-* instances/disks (a denial-of-service
# on environments, bounded by the name condition). Lease FORGERY was
# never part of the residual: the sweep SA holds no lease-write path
# (see the bucket IAM below). The residual that REMAINS: the pin
# trusts the reconcile pipeline's own provenance (eligible sources on
# the protected default branch — schedule/push/api/web/trigger), not
# the job's contents — the sweep remains a name-condition-bounded
# delete authority by design; read the reconcile job before trusting
# it with anything beyond lrd-*.
resource "google_service_account_iam_member" "sweep_wif" {
  service_account_id = google_service_account.sweep.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "principalSet://iam.googleapis.com/projects/REPLACE_ME_PROJECT_NUMBER/locations/global/workloadIdentityPools/REPLACE_ME_WIF_POOL/attribute.trusted_project/REPLACE_ME_GROUP/forge-agent-infra"
}

# --- The bucket IAM ---
#
# The design's grants: "the lease-writer path for the provisioner's
# WIF principal and the operator's identity; the sweep SA as reader
# of everything and writer of the records and reports prefixes" —
# plus the two deletes the pass needs that the sentence does not
# itemize: the reclaim step's lease DELETE (the algorithm's step 6:
# a reclaimed run's release finishes with the record written
# first, then the lease deleted), and the drift report's replace —
# in GCS, replacing an existing object is a create that overwrites
# the prior generation, which requires DELETE authority on it (the
# objectCreator docs: create alone gives "no permission to view,
# delete, or overwrite"); a create-only sweep could write the
# drift set ONCE and then 403 on every set change. Both deletes
# ride the one delete-only custom role, each behind its own
# prefix-scoped binding, so neither can reach the terminal records.
#
# The lease-writer members are DIRECT identities, not principalSets
# — forced by the write path (identity-contract §2.3): lease-writes
# ride the impersonated SA credential (the .agent-job WIF exchange
# yields an external-account impersonated-credentials file that
# gcloud storage consumes), so GCS authenticates the caller AS the
# service account; a principalSet bucket member would match an
# identity that never makes the call. FUTURE (not built here — the
# initial set is the design's singular pair): per-team onboarding
# adds each team SA as one more direct objectAdmin member of
# exactly this shape, additive, an operator-reviewed admission act.
#
# The lease-writer role is the predefined objectAdmin behind the
# runs/ prefix condition — the trusted tier needs create (the
# lease, the record-first terminal record), get (the 412 loser's
# facts, the generation receipt) and delete (the release), and the
# condition bounds all of it to runs/. The same grant covers the
# FUTURE tofu GCS backend keys (runs/<id>/tfstate, run-records §3 —
# "same bucket, separate objects, by design"), which the reclaim's
# suffix condition below deliberately does NOT let the sweep delete.

# The provisioner's WIF principal: the SA the runner-lane driver
# and the retired phase jobs impersonated (`lrd run --detach`
# wrote the lease as its first cloud effect under this credential).
resource "google_storage_bucket_iam_member" "lease_writer_provisioner" {
  bucket = google_storage_bucket.registry.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:lrd-provisioner@${var.project}.iam.gserviceaccount.com"

  condition {
    title       = "lrd_registry_lease_writer"
    description = "The lease-writer path: full object authority on the runs/ prefix (lease create/get/delete, terminal records) and nothing else — reports/ stays the sweep's."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/runs/\")"
  }
}

# The operator's workstation identity (local `lrd run` defaults to a
# 7-day lease; the operator's manual release paths).
resource "google_storage_bucket_iam_member" "lease_writer_operator" {
  bucket = google_storage_bucket.registry.name
  role   = "roles/storage.objectAdmin"
  member = "user:REPLACE_ME_ADMIN@example.com"

  condition {
    title       = "lrd_registry_lease_writer"
    description = "The lease-writer path: full object authority on the runs/ prefix (lease create/get/delete, terminal records) and nothing else — reports/ stays the sweep's."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/runs/\")"
  }
}

# The sweep as reader of everything: one listing of runs/ loads the
# whole registry (leases + terminal records), and the drift report
# reads reports/drift. Unconditioned — read-only, and the
# never-registered report needs the full bucket anyway.
resource "google_storage_bucket_iam_member" "sweep_reader" {
  bucket = google_storage_bucket.registry.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.sweep.email}"
}

# The sweep's record-keeping write half (the design's "writer of the
# records and reports prefixes"): terminal records for runs it
# reclaims (orphaned-swept) and the drift-dedup object, both as
# preconditioned creates. The records are pinned the
# same way the lifecycle rule pins them — the .json objects under
# runs/ — because conditions support no 'contains'. The role is
# CREATE-ONLY, deliberately: storage.objects.update is a
# metadata-only verb no designed flow uses (the drift object is not
# "rewritten" — a GCS replace is a create that overwrites the prior
# generation, so its other half is DELETE authority, granted as the
# reports/-scoped binding of the delete-only role below, never
# folded into this role whose condition reaches the records). The
# net shape: the terminal records are append-only BY CONSTRUCTION —
# no sweep-held grant can delete a runs/*.json object.
resource "google_project_iam_custom_role" "lrd_sweep_registry_writer" {
  role_id     = "lrd_sweep_registry_writer"
  title       = "lrd sweep registry writer"
  description = "lrd reconcile pass: CREATE the terminal records (the .json objects under runs/) and the reports/ prefix in the run-registry bucket. Create-only — the drift replace's delete half rides lrd_sweep_reclaim; never touches leases."
  stage       = "GA"
  permissions = [
    "storage.objects.create",
  ]
}

resource "google_storage_bucket_iam_member" "sweep_registry_writer" {
  bucket = google_storage_bucket.registry.name
  role   = google_project_iam_custom_role.lrd_sweep_registry_writer.id
  member = "serviceAccount:${google_service_account.sweep.email}"

  condition {
    title       = "lrd_sweep_registry_write_prefixes"
    description = "The sweep's record-keeping prefixes: reports/ (the drift dedup) and the .json terminal records under runs/. Leases never match (they are extensionless)."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/reports/\") || (resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/runs/\") && resource.name.endsWith(\".json\"))"
  }
}

# The sweep's delete half: ONE delete-only custom role, bound TWICE,
# each binding scoping WHERE. The two surfaces:
#  - the lease objects (runs/<id>/lease — the reclaim step; a
#    startsWith(runs/) && endsWith("/lease") match no record,
#    tfstate, or report object can satisfy), and
#  - the reports/ prefix (the drift replace's delete half — the
#    create half is the writer role's reports/ arm, and only the
#    drift object lives there by the layout).
# Splitting delete from create is what keeps the design's honest
# residual true — "the lease-writer set is exactly the trusted
# tier": the sweep can END a dead run's lease but can never CREATE
# or REWRITE one, so a hostile sweep cannot forge liveness; the
# future tfstate objects under runs/ stay outside its reach; and
# the terminal records are reachable by NO sweep-held delete at
# all (the runs/ arm requires the /lease suffix, the reports/ arm
# does not touch runs/) — append-only history, structurally.
resource "google_project_iam_custom_role" "lrd_sweep_reclaim" {
  role_id     = "lrd_sweep_reclaim"
  title       = "lrd sweep reclaim"
  description = "lrd reconcile pass: the sweep's DELETE verb — on exactly the lease objects (runs/*/lease, the reclaim step) and the reports/ prefix (the drift replace's delete half). No create/update: the lease-writer set stays the trusted tier; the records are never deletable."
  stage       = "GA"
  permissions = [
    "storage.objects.delete",
  ]
}

resource "google_storage_bucket_iam_member" "sweep_reclaim" {
  bucket = google_storage_bucket.registry.name
  role   = google_project_iam_custom_role.lrd_sweep_reclaim.id
  member = "serviceAccount:${google_service_account.sweep.email}"

  condition {
    title       = "lrd_sweep_reclaim_leases_only"
    description = "The reclaim's delete authority: the lease objects under runs/ (endsWith /lease). Records, the drift report, and future tfstate objects never match."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/runs/\") && resource.name.endsWith(\"/lease\")"
  }
}

# The drift replace's delete half: the same delete-only role, scoped
# to reports/ only — a GCS object replace is a create (granted by
# the writer role's reports/ arm) that deletes the overwritten
# generation, so without this binding the drift dedup would 403 on
# the first set change after the initial write. Deliberately NOT
# folded into the writer binding: that binding's condition reaches
# the runs/ records, and the sweep must never hold delete on
# runs/*.json (the append-only invariant).
resource "google_storage_bucket_iam_member" "sweep_drift_replace" {
  bucket = google_storage_bucket.registry.name
  role   = google_project_iam_custom_role.lrd_sweep_reclaim.id
  member = "serviceAccount:${google_service_account.sweep.email}"

  condition {
    title       = "lrd_sweep_drift_replace_reports_only"
    description = "The drift replace's delete authority: the reports/ prefix only (the drift object's overwritten generation). Nothing under runs/ matches."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.registry.name}/objects/reports/\")"
  }
}

output "bucket" {
  description = "The registry bucket's name (the lrd run/reconcile client's gs:// target)."
  value       = google_storage_bucket.registry.name
}

output "bucket_url" {
  description = "The registry bucket's URL — the lease and record prefix root (gs://<bucket>)."
  value       = "gs://${google_storage_bucket.registry.name}"
}

output "sweep_sa_email" {
  description = "The sweep SA's email — the reconcile job's WIF impersonation target (the GCP_PROVISIONER_SA-shaped variable of build item 4)."
  value       = google_service_account.sweep.email
}
