# The lrd vm-launcher custom role (work item #7, option A phase 1):
# the run-invariant half of the vm-launch fence — ONE project-level
# custom role (`projects/<project>/roles/lrd_vm_launcher`) carrying
# exactly the nine instance/disk/subnet permissions the per-run
# launcher SA is granted. The role's permissions never vary by run;
# only the BINDINGS are per-run (the subject-namespace-conditioned
# project member and the subnet member, infra/ssh-poc/main.tf),
# exactly like lrd-cache: the shared object is operator-applied
# once, the per-run stack only references it.
#
# WHY THIS IS NOT IN THE PER-RUN STACK (the round-1 lesson, pipeline
# 3144476889): the CI provisioner identity (live IAM per
# docs/architecture.md: compute.admin, dns.admin, AR admin,
# iam.serviceAccountAdmin/User, resourcemanager.projectIamAdmin, ...)
# can create SAs and set service/project-level IAM but holds NO
# iam.roles.* — a per-run `google_project_iam_custom_role` died 74s
# into `tofu apply` with 403 iam.roles.get, after the launcher SA was
# created but before the role or either binding. Custom roles are an
# ORGANIZER/owner-shaped authority this repo's CI identity
# deliberately does not carry (the same basic-role-shaped gap that
# keeps role administration out of the provisioner's grants), so the
# role must be applied by the OPERATOR, once, with operator
# credentials — the same one-time-setup exception as
# scripts/setup-gcp-wif.sh and infra/lrd-cache. A second reason,
# independent of the 403: per-run custom roles churn quota —
# soft-deleted roles count against the org's custom-role quota
# through the 7-day undelete window, so a reaping run loop would
# slowly eat it.
#
# ONE-TIME APPLY (operator, with operator gcloud credentials — the
# AGENTS.md operator-setup exception):
#
#   cd infra/lrd-vm-launcher-role && tofu init && tofu apply
#
# After that apply, every per-run `vm_launch=true` stack binds this
# role by its literal id; a per-run apply BEFORE it fails loudly at
# the binding (the missing-role error names this module).
#
# RE-APPLY OWED FOR THE NINTH PERMISSION (2026-12-03, phase 1 of the
# stock-boot-mutate design, work item #8): the role was applied
# 2026-12-02 with the eight-permission set; adding
# compute.instances.setMetadata (below) needs ONE follow-up operator
# apply of this module — same command, operator credentials. Until it
# lands, a per-run create carrying the startup-script metadata item
# 403s on setMetadata, naming this module; that 403 is the owed
# operator step, not a fence behavior to work around.
terraform {

  # Shared remote state for the baseline-apply CI job: same bucket the
  # shared project's prod state lives in, distinct prefix tree per
  # module. The state was local (operator's machine) before this
  # backend landed; the one-time lift for modules applied before is
  # `tofu init -migrate-state` on the applying machine (documented in
  # docs/dispatch-reference.md, "Baseline infrastructure").
  backend "gcs" {
    bucket = "REPLACE_ME_TFSTATE_BUCKET"
    prefix = "forge-agent-infra/infra/lrd-vm-launcher-role"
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
  description = "The GCP project hosting the role (REPLACE_ME_PROJECT)."
  type        = string
  default     = "REPLACE_ME_PROJECT"
}

provider "google" {
  project = var.project
}

# The launcher's custom role: the MINIMAL phase-1 permission set.
# Deliberately absent, with reasons:
#  - NO iam.serviceAccountUser: the launcher cannot attach any SA to
#    the VMs it creates, so created VMs are SA-LESS test subjects
#    (target-1's shape: test subjects, not actors) and the metadata
#    server serves them no credentials. This is the
#    anti-privilege-escalation invariant — an agent that compromised
#    the launcher identity cannot mint a stronger cloud identity to
#    hide behind.
#  - NO compute.images.*: the loop boots from PUBLIC stock OS images
#    (usable by every project by default, per the Compute Engine
#    images docs) — the agent can neither REGISTER an image (no
#    compute.images.create) nor boot a PRIVATE one (no
#    compute.images.useReadOnly), so the only bootable seeds are
#    vendor stock, and what runs after dd is exactly the bytes the
#    agent built.
#  - NO external-IP verb (compute.subnetworks.useExternalIp,
#    compute.addresses.use): created VMs get no access_config, like
#    target-1.
#  - NO compute.instances.setTags — and the phase-1 create shape is
#    TAGLESS BY DESIGN (2026-12-03, the stock-boot-mutate ruling):
#    subject darkness is structural (the VPC's network-wide
#    deny-all-egress, infra/ssh-poc — tag-independent since round 6)
#    and the subject SSH ingress is the SUBNET-scoped dev_to_subject
#    rule, not the target tag, so neither the loop nor the fence
#    wants the verb. The proving run's round-4 dispatch (issue #8,
#    2026-12-03) confirmed live that a tagged create 403s on it; the
#    tagless create is the shape that works, and a future run that
#    wrongly adds tags gets the same 403 BY DESIGN.
# compute.instances.setMetadata IS in the role, for exactly one use:
# the CREATE-TIME startup-script metadata item that injects the run's
# SSH key into a stock-boot-mutate subject (phase 1, work item #8).
# This is GCE's designed first-boot mechanism — the Compute Engine
# startup-scripts docs name compute.instances.setMetadata as the
# permission for passing a startup script at create — and the same
# mechanism the dev VM's own dev-init rides (the symmetry the design
# leans on); the round-4 dispatch found the hard way that ANY
# create-time metadata item 403s without the verb. Fence honesty,
# stated plainly: the verb is subject-namespace-conditioned like
# every instance verb here (it cannot touch the tf-managed trio's
# metadata — the dev VM's own ssh-keys item included — because the
# condition excludes those names by construction). What it DOES add
# is exactly the in-guest authority the design wants, and nothing
# broader: round 4 proved the data plane CLOSED without the verb (no
# create-time metadata at all), and with it the launcher reaches
# only guests already confined by the namespace, the subnet-only
# grant, SA-less-ness, and the VPC's egress deny — the short-lived
# subjects it created in order to mutate. It is not a hand-rolled
# key path; it is the platform's key path, ridden exactly once, at
# create.
# compute.subnetworks.use is in the role but is only EFFECTIVELY
# granted by the per-run subnet-level binding (infra/ssh-poc) — see
# its comment.
#
# Run-invariant BY CONSTRUCTION: the per-run stacks grant this role
# through CONDITIONAL bindings (the DISJOINT SUBJECT-NAMESPACE
# condition `lrd-<run id>-t-` — the tf-managed trio can never match
# it by construction, the round-6 ruling on sol's HIGH 6 — and the
# subnet member); the role itself carries no run identity, so one
# role serves every run and the fence's permission set is reviewed
# in exactly one place. Changing this list is a trust-model change:
# update docs/architecture.md's vm-launcher row in the same commit.
resource "google_project_iam_custom_role" "lrd_vm_launcher" {
  role_id     = "lrd_vm_launcher"
  title       = "lrd vm-launcher"
  description = "Per-run test-VM launcher (lrd, #7 option A): instance/disk verbs + create-time startup-script setMetadata, fenced by the subject-namespace condition and the subnet-level subnetworks.use grant."
  stage       = "GA"
  permissions = [
    "compute.instances.create",
    "compute.instances.get",
    "compute.instances.list",
    "compute.instances.delete",
    "compute.instances.setMetadata",
    "compute.instances.getSerialPortOutput",
    "compute.disks.create",
    "compute.disks.delete",
    "compute.subnetworks.use",
  ]
}

output "role_id" {
  description = "The role's full id as the per-run bindings reference it (projects/<project>/roles/lrd_vm_launcher)."
  value       = google_project_iam_custom_role.lrd_vm_launcher.id
}
