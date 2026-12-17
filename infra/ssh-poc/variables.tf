variable "project" {
  description = "GCP project to deploy into. The REPLACE_ME_PROJECT placeholder default and its guard force a conscious retarget; we only create lrd-* resources."
  type        = string
  default     = "REPLACE_ME_PROJECT"

  validation {
    condition     = var.project == "REPLACE_ME_PROJECT"
    error_message = "This slice is scoped to REPLACE_ME_PROJECT; do not retarget it without reviewing the shared-project ownership contract."
  }
}

variable "region" {
  type    = string
  default = "us-east1"
}

variable "zone" {
  type    = string
  default = "us-east1-b"
}

variable "prefix" {
  description = "Resource name prefix; ownership marker in this shared project."
  type        = string
  default     = "lrd-"

  validation {
    condition     = can(regex("^lrd-", var.prefix))
    error_message = "The prefix must start with 'lrd-'; it is the ownership marker in the shared project."
  }
}

variable "subnet_cidr" {
  description = "Per-environment DEV subnet CIDR. The lrd allocation space is 10.200.N.0/24: slots 0 (dev) and 1 (appliance) are the legacy single environment, and `lrd resolve` derives a run's pair deterministically from its run id — dev at 10.200.N.0/24 (N from 2 to 125 inclusive) and appliance at 10.200.(N+124).0/24, a disjoint range, so a run's two subnets can never overlap each other. Parallel environments in the shared project must not overlap; distinct run ids hash to distinct slots with high probability (a collision is possible but harmless across the unpeered per-run VPCs)."
  type        = string
  default     = "10.200.0.0/24"
}

variable "appliance_subnet_cidr" {
  description = "Per-environment APPLIANCE subnet CIDR (the sole NAT user; the dev subnet stays dark). Allocated as the dev slot + 124 by `lrd resolve` (see var.subnet_cidr); the default is the legacy single environment's hardcoded range."
  type        = string
  default     = "10.200.1.0/24"

  validation {
    condition     = can(regex("^10\\.200\\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\\.0/24$", var.appliance_subnet_cidr))
    error_message = "appliance_subnet_cidr must be a /24 inside the lrd 10.200.0.0/16 allocation space."
  }
}

variable "appliance_ip" {
  description = "Static internal IP of the appliance inside var.appliance_subnet_cidr (the dev VM's proxy/DNS/inference target; handed to dev-init.sh via the lrd-appliance-ip instance metadata key). Set by `lrd resolve` alongside the subnets; must lie inside var.appliance_subnet_cidr — the module passes it through verbatim, so the pair must agree."
  type        = string
  default     = "10.200.1.10"

  validation {
    condition     = can(regex("^10\\.200\\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\\.([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$", var.appliance_ip))
    error_message = "appliance_ip must be a plain IPv4 address inside the lrd 10.200.0.0/16 allocation space."
  }
}

variable "machine_type" {
  description = "Dev VM machine type. Nested-virt-capable by default (N2 family; E2 EXCLUDES nested virtualization on GCP) - OS developers sanity-check kernels locally instead of debugging failing remote boots over serial console. The appliance stays e2-small."
  type        = string
  default     = "n2-standard-2"
}

variable "bootstrap_image" {
  description = "lrd bootstrap container image the startup shims pull from lrd-bootstrap (the toolchain-only repository, ADR-0006). CI/deploy should pin by digest (image@sha256:...; `just image-push` prints it) - the sha-tag default is only a bootstrap-time convenience until the coordinator pushes the image and pins the digest immediately after this lands."
  type        = string
  default     = "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd@sha256:472f290622a059d05ea31a163d47fd2e43094a07e40c125e1ffdcf6ce1a5991c"
  # ^ digest-pinned build of commit 79803aa (Cloud Build, cloudbuild.yaml)

  # Either a sha tag (short git SHA, 7-40 hex) or a full sha256 digest;
  # both are immutable-ish references into exactly the lrd-bootstrap
  # repository (or its lrd-staging twin during the transition) —
  # a bare mutable tag from some other registry must not reach the
  # shims.
  validation {
    condition = anytrue([
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd:[0-9a-f]{7,40}$", var.bootstrap_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd@sha256:[0-9a-f]{64}$", var.bootstrap_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-staging/lrd:[0-9a-f]{7,40}$", var.bootstrap_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-staging/lrd@sha256:[0-9a-f]{64}$", var.bootstrap_image)),
    ])
    error_message = "bootstrap_image must be us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd (or lrd-staging/lrd during the transition), referenced by sha tag (<repo>:<7-40 hex>) or digest (<repo>@sha256:<64 hex>); pin by digest in CI/deploy."
  }
}

variable "appliance_services_image" {
  description = "Appliance services container (squid+dnsmasq+agentgateway, built from Containerfile.appliance) the appliance bootstrap pulls from lrd-bootstrap and runs with the configs it generates at boot (bind-mounted read-only). CI/deploy pins by digest (image@sha256:...; `just image-appliance-push` prints it). The all-zeros placeholder default is DELIBERATE: until the first image-build run pins a real digest, the appliance bootstrap fails LOUDLY at the pull step naming the recovery - there is intentionally no dnf fallback, which would hide the minutes of cold package installs this container removes and fork the trust surface back onto host packages."
  type        = string
  default     = "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance@sha256:b0b0947bfcf2b29509c3ad4c7116dd3ca71be1ca8f00330d238f73f1c31f63c5"

  # Either a sha tag (short git SHA, 7-40 hex) or a full sha256 digest;
  # both are immutable-ish references into exactly the lrd-bootstrap
  # (or lrd-staging, during the transition) repository — a bare
  # mutable tag from some other registry must not reach the bootstrap.
  validation {
    condition = anytrue([
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance:[0-9a-f]{7,40}$", var.appliance_services_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance@sha256:[0-9a-f]{64}$", var.appliance_services_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance:[0-9a-f]{7,40}$", var.appliance_services_image)),
      can(regex("^us-east1-docker\\.pkg\\.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance@sha256:[0-9a-f]{64}$", var.appliance_services_image)),
    ])
    error_message = "appliance_services_image must be us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance (or lrd-staging/lrd-appliance during the transition), referenced by sha tag (<repo>:<7-40 hex>) or digest (<repo>@sha256:<64 hex>); pin by digest in CI/deploy."
  }
}

variable "rhel_image_family" {
  description = "Public GCE RHEL image family (PAYG) for the dev VM. RHEL 10 by default; rhel-9 remains selectable for work targeting the older major."
  type        = string
  default     = "rhel-10"
}

variable "target_machine_type" {
  description = "Test subject (target-1) machine type. A general-purpose shape big enough to run the thing under test alongside the harness."
  type        = string
  default     = "n2-standard-2"
}

variable "target_disk_gb" {
  description = "Test subject (target-1) boot disk size in GB; larger than the dev VM's 20 to leave room for kernel builds and their artifacts."
  type        = number
  default     = 50

  validation {
    condition     = var.target_disk_gb >= 10 && var.target_disk_gb == floor(var.target_disk_gb)
    error_message = "target_disk_gb must be a whole number of GB of at least 10."
  }
}

variable "target_image_family" {
  description = "Public GCE RHEL image family (PAYG) for the test subject; defaults to the same major as the dev VM. Test subjects are RHEL by default (see the design doc's test-target section)."
  type        = string
  default     = "rhel-10"
}

variable "forge_token_enabled" {
  description = "Whether the appliance opts in to the optional forge read token (lrd-forge-read-token in Secret Manager). When true, the appliance SA gets the secretAccessor grant on that secret, the flag is passed to the bootstrap (instance metadata), and the bootstrap attempts the fetch. Default false: with no grant and no fetch, a missing or unreadable secret can never break the bootstrap. Header injection itself stays disabled until a TLS-terminating forge proxy exists (see docs/ADRs/0003-strict-egress-via-the-appliance.md)."
  type        = bool
  default     = false
}

variable "egress_allowlist" {
  description = "ADDITIONAL squid dstdomain entries — the environment spec's egress.allowlist, projected by `lrd resolve` into these tfvars. Merged at generation with the appliance's compiled floor (ALLOWED_SITES in the lrd bootstrap): the bootstrap renders squid.conf from the union and enforces the order-independent subdomain invariant on the MERGED set before writing (squid FATALs on overlapping dstdomain entries — the round-4 incident; an entry overlapping the floor is refused, never deduped silently). `lrd resolve` already refuses such an entry at the SPEC boundary; the validation here is the second, spec-independent check, so a hand-written tfvars cannot smuggle a malformed entry past the plan either. Empty list (default, and every checked-in spec today): the floor alone renders, byte-identical to the pre-projection configs. TRUST: the entries are spec-authoritative content on the AGENT_SPEC precedent — a pipeline variable may only SELECT among repo-reviewed .ncl files, never supply entry text, and the compiled floor always renders beneath them (additions are strictly additive)."
  type        = list(string)
  default     = []

  validation {
    # Mirrors the bootstrap's is_valid_dstdomain_entry EXACTLY (the
    # agent_user lockstep precedent; pinned by a Rust test so the two
    # cannot drift): an optional single leading '.', then
    # dot-separated labels of [a-z0-9] with interior '-' only, each
    # 1-63 bytes. The 253-byte total cap rides the length() arm
    # because the regex alone cannot express it.
    condition = alltrue([
      for entry in var.egress_allowlist :
      can(regex("^[.]?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", entry)) && length(entry) <= 253
    ])
    error_message = "each egress_allowlist entry must be a dstdomain entry: an optional leading '.' then dot-separated lowercase labels (letters/digits with interior '-', each 1-63 bytes, at most 253 total) — no wildcard, port, scheme, or path."
  }
}

# Issue #19's narrow bridge: when true the dev VM attaches the
# per-run PULL-ONLY identity (lrd-<run id>-np), which can read
# lrd-bootstrap alone — the narrow dispatch stages no repos and
# installs no build-env, and ADR-0006's fence keeps the shared
# staging registry's private images out of reach. It is NOT a
# no-identity shape: the bootstrap image pull rides the attached SA's
# metadata token, like every other shape.
variable "dev_no_sa" {
  description = "True attaches the narrow pull-only identity (lrd-<run id>-np) to the dev VM — ADR-0006: reader on lrd-bootstrap alone (narrow dispatch shape)."
  type        = bool
  default     = false

  validation {
    condition     = !(var.dev_no_sa && var.vm_launch)
    error_message = "dev_no_sa and vm_launch cannot both be true: the launcher shape requires the staging/cache reader grants the narrow shape refuses."
  }
}

variable "vm_launch" {
  description = "Whether the dev VM's single attached identity is the per-run vm-launcher (lrd-<run id>-vl) instead of the staging reader — work item #7 option A, phase 1: agent-driven test VM launch. True creates the launcher SA and grants it the SHARED run-invariant custom role (infra/lrd-vm-launcher-role, operator-applied once; exactly the NINE permissions: compute.instances.create/get/list/delete/setMetadata/getSerialPortOutput + compute.disks.create/delete + compute.subnetworks.use — setMetadata exists for exactly the create-time startup-script item of the stock-boot-mutate loop, the same GCE first-boot mechanism the dev VM's own dev-init rides) via a project-level grant behind the DISJOINT SUBJECT-NAMESPACE IAM condition (names under lrd-<run id>-t- ONLY — the tf-managed trio lrd-<run id>-vm/-appliance/-target-1 can never match by construction, so the launcher cannot delete the environment it runs in; a run whose id ends in -t collides with this namespace and the dispatch collision guard refuses such concurrent runs; the long-standing create-time-condition question is ANSWERED live — the proving run's round-4 dispatch, issue #8, 2026-12-03: a tagless in-namespace create returned 200, so GCE evaluates resource.name at create and admits the namespace, and the fail-closed fallback stays unneeded) and a subnet-level grant on exactly this environment's subnet (the structural network confinement: the launcher cannot place a VM anywhere else). The launcher ALSO carries the staging + lrd-cache reader grants, because GCE allows exactly ONE attached SA per instance and the bootstrap's registry pulls depend on them. Deliberately ABSENT from the role: iam.serviceAccountUser (created VMs are SA-less test subjects like target-1 — the anti-privilege-escalation invariant: a compromised launcher cannot mint a stronger cloud identity), compute.images.* (only public stock images can boot — the agent registers no image and cannot reference a private one), compute.instances.setTags (the phase-1 create shape is TAGLESS by design: the subject SSH ingress is the subnet-scoped dev_to_subject rule, not a target tag — a create built with tags 403s on the absent verb), and any external-IP verb. Agent-created subjects boot the stock gallery image AS the machine (the stock-boot-mutate loop, round 7): the create's startup-script metadata item injects the run's SSH key, the dev VM SSHes in over dev_to_subject and mutates the running system (dnf-installing the built RPMs, or a custom kernel), reboots, verifies inside, deletes — the bootc built-disk/dd flow is phase 2, deferred. Subject DARKNESS is structural either way (the VPC's explicit deny-all-egress, round 6, darkens every instance that is neither the dev VM nor the appliance, tag or no tag). HONEST RESIDUALS: spend is bounded by project quotas and teardown discipline, not hard-capped (IAM cannot cap instance count or machine type); and while vm_launch is true the staging-reader SA (lrd-<run id>-sr) still exists but holds no grants and is attached to nothing."
  type        = bool
  default     = false
}

variable "agent_user" {
  description = "The SEAT user (work item #16, seat slice 1): the unprivileged account the dispatched agent session runs as. Projected from the Nickel spec (instances.dev.agent_user, default \"agent\") into this variable, then into the lrd-agent-user instance metadata key the startup shim forwards to `lrd bootstrap dev --agent-user`. The bootstrap creates the user (useradd -m, kvm group for unprivileged /dev/kvm, subuid/subgid ranges for rootless podman, ~/src workspace it owns, its own opencode config) and the CI agent session drops to it with `runuser -l`. TRUST: the seat is UNPRIVILEGED BY DEFAULT — no sudo (that is var.agent_sudo), no forge tokens, no authfile in its context (docs/architecture.md's seat row, including the metadata caveat: the GCE metadata server mints the VM's attached-SA tokens to any process on the VM regardless of user, so the seat bounds in-VM blast radius, not cloud identity reach). The value must be a POSIX login name and must not be root — the resolver enforces both at the spec boundary, and the tf validation here is the second, spec-independent check (a hand-written tfvars cannot smuggle a privileged seat name either)."
  type        = string
  default     = "agent"

  validation {
    # Mirrors the resolver's is_posix_login_name EXACTLY: 1-32
    # chars, ASCII letters/digits, with '-', '_', '.' allowed only
    # INTERIOR — the first AND last characters must be alphanumeric
    # (the old form allowed a trailing '-', which the Rust side
    # rejects; a bad name must fail HERE at plan time, not
    # mid-bootstrap). Kept in lockstep by a pinned test
    # (the_seat_default_matches_the_resolver_and_tf_defaults).
    condition     = can(regex("^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,30}[a-zA-Z0-9])?$", var.agent_user)) && var.agent_user != "root"
    error_message = "agent_user must be a POSIX login name (1-32 chars, ASCII letters/digits with interior '.', '_', '-', alphanumeric first and last), and must not be \"root\": the seat is the unprivileged user by design."
  }
}

variable "agent_sudo" {
  description = "Whether the seat user (var.agent_user) gets passwordless sudo — work item #16's spec-declared, trust-model-recorded exception to the unprivileged-by-default seat. Projected from the Nickel spec (instances.dev.agent_sudo, default false) into the lrd-agent-sudo instance metadata key; when true the bootstrap writes /etc/sudoers.d/lrd-agent (mode 0440, validated with `visudo -c`, removed again when the flag is false so the opt flips both ways deterministically). Default false: no sudoers drop-in exists at all and the seat has no in-VM privilege path — the privileged flows (bootc install --privileged, bcvk to-disk onto the boot disk, host-mutating dnf) are what this opt or the secondary root VM (slice 2) exist for."
  type        = bool
  default     = false
}

variable "dev_ssh_keys" {
  description = "The dev VM's ssh-keys instance metadata ENTRIES, one '<user>:<public key>' line per element (GCE's multi-entry format; the module joins them with newlines). Composed by `lrd run` from LRD_SSH_PUBLIC_KEY (the run owner's key) plus AGENT_COORDINATOR_SSH_KEY (the dispatching coordinator's key, so `lrd attach` from the coordinator authenticates) — NOT specifiable in the Nickel spec, like the run id: per-invocation caller material injected into the tfvars. Empty list (default): the dev VM keeps OS Login and the legacy gcloud SSH path. Trust decision: the run OWNER provisions keys into a VM they own; anyone who can create a pipeline (Developer+) can add the coordinator key, i.e. grant root SSH on the run's VM to a key of their choosing — no wider than the CI's own key path (pipeline variables are member-readable, and a public key is not a secret). Residual: anyone with compute.instances.setMetadata on the instance could add keys (the provisioner SA already owns the instances); root login is accepted (the environment, not any in-VM account, is the principal)."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for entry in var.dev_ssh_keys :
      can(regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}:ssh-[A-Za-z0-9@.\\-]+ [A-Za-z0-9+/=]+( .*)?$", entry))
    ])
    error_message = "each dev_ssh_keys entry must be a single-line '<user>:<OpenSSH public key>' metadata entry (user is 1-32 chars, key is 'ssh-<type> <base64> [comment]')."
  }
}
