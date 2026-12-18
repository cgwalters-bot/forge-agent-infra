# forge-agent-infra slice 0: a RHEL VM with no attached service account
# and no direct internet connectivity (no external IP, no Cloud NAT),
# reachable only via IAP-forwarded SSH (gcloud delegation).
#
# Containment notes: the dev subnet has no NAT and the test subject's
# egress is denied at the network layer (see
# google_compute_firewall.target_egress_deny), and external resolution
# via the metadata resolver is suppressed by the DNS server policy and
# blackhole address below (mechanism proven in
# research/dns-suppression-spike.md, repo root — outside the site
# tree). The appliance, as the trusted-side sole external resolver,
# holds its own DNS config.
#
# Other properties, on purpose:
#  - dedicated VPC/subnet; the project's shared `default` and
#    `internal-only` networks and their rules are not touched or referenced
#  - SSH ingress allowed only from Google's IAP forwarding range
#    (35.235.240.0/20); direct SSH from anywhere else is denied
#  - no SA with write or broad-read authority: exactly one attached
#    identity (google_service_account.lrd_staging_reader) whose only
#    grant is read-only on the lrd-staging Artifact Registry repository,
#    for pulling input images; the metadata server serves no other
#    credentials to guest root. With var.vm_launch the attached
#    identity becomes the per-run vm-launcher (same reader grants
#    plus a fenced compute role — see the vm-launcher resources
#    below; still no write or broad-read authority)
#  - dev VM SSH: OS Login via *instance* metadata by default; when the
#    run owner provisions metadata SSH keys (dev_ssh_keys), OS
#    Login is DISABLED for the dev VM and only those keys log in (see
#    the dev instance below — the CI path, which cannot use gcloud's
#    OS Login SSH under workload-identity federation)

locals {
  network_tag = "${var.prefix}iap-ssh"
  # Source tag for the dev VM: identifies it as the source of
  # internal traffic toward the test subject.
  dev_tag = "${var.prefix}dev"
  # Target tag for the test subject: the firewall from the dev VM
  # aims here.
  target_tag = "${var.prefix}target"
  # The dev VM's single attached identity, and the identity its two
  # Artifact Registry reader grants follow: the staging reader
  # (lrd-<run id>-sr) by default; the vm-launcher when var.vm_launch
  # is set — GCE allows exactly ONE attached SA per instance, so the
  # launcher must carry the reader grants the bootstrap's registry
  # pulls depend on. Chosen pattern (conditional email, not
  # count-gating the reader SA or adding parallel bindings): a
  # vm_launch=false plan stays byte-identical to the pre-vm-launch
  # plans (count-gating the staging reader would add a moved-resource
  # note to every legacy plan; parallel launcher bindings would leave
  # the reader grants dangling on an unattached SA), and the grants
  # always sit on exactly the attached identity. The one() over the
  # count-gated launcher's splat is the null-safe reference: HCL
  # evaluates both ternary arms, and an empty splat is [] (one() ->
  # null), never an out-of-range index.
  # Narrow (var.dev_no_sa) attaches the pull-only narrow SA instead
  # of staging-reader; with var.vm_launch the per-run launcher.
  # False keeps the reader shape.
  # NOTE (2026-12-15, a past review finding): the staging/cache reader
  # bindings below follow the attached identity only for the ordinary
  # and launcher shapes — the narrow shape attaches lrd_narrow_pull
  # and must receive reader on lrd-bootstrap ONLY (ADR-0006). A live
  # narrow run (pipeline 3199824150) attached staging+cache readers
  # before this gate existed; the fix below refuses them for narrow.
  narrow          = var.dev_no_sa
  dev_vm_sa_email = var.vm_launch ? one(google_service_account.vm_launcher[*].email) : (var.dev_no_sa ? google_service_account.lrd_narrow_pull.email : google_service_account.lrd_staging_reader.email)
  # The shared, operator-applied vm-launcher custom role
  # (infra/lrd-vm-launcher-role), referenced by its literal id — the
  # why and the ordering precondition live with the vm-launcher
  # fence below.
  vm_launcher_role_id = "projects/${var.project}/roles/lrd_vm_launcher"
}

resource "google_compute_network" "this" {
  name                    = "${var.prefix}net"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

# 10.200.0.0/24 lies inside the shared auto-mode range (10.128.0.0/9) but
# does not overlap any OBSERVED allocation (10.142.0.0/20 for the
# workstations); isolated unpeered VPCs may overlap without conflict.
# If this VPC is ever peered or attached to a shared VPN, re-inventory
# and pick a range outside 10.128.0.0/9.
resource "google_compute_subnetwork" "this" {
  name          = "${var.prefix}subnet"
  region        = var.region
  network       = google_compute_network.this.id
  ip_cidr_range = var.subnet_cidr

  # Private Google Access: reach Google APIs (e.g. Artifact Registry,
  # us-east1-docker.pkg.dev) directly from this subnet without any
  # internet path. Needed for input-context staging (OCI images pulled
  # from the lrd-staging repository) while keeping the subnet dark
  # otherwise.
  private_ip_google_access = true
}

# DNS suppression, part 1: the blackhole. A reserved internal address
# in the dev subnet that nothing listens on. The DNS server policy
# below forwards all external queries here, where they time out and
# synthesize SERVFAIL — the fail-closed mechanism proven in
# research/dns-suppression-spike.md, repo root — outside the site
# tree (outbound forwarding beats the type-specific RPZ approach
# tested there).
#
# Deterministic last-usable address of the subnet: GCP reserves the
# four lowest addresses and the two highest, so cidrhost(..., -3) is
# always the last usable IP (.253 in the default /24). Never attach a
# VM to this address and never point the policy at a public resolver.
#
# Living in the subnet means the dependency graph destroys it BEFORE
# google_compute_subnetwork.this on run-id migration — the address can
# no longer block subnet destruction the way the out-of-band
# lrd-dns-blackhole reservation did.
resource "google_compute_address" "dns_blackhole" {
  name         = "${var.prefix}dns-blackhole"
  region       = var.region
  subnetwork   = google_compute_subnetwork.this.id
  address      = cidrhost(var.subnet_cidr, -3)
  address_type = "INTERNAL"
  purpose      = "GCE_ENDPOINT"

  description = "Reserved unused target for fail-closed DNS forwarding; do not attach to a VM"
}

# DNS suppression, part 2: the outbound server policy binding to THIS
# VPC. The metadata resolver answers external names regardless of
# attached credentials (an exfil channel no L7 proxy covers — see the
# design doc's DNS notes); forwarding everything to the dead address
# above closes it for all record types and transports, while query
# logging keeps the evidence path for acceptance tests.
#
# The policy references the network by name, so a run-id migration
# (VPC rename) recreates it bound to the new network and destroys the
# old binding automatically — this was the exact failure mode of the
# out-of-band lrd-dns-log policy. One policy per network: do not add a
# second google_dns_policy for this VPC.
resource "google_dns_policy" "dns_suppression" {
  name        = "${var.prefix}dns-suppress"
  description = "forge-agent-infra fail-closed DNS forwarding to a reserved unused private IP, with query logging"

  enable_logging = true

  # Bound to this environment's network only; follows renames.
  networks {
    network_url = google_compute_network.this.self_link
  }

  alternative_name_server_config {
    target_name_servers {
      ipv4_address    = google_compute_address.dns_blackhole.address
      forwarding_path = "private"
    }
  }
}

resource "google_compute_firewall" "iap_ssh" {
  name          = "${var.prefix}allow-iap-ssh"
  network       = google_compute_network.this.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"] # Google IAP TCP forwarding only
  target_tags   = [local.network_tag]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# Resolve the image family to an immutable, dated image at PLAN time so
# the reviewed plan names the exact image that will boot.
data "google_compute_image" "rhel" {
  family  = var.rhel_image_family
  project = "rhel-cloud"
}

# Same plan-time pinning for the test subject, whose image family is
# independently selectable (CVE backports need the affected minor).
data "google_compute_image" "target_rhel" {
  family  = var.target_image_family
  project = "rhel-cloud"
}

resource "google_compute_instance" "dev" {
  name         = "${var.prefix}vm"
  machine_type = var.machine_type
  zone         = var.zone
  # iap-ssh: operator SSH via IAP; dev: source tag for the
  # dev-to-target firewall below.
  tags = [local.network_tag, local.dev_tag]
  # Attaching the staging-reader SA requires a stop/start; acceptable for
  # the PoC dev VM.
  allow_stopping_for_update = true

  # Nested virtualization for the boot-tier testing loop (bcvk
  # ephemeral VMs boot the built image with the host's QEMU+KVM).
  # The machine type is N2 by default (E2 excludes nested virt on
  # GCP), but the family alone does not enable VMX — the instance
  # must set it explicitly. The spec's nested_virt field is advisory;
  # this is where it is real.
  advanced_machine_features {
    enable_nested_virtualization = true
  }

  boot_disk {
    initialize_params {
      image = data.google_compute_image.rhel.self_link
      size  = 20
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.this.id
    # No access_config: no external IP.
  }

  # The only attached identity: read-only on the registries the dev
  # VM pulls from (see the IAM bindings below); with var.vm_launch,
  # the per-run vm-launcher, which carries those same reader grants
  # plus its fenced compute verbs (see google_service_account.vm_launcher);
  # with var.dev_no_sa (narrow dispatch), the per-run pull-only
  # identity scoped to lrd-bootstrap — the toolchain-only repository,
  # no private content (ADR-0006's registry isolation). The
  # cloud-platform scope is not the limiter; the IAM bindings are the
  # only bound.
  dynamic "service_account" {
    for_each = [1]
    content {
      email  = local.dev_vm_sa_email
      scopes = ["cloud-platform"]
    }
  }

  # The dev VM's SSH credentials. Two modes, keyed off
  # var.dev_ssh_keys (composed by `lrd run` from the run owner's
  # LRD_SSH_PUBLIC_KEY and the dispatch-time coordinator key
  # AGENT_COORDINATOR_SSH_KEY — never specifiable in the Nickel
  # spec, like the run id):
  #
  #  - empty list (operator default): OS Login via instance
  #    metadata; the operator reaches the VM with
  #    `gcloud compute ssh --tunnel-through-iap` and their user
  #    credentials.
  #
  #  - one or more '<user>:<key>' lines (CI, optionally with the
  #    coordinator's key as a second line): OS Login is disabled —
  #    with enable-oslogin=TRUE the guest agent IGNORES metadata
  #    ssh-keys, so both cannot coexist — and the metadata keys are
  #    the only way in, ridden via
  #    `gcloud compute start-iap-tunnel` + plain ssh. gcloud's OS
  #    Login SSH cannot be used by CI at all under
  #    workload-identity federation (a cascade of SDK bugs ending in
  #    sshd rejecting the impersonated SA's certificate; verified
  #    across six dogfood runs). block-project-ssh-keys keeps any
  #    project-wide key from silently widening access (this project
  #    sets none, but the flag makes that an invariant rather than an
  #    assumption).
  #
  # Trust decision: the run OWNER (the CI job that provisioned the
  # environment, or the operator) mints a per-run keypair and
  # provisions the public half into a VM they own; the private half
  # never leaves their machine, and the VM dies with the
  # environment. The coordinator key is the same grant to the
  # DISPATCHING machine — see the variable's trust statement.
  # Residual, stated honestly: anyone with
  # compute.instances.setMetadata on the instance could add keys —
  # the provisioner SA already owns the instances, so this adds no
  # new authority; and the login user defaults to root, which is not
  # a privilege escalation under this design (the environment, not
  # any in-VM account, is the principal).
  metadata = merge(
    {
      enable-oslogin  = length(var.dev_ssh_keys) == 0 ? "TRUE" : "FALSE"
      startup-script  = file("${path.module}/dev-init.sh")
      shutdown-script = "true"

      # Zonal-only internal DNS: this environment never resolves
      # global internal names (dnsmasq answers what it needs); matches
      # the project's VmDnsSetting cutover.
      vmDnsSetting = "ZonalOnly"

      # The lrd bootstrap image the shim pulls; injected as metadata so a
      # rebuild picks up a new image without rewriting the startup script.
      lrd-bootstrap-image = var.bootstrap_image

      # The appliance's static IP for this run's network allocation;
      # dev-init.sh reads it here (metadata is reachable before the
      # appliance's dnsmasq can answer the lrd-appliance name).
      lrd-appliance-ip = var.appliance_ip

      # The SEAT (work item #16, slice 1): the unprivileged user the
      # agent session runs as, and whether it opts into passwordless
      # sudo. Same metadata -> shim -> `lrd bootstrap dev` flag path
      # as the appliance's forge-token key; consumed by the
      # bootstrap's useradd/usermod/sudoers steps. agent_sudo rides
      # as an explicit "true"/"false" string (metadata values are
      # strings) exactly like the appliance's forge-token key.
      lrd-agent-user = var.agent_user
      lrd-agent-sudo = var.agent_sudo ? "true" : "false"
    },
    length(var.dev_ssh_keys) == 0 ? {} : {
      # GCE's multi-entry format: one '<user>:<key>' per line.
      ssh-keys = join("\n", var.dev_ssh_keys)

      block-project-ssh-keys = "TRUE"
    },
  )

  labels = {
    app         = "lrd"
    environment = "ssh-poc"
  }
}

# The test subject (target-1): the machine the kernel developer
# patches and boots. It is a TEST SUBJECT, not a trust-bearing
# component:
#  - NO service account: the metadata server serves it no credentials
#    at all, so guest root (assumed hostile or broken) holds nothing
#  - NO external IP and network-layer egress denied (all protocols,
#    all destinations - see google_compute_firewall.target_egress_deny):
#    PGA access is blocked by firewall, not just by lack of NAT, so
#    there is no egress in either direction
#  - reachable only from the dev VM on the internal network (same
#    subnet, same trust domain - see the firewall below)
#  - OS Login enabled so the OPERATOR can SSH in for debugging via
#    IAP (the iap-ssh tag); that path is IAM-gated on the operator,
#    not on anything the subject holds
#
# Serial console: output is readable by the operator via
#   gcloud compute instances get-serial-port-output ${var.prefix}target-1
# with no network path into the guest at all (the design doc's
# OS-dev windfall: early-boot debugging without a network). The dev
# VM could read it via the GCE API too, but that would need a narrow
# read permission granted to the dev VM's identity; for now
# operator-only is the documented behavior, and a narrow
# instances.getSerialPortOutput grant is the follow-up if the agent
# needs programmatic console access.
resource "google_compute_instance" "target" {
  name         = "${var.prefix}target-1"
  machine_type = var.target_machine_type
  zone         = var.zone
  # iap-ssh: operator debugging via IAP; target: ingress from the
  # dev VM.
  tags = [local.network_tag, local.target_tag]

  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = data.google_compute_image.target_rhel.self_link
      size  = var.target_disk_gb
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.this.id
    # No access_config: no external IP. Egress is denied by
    # google_compute_firewall.target_egress_deny below - the subject is
    # dark in both directions by firewall, not just by lack of NAT.
  }

  # No service_account block: test subjects hold nothing.

  metadata = {
    enable-oslogin = "TRUE"
    vmDnsSetting   = "ZonalOnly"
  }

  labels = {
    app         = "lrd"
    environment = "ssh-poc"
  }
}

# The dev VM may reach the test subject on all ports and protocols:
# they share the dev subnet and the same trust domain, and the
# kernel-test loop needs arbitrary ports (serial-over-TCP, kexec
# harness channels, whatever the subject boots). Ingress from
# anywhere else is denied by the VPC's default-deny posture.
# Kept as-is for BACK-COMPAT with TAGGED subjects (target-1, and any
# future create that carries the target tag); the phase-1
# stock-boot-mutate subjects are TAGLESS and ride dev_to_subject
# below instead — see that rule for why the tag-gate is no longer
# the loop's ingress.
resource "google_compute_firewall" "dev_to_target" {
  name        = "${var.prefix}allow-dev-to-target"
  network     = google_compute_network.this.name
  direction   = "INGRESS"
  source_tags = [local.dev_tag]
  target_tags = [local.target_tag]

  allow {
    protocol = "all"
  }
}

# The phase-1 data-plane ingress (round 7, the stock-boot-mutate
# design): SSH from the dev VM to TAGLESS agent-created subjects.
# Why a second rule at all: the launcher role deliberately carries no
# compute.instances.setTags (see infra/lrd-vm-launcher-role), so the
# designed phase-1 create shape omits tags entirely — and a tag-less,
# SA-less instance matches no tag- or SA-targeted rule. The only GCP
# shape that catches one is a rule with NO target (target omitted =
# every instance in the network — the same trick the deny-all egress
# rules below use), which is this rule's form.
# Scope, two ways (verified against the VPC firewall rules docs —
# ingress rules DO support destination ranges, alongside the source
# tags):
#  - source_tags: only the dev VM's tag sends packets — the same
#    trust domain and the same source as dev_to_target, never an
#    IP range;
#  - destination_ranges: the run's DEV subnet only. That is where
#    every subject sits BY CONSTRUCTION (the launcher's
#    compute.subnetworks.use is granted nowhere else — the subnet
#    binding is the structural network confinement), and where
#    target-1 already lives; it deliberately does NOT include the
#    appliance subnet, so the appliance's ingress surface stays
#    exactly its own dev_to_appliance_proxy service ports and this
#    rule opens nothing toward the trusted tier.
# The isolation argument, stated once: the PER-RUN VPC is the
# boundary (dedicated, unpeered — no rule in this network reaches
# another run's or the shared project's instances), so admitting
# dev-VM SSH toward this subnet adds no reachability that crosses a
# trust boundary. The tag-gate on dev_to_target was always
# belt-and-braces on top of that boundary — the darkness fence is
# the deny-all egress and the spend fence is the IAM role, both
# tag-independent (round 6) — and is now documented as such rather
# than load-bearing.
# Ports: tcp 22 ONLY — the phase-1 workflow is the SSH session and
# what it carries (commands, scp of the built RPMs — same port, same
# stream). The phase-2 podman-save ship rides the same SSH channel;
# anything wider the kernel-test loop needs still goes through the
# tagged dev_to_target above.
resource "google_compute_firewall" "dev_to_subject" {
  name        = "${var.prefix}allow-dev-to-subject"
  network     = google_compute_network.this.name
  direction   = "INGRESS"
  source_tags = [local.dev_tag]
  # Deliberately NO target_tags: every instance in the network (the
  # only shape a tagless, SA-less subject matches).
  destination_ranges = [var.subnet_cidr]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# The test subject's egress is denied at the NETWORK layer: all
# protocols, all destinations (v4 and v6), priority 100. "No NAT and no
# external IP" alone is not darkness - the dev subnet has Private
# Google Access, which would let the subject reach Google APIs (GCS,
# etc.) without any service account via anonymous or signed-URL
# requests. This rule makes the target actually dark: PGA access is
# blocked by firewall, not just by lack of NAT. GCP firewalls are
# stateful, so the IAP SSH ingress (35.235.240.0/20) and its return
# traffic, and the dev VM's connections to the subject, are unaffected.
# GCP does not allow mixing IPv4 and IPv6 ranges in one rule.
resource "google_compute_firewall" "target_egress_deny_v4" {
  name               = "${var.prefix}deny-target-egress-v4"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  priority           = 100
  target_tags        = [local.target_tag]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "target_egress_deny_v6" {
  name               = "${var.prefix}deny-target-egress-v6"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["::/0"]
  priority           = 100
  target_tags        = [local.target_tag]

  deny {
    protocol = "all"
  }
}

# --- Structural egress darkness (round 6 of the #7 proving
# campaign, the owner's ruling on sol's HIGH 6) ---
#
# The VPC's implied allow-egress is REPLACED by an explicit
# deny-all (v4 + v6, priority 1000) plus narrowly-scoped
# higher-priority allows (900). Why: the launcher's IAM condition
# cannot force an agent-created VM to carry the target tag (the
# role deliberately lacks compute.instances.setTags, and GCP
# egress is default-ALLOW), so a subject created without the tag
# was internet-dead (no NAT) but STILL reached Google APIs
# anonymously over Private Google Access — "dark like target-1"
# was caller-supplied, not structural. With the deny-all below,
# ANY instance in this VPC that is neither the dev VM (dev tag)
# nor the appliance (appliance tag, its carve-out lives in
# appliance.tf) is fully dark: no appliance, no PGA, no internal
# subnet, nothing — target tag or not. The target_egress_deny
# rules above stay at priority 100 as belt-and-braces for
# target-1 (and they predate this).
#
# The deny rules carry NO target: a firewall rule with no target
# applies to EVERY instance in the network, which is the only GCP
# shape that catches a tag-less, SA-less, agent-created VM (tag-
# and SA-targeted rules simply do not match one).
#
# The carve-outs, each the egress half of an existing designed
# path:
#  - dev tag -> the run's dev subnet (allow_dev_egress_subnet):
#    the test loop's forward path. dev_to_target admits the
#    ingress half (arbitrary ports and protocols — the
#    kernel-test channels); the dev VM's own connection-opening
#    packets need this egress half. Covers target-1 AND
#    launcher-created subjects: they sit in the same subnet.
#  - dev tag -> the appliance's static IP
#    (allow_dev_egress_proxy, in appliance.tf next to its ingress
#    mirror): tcp 53/3128/4000 + udp 53.
#  - dev tag -> 199.36.153.8/30 tcp 443 (allow_dev_egress_pga):
#    the private.googleapis.com VIP, the dev VM's staging/cache
#    registry pulls over PGA (the appliance's dnsmasq pins the
#    pkg.dev/googleapis.com names to this range).
#  - appliance tag -> 0.0.0.0/0 (in appliance.tf): the trusted
#    egress tier keeps its previous implied-allow posture, now
#    explicit.
#
# What needs NO rule, verified against the VPC firewall rules
# docs:
#  - IAP SSH return traffic: GCP firewall rules are STATEFUL —
#    "when a connection is allowed through the firewall in either
#    direction, return traffic matching this connection is also
#    allowed; you cannot configure a firewall rule to deny
#    associated response traffic". The iap_ssh ingress
#    (35.235.240.0/20 -> tcp:22) keeps working under deny-all
#    egress — the same mechanism target_egress_deny has always
#    relied on for target-1's SSH.
#  - The metadata server (169.254.169.254): Google "always allows
#    communication between a VM instance and its corresponding
#    metadata server" — firewall rules do not apply to it, so the
#    dev VM's token mints and metadata reads are unaffected.
#  - IPv6: this VPC has no IPv6 ranges; the v6 deny is the same
#    belt-and-braces shape as target_egress_deny_v6 (fail-closed
#    if v6 ever appears — the appliance carve-out is v4-only for
#    the same reason).
#
# Net effect: the dev VM's egress is EXPLICIT where it was
# implied — the run's subnet, the appliance's service ports, and
# PGA:443, nothing else — and every other seat in the VPC is dark
# by construction.
resource "google_compute_firewall" "deny_egress_v4" {
  name               = "${var.prefix}deny-egress-v4"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  priority           = 1000
  # Deliberately NO target_tags: every instance in the network.

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "deny_egress_v6" {
  name               = "${var.prefix}deny-egress-v6"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["::/0"]
  priority           = 1000
  # Deliberately NO target_tags: every instance in the network.

  deny {
    protocol = "all"
  }
}

# The dev VM's egress to its own subnet: the dev_to_target loop's
# forward path (see the block comment above). All protocols — the
# same breadth the ingress half allows, for the same reason
# (kernel-test channels need arbitrary ports).
resource "google_compute_firewall" "dev_egress_subnet" {
  name               = "${var.prefix}allow-dev-egress-subnet"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = [var.subnet_cidr]
  priority           = 900
  target_tags        = [local.dev_tag]

  allow {
    protocol = "all"
  }
}

# The dev VM's egress to the Private Google Access VIP: the
# staging/cache registry pulls (us-east1-docker.pkg.dev via the
# appliance dnsmasq's pinned VIP). TCP 443 only — that is the
# entire PGA surface the dev VM's designed paths use.
resource "google_compute_firewall" "dev_egress_pga" {
  name               = "${var.prefix}allow-dev-egress-pga"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["199.36.153.8/30"]
  priority           = 900
  target_tags        = [local.dev_tag]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

# Pull-only identity for the NARROW dispatch shape: bound to
# lrd-bootstrap ALONE (the toolchain-only Artifact Registry
# repository — no private content, ADR-0006). The per-run narrow VM
# gets a read-only identity scoped to exactly what its bootstrap
# needs and nothing else: no staging, no cache, no project-level
# roles — the untrusted agent seat may mint this token from the
# metadata server, and that is all it is worth.
resource "google_service_account" "lrd_narrow_pull" {
  account_id   = "${var.prefix}np"
  display_name = "lrd narrow VM bootstrap-image pull reader"
}

# Read-only identity for the dev VM to pull input images from the
# lrd-staging Artifact Registry repository (per the design's
# input-context section: a read-only identity scoped to exactly the
# staging repository). No other grants.
resource "google_service_account" "lrd_staging_reader" {
  # Suffix kept short, but the binding constraint on run-id length is
  # the appliance SA (lrd-<run id>-appliance in appliance.tf), the
  # longest prefix-derived id - lrd resolve's MAX_RUN_ID_LEN tracks
  # these suffix lengths.
  account_id   = "${var.prefix}sr"
  display_name = "lrd dev VM staging repo reader"
}

# The staging repository lives in the same project; bind the dev
# VM's attached identity to it. (If the repository is ever recreated
# out-of-band, re-apply.) The member is local.dev_vm_sa_email: the
# staging reader by default, the vm-launcher when var.vm_launch is
# set — the grant follows the attached identity for those shapes
# ONLY; the narrow shape (dev_no_sa) creates no member here
# (ADR-0006).
resource "google_artifact_registry_repository_iam_member" "staging_reader" {
  # ADR-0006 fence: the narrow shape (dev_no_sa) never reads
  # lrd-staging. The grant exists for the ordinary reader/launcher
  # shapes only; narrow attaches lrd_narrow_pull, which pulls
  # lrd-bootstrap alone.
  count      = local.narrow ? 0 : 1
  project    = var.project
  location   = var.region
  repository = "lrd-staging"
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${local.dev_vm_sa_email}"
}

# The dev VM's reader grant on the lrd-cache repository (the cache
# store, runner-pivot §3b): the SAME single attached identity as
# lrd-staging (ordinary/launcher shapes) — one read-only identity, two repository bindings, so the
# build-env layer pull is credential-identical to the input-container
# pull (VM's own metadata token, read-only scope, nothing the CI job
# holds). The repository itself is operator-applied (infra/lrd-cache),
# like lrd-staging; only this binding is per-run. The member is
# local.dev_vm_sa_email, following the attached identity (staging
# reader by default, vm-launcher with var.vm_launch — one attached SA
# per GCE instance means the launcher must hold both reader grants);
# the narrow shape (dev_no_sa) creates no member here (ADR-0006).
# ORDERING: this binding requires the lrd-cache repository to exist
# (infra/lrd-cache, operator-applied once) BEFORE the next per-run
# apply on main — otherwise every lrd run fails at this 404.
resource "google_artifact_registry_repository_iam_member" "cache_reader" {
  # ADR-0006 fence: the narrow shape (dev_no_sa) never reads
  # lrd-cache either; it installs no build-env and stages no
  # repos. Ordinary reader/launcher shapes only.
  count      = local.narrow ? 0 : 1
  project    = var.project
  location   = var.region
  repository = "lrd-cache"
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${local.dev_vm_sa_email}"
}

# The dev VM's reader grant on lrd-bootstrap (the toolchain-only
# repository this environment's bootstrap image and appliance
# services image both move to under the ADR-0006 split): the SAME
# attached identity as lrd-staging and lrd-cache in the ordinary
# shapes — but the member follows the
# attached identity (staging reader / vm-launcher / narrow
# bootstrap-pull SA) everywhere. This is the ONLY repository the
# narrow shape can read.
resource "google_artifact_registry_repository_iam_member" "bootstrap_reader" {
  project    = var.project
  location   = var.region
  repository = "lrd-bootstrap"
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${local.dev_vm_sa_email}"
}

# --- The vm-launcher fence (work item #7, option A phase 1) ---
#
# The per-run identity the dev VM's agent uses to boot REAL GCE test
# VMs (the DECIDED phase-1 loop, owner ruling Dec 2026, re-decided
# Dec 3 for the stock-boot-mutate shape — round 7): create the
# instance from a PUBLIC stock RHEL image — the same rhel-cloud/
# rhel-10 family the dev VM and target-1 boot from; public OS images
# are usable by every Google Cloud project by default (the Compute
# Engine images docs), no grant needed — in the run's subnet,
# SA-less, no external IP, TAGLESS, named in the run's DISJOINT
# subject namespace lrd-<run id>-t-* (the IAM condition below), and
# carrying one create-time metadata item: the startup script that
# injects the run's SSH key (compute.instances.setMetadata, the
# role's ninth permission, exists for exactly this — the same GCE
# mechanism the dev VM's own dev-init rides); SSH in from the dev VM
# over the subnet-scoped dev_to_subject rule above (dev_to_target
# serves TAGGED subjects only); mutate the RUNNING system — install
# the built RPMs or a custom kernel; in-guest reboot; verify inside;
# delete. The boot-image fence this gives: the role
# (infra/lrd-vm-launcher-role) carries ZERO compute.images.* — no
# compute.images.create (the agent cannot register an image of its
# own) and no compute.images.useReadOnly (referencing a PRIVATE or
# custom image 403s) — so the only bootable seeds are Google-public
# OS images, vendor stock content: the stock image IS the machine
# (phase 1's framing). Phase 2 — install the built bootc image
# target-side over this trampoline, the bootc built-disk flow — is
# LANDED and live-proven (curl-image-1, Dec 2026; see the
# image-mode skill and the issue-#19 image-mode record): the built
# image reaches the boot disk as BYTES over the trampoline's SSH
# channel and is converted by the subject's own root, so the
# boot-image fence above is UNCHANGED by it — still zero
# compute.images.* (a built disk never touches the image API;
# phase 2 used no permission phase 1 did not already carry).
# Everything below is count-gated on var.vm_launch, so a
# vm_launch=false plan is byte-identical to the pre-vm-launch plans.
# The fence is the role + the two bindings, NOT the SA's existence:
# an SA with no bindings can do nothing. The trust delta this
# accepts, stated honestly: the dev VM's agent can now cause cloud
# SPEND and create network-attached compute inside this VPC — bounded
# by the subnet grant (network confinement), the subject-namespace
# condition (a name prefix that is DISJOINT from every tf-managed
# name by construction — the agent can never match the trio, not
# merely "is not expected to"), and teardown discipline, NOT by a
# hard cap (IAM cannot cap instance count or machine type).
#
# THE ROLE ITSELF IS NOT CREATED HERE (round-1 lesson, pipeline
# 3144476889): the CI provisioner identity holds no iam.roles.*, so
# a per-run google_project_iam_custom_role died 74s into tofu apply
# with 403 iam.roles.get — SA created, role and both bindings never
# reached. The role's permissions are run-invariant, so it lives in
# infra/lrd-vm-launcher-role, OPERATOR-APPLIED ONCE (the lrd-cache
# pattern); this module only BINDS it, by literal id. The literal id
# (not a data "google_iam_role" lookup) is deliberate: reading a
# role is the same iam.roles.get the provisioner 403s on, so any
# per-run read of the role would fail exactly like round 1 — the
# loud missing-role failure belongs at the BINDING apply instead.
# ORDERING: the two bindings below require the shared role
# (local.vm_launcher_role_id) to exist BEFORE the
# next vm_launch=true apply — otherwise the binding apply fails with
# the missing-role error naming infra/lrd-vm-launcher-role.

resource "google_service_account" "vm_launcher" {
  count = var.vm_launch ? 1 : 0
  # Suffix ties -sr for shortest; the binding constraint on run-id
  # length stays the appliance SA (lrd-<run id>-appliance), the
  # longest prefix-derived id - lrd resolve's MAX_RUN_ID_LEN tracks
  # these suffix lengths, and its SA_ID_SUFFIXES test table encodes
  # this template.
  account_id   = "${var.prefix}vl"
  display_name = "lrd dev VM test-VM launcher"
}

# The launcher's custom role is SHARED and run-invariant: exactly the
# NINE permissions (the MINIMAL phase-1 set — the
# no-images/no-serviceAccountUser fence rationale and setMetadata's
# create-time startup-script why live with the role in
# infra/lrd-vm-launcher-role, reviewed in one place) — operator-
# applied once, bound per-run below.

# The project-level grant of the launcher role, behind the DISJOINT
# SUBJECT-NAMESPACE IAM condition (round 6, the owner's ruling on
# sol's HIGH 6): create/destroy is scoped to names under
# `lrd-<run id>-t-` — test subjects ONLY. The tf-managed trio
# (`lrd-<run id>-vm`/`-appliance`/`-target-1`) can NEVER match: no
# tf instance/disk name carries a `t-` segment after the run id
# (pinned mechanically by the reaper's namespace-disjointness test),
# where the pre-round-6 condition granted the whole `lrd-<run id>-`
# prefix — trio included — and only the REAPER excluded it, so the
# agent could have deleted the appliance or its own dev VM. The
# namespace makes that exclusion a construction, not a discipline.
# Cross-run note, stated honestly: a run whose id ends in `-t`
# (e.g. `foo-t`) has its tf prefix `lrd-foo-t-` INSIDE run `foo`'s
# subject namespace, so run `foo`'s launcher condition matches run
# `foo-t`'s trio names — the same hyphen-collision class the
# dispatch guard (run_ids_collide) refuses to create and the
# reaper's tf-shape/live-run guards refuse to delete; run ids
# hyphen-colliding with live runs are never dispatched.
#
# The condition needs BOTH arms — an instance insert creates its
# boot disk too, and the disk's permission check carries the
# DISK's resource name (projects/.../disks/...), so an
# instances-only prefix would fail closed for every disk and instance
# creation would never succeed; boot disks default to the instance's
# name, so the `t-` namespace covers both. The create-time question
# this block long carried as its standing unknown — whether GCE
# evaluates resource.name at instance CREATE — is ANSWERED LIVE
# (round 4 of the proving dispatch, issue #8, 2026-12-03): a tagless
# in-namespace create returned 200 with the operation DONE, so the
# namespace discipline IS enforced at creation and the fail-closed
# fallback below stays unneeded. Kept for the record: if a future
# create is denied here, the binding fails CLOSED for creates (the
# launcher creates nothing — loud) and the documented fallback is
# dropping this condition: the subnet
# grant below and teardown discipline are the hard bounds either way,
# this condition is defense-in-depth. Known related effect: list
# operations carry no per-instance resource.name, so
# compute.instances.list may be denied through this binding
# (read-only degradation, not a fence). A create whose name is
# outside `lrd-<run id>-t-` 403s BY DESIGN — the briefing tells the
# agent the namespace is REQUIRED, not advisory.
# DO NOT "improve" this condition into the docs' recommended
# resource.type-guarded shape — (resource.type != X && resource.type
# != Y) || resource.name.startsWith(...): the leading arm evaluates
# TRUE for every resource type it does not list, which for THIS role
# would grant its remaining permissions — compute.subnetworks.use
# included — project-wide, exactly what this fence must never do.
# The bare two-arm startsWith form is deliberate: it fails closed
# for every resource whose name does not carry the subject prefix.
resource "google_project_iam_member" "vm_launcher" {
  count   = var.vm_launch ? 1 : 0
  project = var.project
  role    = local.vm_launcher_role_id
  member  = "serviceAccount:${google_service_account.vm_launcher[0].email}"

  condition {
    title       = "lrd_vm_launch_subject_namespace"
    description = "Scope the vm-launcher to this run's test subjects only (name prefix ${var.prefix}t-; disjoint from the tf-managed trio by construction). Residual: the IAM side does no shape parse, so a DEAD run named <run-id>-t leaves a trio inside this namespace that the launcher IAM can match — strictly narrower than the pre-namespace condition (which matched ANY hyphen extension, live or dead), and deleting a dead run's leftovers is orphan-cleanup-adjacent; the reaper's tf-shape guard still excludes them from sweeps, live or dead."
    expression  = "resource.name.startsWith(\"projects/${var.project}/zones/${var.zone}/instances/${var.prefix}t-\") || resource.name.startsWith(\"projects/${var.project}/zones/${var.zone}/disks/${var.prefix}t-\")"
  }
}

# The structural network confinement: compute.subnetworks.use is
# granted ONLY on this environment's subnet, never project-wide —
# without it somewhere, the launcher cannot boot a VM at all; with it
# only here, the launcher cannot place a VM on ANY OTHER network.
# This binding is the only EFFECTIVE grant of that permission: the
# project-level binding above cannot grant it, because Subnetwork is
# not among the resource types that provide resource.name to IAM
# conditions — that part of the condition is never interpreted as
# granting access, by construction (GCP IAM conditions docs,
# "resource.name attribute"). Binding the same custom role here is
# safe: the role's instance/disk permissions are INERT at subnet
# scope (IAM checks for instances and disks walk the resource
# hierarchy project -> org, never the subnet), so the only permission
# this conveys on the subnet is compute.subnetworks.use itself.
resource "google_compute_subnetwork_iam_member" "vm_launcher" {
  count      = var.vm_launch ? 1 : 0
  project    = var.project
  region     = var.region
  subnetwork = google_compute_subnetwork.this.name
  role       = local.vm_launcher_role_id
  member     = "serviceAccount:${google_service_account.vm_launcher[0].email}"
}

# The appliance pulls the SAME lrd bootstrap image with its own SA's
# metadata token (appliance-init.sh podman login); without this grant
# its authenticated pull from lrd-staging would fail. Same reader role
# as the dev VM, bound to the appliance SA.
resource "google_artifact_registry_repository_iam_member" "appliance_staging_reader" {
  project    = var.project
  location   = var.region
  repository = "lrd-staging"
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.appliance.email}"
}

# The appliance pulls the lrd-appliance image from lrd-bootstrap
# after the ADR-0006 split; same single repo binding, same reader
# role. The staging binding above stays until every pin in the
# repo flips to lrd-bootstrap, then goes in a follow-up.
resource "google_artifact_registry_repository_iam_member" "appliance_bootstrap_reader" {
  project    = var.project
  location   = var.region
  repository = "lrd-bootstrap"
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.appliance.email}"
}
