# The egress appliance: the only component with an internet path.
#
# The dev VM stays dark; its subnet has no NAT. The appliance subnet is
# the sole NAT user. The appliance runs Squid as an explicit forward
# proxy with a destination allowlist and GET/HEAD/CONNECT-only methods
# (no TLS interception yet: CONNECT passes as a tunnel, dstdomain is
# taken from the CONNECT line; POST and other methods are refused).
#
# The services themselves (squid, dnsmasq, agentgateway) are NOT host
# packages: the bootstrap pulls the digest-pinned lrd-appliance
# container (var.appliance_services_image) and runs them from it, with
# the security-critical configs generated at boot by the tested Rust
# and bind-mounted in read-only.
#
# Known-honest gaps, both CLOSED: the VPC's implied allow-egress is
# gone (round 6) — main.tf's network-wide deny-all-egress plus the
# dev-tag carve-outs below now firewall-enforce dev-to-appliance
# reachability (the dev VM reaches exactly 53/3128/4000 on this
# address, and a non-dev-tagged VM reaches nothing) — and the
# metadata-resolver DNS gap is closed as well: main.tf's
# google_dns_policy.dns_suppression forwards external queries to the
# reserved blackhole address, where nothing listens (fail-closed for
# all record types and transports; see the DNS spike record,
# research/dns-suppression-spike.md, repo root — outside the site
# tree). The appliance's OWN egress is carved back out explicitly
# (appliance_egress below): it keeps the allow-all posture the
# implied rule gave it, because its egress POLICY is squid's L7
# allowlist, not the VPC firewall.

locals {
  appliance_tag = "${var.prefix}appliance"
}

resource "google_compute_subnetwork" "appliance" {
  name    = "${var.prefix}appliance-subnet"
  region  = var.region
  network = google_compute_network.this.id
  # Per-run allocation (var.subnet_cidr documents the scheme); the
  # legacy default is 10.200.1.0/24.
  ip_cidr_range = var.appliance_subnet_cidr

  # Private Google Access: the appliance fetches the Example key from
  # Secret Manager; this keeps that traffic inside Google's network
  # instead of riding NAT + the public internet.
  private_ip_google_access = true
}

resource "google_compute_router" "this" {
  name    = "${var.prefix}router"
  region  = var.region
  network = google_compute_network.this.name
}

# NAT serves ONLY the appliance subnet: the dev subnet has no internet
# path, by design.
resource "google_compute_router_nat" "this" {
  name   = "${var.prefix}nat"
  router = google_compute_router.this.name
  region = var.region

  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.appliance.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }
}

# Static internal IP for the appliance: the dev VM's proxy and inference
# configuration reference the appliance by a stable address. Ephemeral
# IPs churn across appliance rebuilds and silently break the dev side.
# Per-run: var.appliance_ip (the legacy default is 10.200.1.10).
resource "google_compute_address" "appliance" {
  name         = "${var.prefix}appliance-ip"
  region       = var.region
  subnetwork   = google_compute_subnetwork.appliance.id
  address_type = "INTERNAL"
  address      = var.appliance_ip
}

resource "google_service_account" "appliance" {
  account_id   = "${var.prefix}appliance"
  display_name = "forge-agent-infra PoC egress appliance"
}

# The Example key grant, in tf: the out-of-band equivalent drifted on
# the first rename (old lrd-appliance SA kept the grant, the new
# lrd-ssh-poc-appliance got 401s). The secret itself is still managed
# out-of-band (see research/dogfood-inference-setup.md); the BINDING
# follows the SA here so renames cannot strand it.
resource "google_secret_manager_secret_iam_member" "appliance_inference_key" {
  secret_id = "projects/REPLACE_ME_PROJECT/secrets/lrd-inference-key"
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.appliance.email}"
}

# The optional forge read token grant, conditioned on the same enable
# flag the bootstrap consumes (var.forge_token_enabled): the fetch is
# opt-in end to end, so with the flag off the SA has no grant and the
# bootstrap makes no Secret Manager call for it at all. The secret
# itself is operator-created out-of-band (like the Example key).
resource "google_secret_manager_secret_iam_member" "appliance_forge_read_token" {
  count     = var.forge_token_enabled ? 1 : 0
  secret_id = "projects/REPLACE_ME_PROJECT/secrets/lrd-forge-read-token"
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.appliance.email}"
}

# The dev VM may reach the appliance proxy port only. Sourced by the
# dedicated dev tag (NOT the shared iap-ssh tag): the test subject
# also carries iap-ssh for operator debugging, and a test subject
# gets less than the dev VM - no proxy, no inference, no DNS.
resource "google_compute_firewall" "dev_to_appliance_proxy" {
  name        = "${var.prefix}allow-dev-to-proxy"
  network     = google_compute_network.this.name
  direction   = "INGRESS"
  source_tags = [local.dev_tag]
  target_tags = [local.appliance_tag]
  allow {
    protocol = "tcp"
    ports    = ["53", "3128", "4000"] # dnsmasq, squid, agentgateway
  }
  allow {
    protocol = "udp"
    ports    = ["53"] # dnsmasq
  }
}

# The EGRESS half of that same path (round 6): main.tf's
# network-wide deny-all-egress replaced the VPC's implied
# allow-egress, so the dev VM's own packets toward the appliance
# now need an explicit allow — the exact mirror of the ingress
# rule above (same tag, same ports, destination narrowed to the
# appliance's static address). A non-dev-tagged VM gets neither
# half: no appliance, no DNS, no proxy, no inference.
resource "google_compute_firewall" "dev_egress_proxy" {
  name               = "${var.prefix}allow-dev-egress-proxy"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = [var.appliance_ip]
  priority           = 900
  target_tags        = [local.dev_tag]
  allow {
    protocol = "tcp"
    ports    = ["53", "3128", "4000"] # dnsmasq, squid, agentgateway
  }
  allow {
    protocol = "udp"
    ports    = ["53"] # dnsmasq
  }
}

# The appliance's own egress carve-out from main.tf's network-wide
# deny-all-egress: the appliance keeps, explicitly, the allow-all
# v4 posture the VPC's implied rule used to give every instance.
# All protocols and destinations, deliberately: the appliance is
# the TRUSTED egress tier — its squid fetches go to
# allowlist-matched hosts on whatever ports the destination serves,
# its resolv.conf is pinned to public resolvers over NAT, and its
# Secret Manager reads go over this subnet's PGA — none of which
# the VPC firewall can or should restate (squid's L7 allowlist IS
# the egress policy for this component). IPv6 is deliberately NOT
# carved out: this VPC has no v6 ranges, and a future v6 fails
# closed (dark) — the safe direction.
resource "google_compute_firewall" "appliance_egress" {
  name               = "${var.prefix}allow-appliance-egress"
  network            = google_compute_network.this.name
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  priority           = 900
  target_tags        = [local.appliance_tag]
  allow {
    protocol = "all"
  }
}

resource "google_compute_instance" "appliance" {
  name         = "${var.prefix}appliance"
  machine_type = "e2-small"
  zone         = var.zone
  # iap-ssh tag: the appliance is a trusted component; the operator may
  # debug it via the same IAP-delegated SSH path as the dev VM.
  tags = [local.appliance_tag, local.network_tag]

  boot_disk {
    initialize_params {
      image = data.google_compute_image.rhel.self_link
      size  = 20
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.appliance.id
    network_ip = google_compute_address.appliance.address
    # No access_config: egress is via Cloud NAT, never an external IP.
  }

  service_account {
    email  = google_service_account.appliance.email
    scopes = ["cloud-platform"]
  }

  metadata = {
    enable-oslogin = "TRUE"
    startup-script = file("${path.module}/appliance-init.sh")
    # Zonal-only internal DNS: this environment never uses global
    # internal names (dnsmasq answers what it needs); matches the
    # project's VmDnsSetting cutover.
    vmDnsSetting = "ZonalOnly"

    # The lrd bootstrap image the shim pulls; injected as metadata so a
    # rebuild picks up a new image without rewriting the startup script.
    lrd-bootstrap-image = var.bootstrap_image

    # The appliance services container (squid+dnsmasq+agentgateway)
    # the bootstrap pulls and runs; same metadata-driven re-pin story
    # as the bootstrap image above.
    lrd-appliance-services-image = var.appliance_services_image

    # Whether `lrd bootstrap appliance` attempts the optional forge
    # read token fetch (mirrors var.forge_token_enabled; the shim
    # passes it through as --forge-token-enabled).
    lrd-forge-token-enabled = var.forge_token_enabled ? "true" : "false"

    # The spec's additional egress allowlist entries (var.egress_allowlist
    # <- the Nickel spec's egress.allowlist via `lrd resolve` tfvars),
    # comma-joined into ONE metadata value (metadata values are single
    # strings; the grammar forbids commas inside entries, so the join
    # is unambiguous). The shim forwards it as --egress-allowlist and
    # the bootstrap splits, merges with the compiled floor, and
    # invariant-checks the merged set before anything reaches
    # squid.conf. Absent/empty: the floor alone.
    lrd-egress-allowlist = join(",", var.egress_allowlist)
  }

  labels = {
    app         = "lrd"
    environment = "ssh-poc"
  }
}
