#!/bin/bash
# Egress appliance bootstrap shim: pin DNS (dnf needs working resolvers
# before podman exists), install podman, then hand everything else to
# the lrd container.
#
# The only shell is the podman-install shim; all real logic is
# `lrd bootstrap appliance` (see the design doc's "Implementation
# contracts" section).
set -euo pipefail

# The appliance's own IP is per-run (var.appliance_ip set by `lrd
# resolve`); read it from this instance's network interface metadata
# rather than hardcoding, so the shim follows whatever the tf
# allocated. No fallback: a missing value means metadata is broken
# and bootstrapping against a wrong IP would fail far less clearly.
APPLIANCE_IP="$(curl -fsS --max-time 5 -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/ip" \
  2>/dev/null || true)"
if [ -z "$APPLIANCE_IP" ]; then
  echo "lrd appliance-init: could not read this instance's IP from metadata" >&2
  exit 1
fi
# Bootstrap-time convenience fallback pending the pinned variable: CI
# pushes the image and pins the digest in
# var.bootstrap_image immediately after; this mutable tag only covers a
# metadata-less boot.
DEFAULT_IMAGE="us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd@sha256:35b895f7b1069c9e9db49b99ec28e82210a1b007b2497cde8b5410ed1934e10e"

# DNS first, unchanged from the pre-container bootstrap: the
# out-of-band DNS server policy suppresses external resolution on the
# VPC metadata resolver, so the appliance must pin public resolvers
# (reachable only via its own NAT) before dnf can resolve anything.
chattr -i /etc/resolv.conf 2>/dev/null || true
printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' > /etc/resolv.conf
chattr +i /etc/resolv.conf

# Minimal podman via the appliance's own NAT egress; squid, dnsmasq
# and agentgateway are NOT host packages anymore - they come from the
# digest-pinned lrd-appliance services container the bootstrap below
# pulls from lrd-staging (the per-run cold `dnf install` was ~80% of
# readiness). firewalld only if the base image lacks it (the
# bootstrap's firewall steps need firewall-offline-cmd on the host).
PKGS="podman"
command -v firewall-offline-cmd >/dev/null 2>&1 || PKGS="$PKGS firewalld"
# Timestamped to the serial console: the appliance is unreachable from
# the dev VM (only 3128/53/4000 open), so this console is the ONLY
# appliance-side timing evidence a run gets — the speed1 profile had
# to guess where its wait sat because none of these phases were marked.
echo "lrd appliance-init: dnf install $PKGS ($(date -Ins))"
dnf install -y $PKGS
echo "lrd appliance-init: dnf done, pulling bootstrap container ($(date -Ins))"

# Image reference from instance metadata (injectable per rebuild
# without rewriting this script), with the baked-in fallback.
IMAGE="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-bootstrap-image" \
  2>/dev/null || true)"
[ -n "$IMAGE" ] || IMAGE="$DEFAULT_IMAGE"

# Whether the bootstrap attempts the optional forge read token fetch:
# opt-in end to end (var.forge_token_enabled -> instance metadata ->
# here), so with it off the bootstrap makes no Secret Manager call for
# the token and a missing grant can never break the bootstrap.
FORGE_TOKEN_ENABLED="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-forge-token-enabled" \
  2>/dev/null || true)"
FORGE_ARGS=""
if [ "$FORGE_TOKEN_ENABLED" = "true" ]; then FORGE_ARGS="--forge-token-enabled"; fi

# The spec's additional egress allowlist (var.egress_allowlist ->
# instance metadata -> here): comma-joined by tf, split by the
# bootstrap, merged with the compiled floor and invariant-checked
# there before anything reaches squid.conf. Absent/empty: the floor
# alone. Entries pass the dstdomain grammar on both the resolver and
# bootstrap sides (no whitespace or commas inside entries), so the
# unquoted expansion below cannot word-split a single entry.
EGRESS_ALLOWLIST="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-egress-allowlist" \
  2>/dev/null || true)"
EGRESS_ARGS=""
if [ -n "$EGRESS_ALLOWLIST" ]; then
  EGRESS_ARGS="--egress-allowlist $EGRESS_ALLOWLIST"
fi

# The appliance SERVICES container image (var.appliance_services_image
# -> instance metadata -> here): squid+dnsmasq+agentgateway out of
# lrd-staging, launched by `lrd bootstrap appliance` with the configs
# it generates. No dnf fallback exists anywhere if this is missing -
# by design (fail loud, fix the pin), see the bootstrap's pull step.
SERVICES_IMAGE="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-appliance-services-image" \
  2>/dev/null || true)"
SERVICES_ARGS=""
if [ -n "$SERVICES_IMAGE" ]; then
  SERVICES_ARGS="--appliance-services-image $SERVICES_IMAGE"
fi

# Registry auth with the appliance SA's metadata token; the pull rides
# Private Google Access (or NAT), never the squid proxy it is about to
# start.
TOKEN="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token" \
  | sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
# An empty token means a malformed response; failing here is far
# clearer than a registry 401 from a blank-password login.
if [ -z "$TOKEN" ]; then
  echo "lrd appliance-init: metadata token response was malformed (no access_token)" >&2
  exit 1
fi
printf '%s' "$TOKEN" | podman login \
  --username oauth2accesstoken --password-stdin \
  us-east1-docker.pkg.dev

# The container IS the bootstrap: privileged, host root at /host, host
# network so it binds the appliance's addresses directly. --user 0:0:
# the Containerfile sets USER 1000:0 and --privileged does NOT change
# the UID - without this the container cannot write host config files.
# --pid=host: `lrd bootstrap` restarts host services and launches
# agentgateway through the host's podman. A chroot only changes the
# root directory, not the mount namespace, so a chrooted `systemctl
# restart` cannot reach the host's systemd bus; and entering the
# mount namespace alone does not switch the process root. Sharing the
# host PID namespace lets the bootstrap run `nsenter -t 1 -m -r -w --
# /usr/bin/systemctl ...` (and `-- podman ...`) to run in host PID
# 1's mount namespace with the host root, where the bus lives and
# where the host's podman+systemd supervise agentgateway.
exec podman run --rm --privileged --user 0:0 --net=host --pid=host --cgroupns=host -v /:/host \
  "$IMAGE" bootstrap appliance --appliance-ip "$APPLIANCE_IP" $FORGE_ARGS $SERVICES_ARGS $EGRESS_ARGS
