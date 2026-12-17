#!/bin/bash
# Dev VM bootstrap shim: wait for the appliance proxy, install podman,
# then hand everything else to the lrd container.
#
# The only shell is the podman-install shim; all real logic is
# `lrd bootstrap dev` (see the design doc's "Implementation contracts"
# section).
set -euo pipefail

# Fail-fast marker for the readiness loop (round 4): this script runs
# ONCE per boot and nothing restarts it, so a nonzero exit means the
# environment can never become ready. The EXIT trap below records that
# in /var/lib/lrd/dev-init-failed (alongside the success marker the
# bootstrap itself writes), and `lrd run`'s readiness probe checks for
# it and STOPS retrying instead of burning its full 30-minute budget —
# the round-4 shape (dead appliance proxy) still cost 15 minutes of
# dev-init proxy-wait, but the readiness loop now ends at ~16 rather
# than 30. The trap is set before anything else, so it covers every
# death in the script (metadata reads, the proxy-wait bound, dnf, the
# registry login, the pull, and the bootstrap container itself). The
# final podman run is NOT exec'd for this reason: the shell has to
# survive to run the trap when the bootstrap container exits nonzero.
# DEV_INIT_FAILURE lets an explicit failure branch name its reason
# (the proxy-wait bound, the metadata checks); anything else dies
# with set -e and the trap records the failing command itself.
DEV_INIT_FAILURE=""
trap 'rc=$?; if [ "$rc" -ne 0 ]; then mkdir -p /var/lib/lrd; echo "dev-init exited $rc: ${DEV_INIT_FAILURE:-failing command: $BASH_COMMAND}" > /var/lib/lrd/dev-init-failed; fi' EXIT

# GCE startup scripts re-run on EVERY boot, and the marker lives on
# the persistent boot disk — a remediation reboot that lets this
# script succeed must not inherit the previous boot's failure verdict
# (the readiness probe checks it FIRST, so a stale marker would
# terminal-fail a fully ready environment). The mirror image of
# `remove_readiness_marker`'s rule for the success marker (a failed
# rerun must not leave a stale success marker behind): a successful
# rerun must not leave a stale failure marker behind.
rm -f /var/lib/lrd/dev-init-failed

# The metadata-key SSH path logs in as the provisioned user (root by
# default), but RHEL 10's sshd ships PermitRootLogin no, which
# rejects the key no matter how correctly it is provisioned (found
# live on dogfood28: authorized_keys present, sshd still refusing).
# When a metadata ssh-keys entry exists (the CI path; OS Login is
# disabled in that mode), permit root PUBLICKEY login only. The OS
# Login operator path (no ssh-keys metadata) is untouched.
SSH_KEYS_MD=$(curl -sS --max-time 5 -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/attributes/ssh-keys" 2>/dev/null || true)
if [ -n "$SSH_KEYS_MD" ]; then
  printf 'PermitRootLogin prohibit-password\n' \
    > /etc/ssh/sshd_config.d/70-lrd-root-pubkey.conf
  chmod 644 /etc/ssh/sshd_config.d/70-lrd-root-pubkey.conf
  sshd -t && systemctl reload sshd
fi

# The appliance IP is per-run (var.appliance_ip set by `lrd resolve`
# from the run id's network allocation); metadata is reachable from
# the very first boot, before the appliance's dnsmasq could answer
# the lrd-appliance name. No fallback: a missing value means the tf
# and the script have drifted, and bootstrapping against a wrong IP
# would fail much less clearly than this check.
APPLIANCE_IP="$(curl -fsS --max-time 5 -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-appliance-ip" \
  2>/dev/null || true)"
if [ -z "$APPLIANCE_IP" ]; then
  echo "lrd dev-init: lrd-appliance-ip instance metadata is missing" >&2
  DEV_INIT_FAILURE="lrd-appliance-ip instance metadata is missing"
  exit 1
fi

# The SEAT (work item #16, slice 1): the unprivileged user the agent
# session runs as, and the passwordless-sudo opt-in. Same metadata ->
# shim -> bootstrap-flag path as the appliance's forge-token key;
# absent keys fall back to the bootstrap's own defaults ("agent",
# no sudo), so this shim never blocks on them. The bootstrap
# validates the username again (POSIX login name, not root) — the
# tf validation is the first check, the Rust one the second.
AGENT_USER="$(curl -fsS --max-time 5 -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-agent-user" \
  2>/dev/null || true)"
AGENT_SUDO="$(curl -fsS --max-time 5 -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-agent-sudo" \
  2>/dev/null || true)"
SEAT_ARGS=""
if [ -n "$AGENT_USER" ]; then SEAT_ARGS="$SEAT_ARGS --agent-user $AGENT_USER"; fi
if [ "$AGENT_SUDO" = "true" ]; then SEAT_ARGS="$SEAT_ARGS --agent-sudo"; fi

# Bootstrap-time convenience fallback pending the pinned variable: CI
# pushes the image and pins the digest in
# var.bootstrap_image immediately after; this mutable tag only covers a
# metadata-less boot.
DEFAULT_IMAGE="us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd@sha256:35b895f7b1069c9e9db49b99ec28e82210a1b007b2497cde8b5410ed1934e10e"

# The appliance boots in parallel; nothing network-facing can run until
# its dnsmasq and squid answer. Wait (up to 15 minutes) before the first
# dnf use - without this, a fast dev VM races a slow appliance and the
# whole bootstrap dies on "Could not resolve proxy". The IP is used
# directly (not lrd-appliance) because resolv.conf is still default at
# this point; writing it is lrd bootstrap's job now. --fail: an HTTP
# 403/503 from the proxy is NOT readiness, only a transport success.
PROXY="http://${APPLIANCE_IP}:3128"
# Timestamped to the serial console: this wait was the single biggest
# readiness phase (80%+ in the bootprof/speed1 profiles) and its
# duration had to be reconstructed from dev-VM journal forensics
# because nothing marked its start/end. One progress line per minute
# (every 6th poll) is enough to see the window without spamming.
echo "lrd dev-init: waiting for appliance proxy $PROXY ($(date -Ins))"
i=0
until curl -sS --fail --max-time 5 -o /dev/null -x "$PROXY" http://example.com 2>/dev/null; do
  i=$((i+1))
  if [ "$i" -ge 90 ]; then
    echo "lrd dev-init: appliance proxy never became ready" >&2
    DEV_INIT_FAILURE="appliance proxy never became ready after ${i}0s (dead appliance — its serial console is the evidence)"
    exit 1
  fi
  if [ $((i % 6)) -eq 0 ]; then
    echo "lrd dev-init: appliance proxy still not ready after ${i}0s ($(date -Ins))"
  fi
  sleep 10
done
echo "lrd dev-init: appliance proxy ready after ~$((i*10))s ($(date -Ins))"

# Minimal podman via the constrained proxy; everything else installs
# inside lrd bootstrap. Timestamped: the second-longest phase after the
# proxy wait, and the serial console is the only observer of it.
echo "lrd dev-init: dnf install podman via proxy ($(date -Ins))"
dnf install -y --setopt="proxy=$PROXY" podman
echo "lrd dev-init: podman installed ($(date -Ins))"

# Fresh-boot DNS for the registry pull: metadata-DNS is suppressed on
# this VPC and no_proxy does not provide name resolution, so nothing
# can resolve us-east1-docker.pkg.dev until the appliance's dnsmasq
# answers. The wait loop above succeeding means dnsmasq is up too (the
# appliance bootstrap brings squid and dnsmasq up together), so pin the
# appliance as the resolver BEFORE the pull. Note: with --net=host the
# bootstrap container shares the host resolver, so this also fixes
# container DNS for `lrd bootstrap dev` itself.
printf 'nameserver %s\n' "$APPLIANCE_IP" > /etc/resolv.conf

# Image reference from instance metadata (injectable per rebuild
# without rewriting this script), with the baked-in fallback.
IMAGE="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/attributes/lrd-bootstrap-image" \
  2>/dev/null || true)"
[ -n "$IMAGE" ] || IMAGE="$DEFAULT_IMAGE"

# Registry auth with the instance SA's metadata token; the pull itself
# goes over Private Google Access, so pkg.dev must stay OFF the proxy
# (the no_proxy entry matters here, before lrd bootstrap writes the
# system-wide profile.d version).
TOKEN="$(curl -fsS -H "Metadata-Flavor: Google" \
  "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token" \
  | sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
# The sed only extracts from a well-formed JSON response; an empty
# token means a malformed response, and attempting podman login with a
# blank password would produce a confusing registry 401 instead of a
# clear bootstrap failure.
if [ -z "$TOKEN" ]; then
  echo "lrd dev-init: metadata token response was malformed (no access_token)" >&2
  DEV_INIT_FAILURE="metadata token response was malformed (no access_token)"
  exit 1
fi
export no_proxy="localhost,127.0.0.1,${APPLIANCE_IP},us-east1-docker.pkg.dev,.pkg.dev"
export NO_PROXY="$no_proxy"
printf '%s' "$TOKEN" | podman login \
  --username oauth2accesstoken --password-stdin \
  us-east1-docker.pkg.dev

# The container IS the bootstrap: privileged, host root at /host, host
# network so it reaches the appliance directly. --user 0:0: the
# Containerfile sets USER 1000:0 and --privileged does NOT change the
# UID - without this the container cannot write host config files.
# --pid=host: keeps the bootstrap's host-runtime `systemctl`
# operations possible (nsenter -t 1 -m -r -w into host PID 1's mount
# namespace, with the host root, reaches the host's systemd bus; a
# chroot alone cannot). dev currently only does filesystem-only host
# operations, but the shim stays symmetric with appliance-init.sh so
# the two never drift. The seat args ($SEAT_ARGS) carry the spec's
# agent_user/agent_sudo decisions to `lrd bootstrap dev`, which
# creates the unprivileged seat (work item #16) — the agent session
# itself drops to that user later, via runuser, not via this
# container. NOT exec'd (see the EXIT trap above): the shell
# survives the container to record a nonzero bootstrap exit in the
# fail-fast marker; the foreground semantics are unchanged — the
# startup script still finishes when the container does.
podman run --rm --privileged --user 0:0 --net=host --pid=host --cgroupns=host -v /:/host \
  "$IMAGE" bootstrap dev --appliance-ip "$APPLIANCE_IP" $SEAT_ARGS
