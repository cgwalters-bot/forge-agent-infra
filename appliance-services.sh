#!/bin/bash
# Entry point of the lrd appliance services container: run dnsmasq,
# squid and agentgateway in the FOREGROUND and exit (so the container
# fails) when any of them dies — the host podman's --restart=always
# then restarts the whole triple, which is the same recovery shape the
# host systemd units had (a single dead service must not leave a
# silently degraded appliance, e.g. squid up but DNS gone).
#
# This is image content, not host provisioning: every config it reads
# is bind-mounted read-only from the host, generated per run by
# `lrd bootstrap appliance` (crates/lrd/src/bootstrap/appliance.rs).
# The tested Rust keeps the squid allowlist and the dnsmasq /
# agentgateway wiring; this script only starts processes, so it stays
# under the "no bootstrap logic in shell" rule the way the
# GCE startup shims do.
set -euo pipefail

dnsmasq --no-daemon --conf-file=/etc/dnsmasq.conf &
squid -N -f /etc/squid/squid.conf &
agentgateway --file /config/config.yaml &

cleanup() {
    kill "$(jobs -p)" 2>/dev/null || true
}
trap cleanup TERM INT

# wait -n returns when the FIRST service exits.
status=0
wait -n || status=$?
echo "lrd-appliance-services: a service exited (status $status); stopping the rest" >&2
cleanup
exit "$status"
