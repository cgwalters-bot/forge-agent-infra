//! `lrd bootstrap appliance`: idempotent configuration of the egress
//! appliance, ported from the shell-era
//! `infra/ssh-poc/appliance-init.sh` (the tested, worked source of
//! truth at the time of the port; the script is now the minimal
//! podman-install + container-launch shim, which also owns the
//! trusted-side resolv.conf pin because dnf needs working resolvers
//! before the lrd container exists).
//!
//! Everything here writes under the host root (`--host-root`, default
//! `/host`). Host-mutating subprocesses go across a host-execution
//! boundary (see the module docs): the resolv.conf `chattr` pin and
//! `firewall-offline-cmd` ride `chroot <host-root> <cmd...>`
//! (filesystem-only); the services-container `podman` launch and the
//! firewalld `systemctl restart` must be supervised by the host's
//! podman+systemd (so the container survives removal of the bootstrap
//! container) — both ride `nsenter -t 1 -m -r -w -- <cmd...>` (the
//! container runs with `--pid=host`). The services themselves (squid,
//! dnsmasq, agentgateway) are NOT host packages anymore: they come
//! from the digest-pinned `lrd-appliance` image (Containerfile.appliance),
//! which carries only the packages — every config this module
//! generates is bind-mounted into that container at launch, so the
//! trust boundary (allowlist/resolver/wiring generation in tested
//! Rust) is unchanged from the host-systemd era. All binaries resolve
//! via the ambient `PATH`; the `Example` key fetch is a Rust function
//! over the [`HttpGet`] abstraction (ureq in production), never a
//! script, and never prints the key. Per the module docs' testing
//! contract there are no fake-command runners: the unit-testable
//! surface is the pure argv/config functions below, and subprocess
//! execution is verified by real environment rebuilds.

use std::path::Path;

use super::{
    BootstrapArgs, BootstrapError, HttpGet, UreqHttpGet, chattr_argv, chroot_argv,
    nsenter_host_argv, nsenter_systemctl_argv, remove_readiness_marker, run_command,
    write_file_if_changed, write_private_atomic,
};

/// GCP metadata endpoint for the instance's default service-account
/// OAuth token (the identity the secret grant is bound to).
pub const METADATA_TOKEN_URL: &str =
    "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token";

/// Secret Manager access endpoint for the `Example` API key. Secrets
/// arrive via Secret Manager, never via repo/tf state/command lines.
pub const SECRET_URL: &str = "https://secretmanager.googleapis.com/v1/projects/REPLACE_ME_PROJECT/secrets/lrd-inference-key/versions/latest:access";

/// Secret Manager access endpoint for the optional forge read token
/// (a read-only PAT for the reachable forge, e.g. gitlab.com). The
/// secret is operator-created and the fetch is OPT-IN
/// (`--forge-token-enabled`): when disabled no call is made here at
/// all; when enabled, an HTTP 404 (secret absent) simply disables
/// the forge-related config block — the environment works without
/// it.
pub const FORGE_TOKEN_SECRET_URL: &str = "https://secretmanager.googleapis.com/v1/projects/REPLACE_ME_PROJECT/secrets/lrd-forge-read-token/versions/latest:access";

/// The appliance SERVICES container image (`lrd-appliance` in
/// lrd-staging, built from Containerfile.appliance): squid + dnsmasq +
/// agentgateway as packages, run with the configs this bootstrap
/// generates. The default is a deliberately nonexistent all-zeros
/// digest: until CI's image-build pins a real digest into
/// infra/ssh-poc/variables.tf (and the shim passes it here via
/// `--appliance-services-image`), the pull fails LOUDLY with the
/// recovery hint — there is intentionally no dnf fallback, which would
/// hide the minutes of cold installs this container removes and fork
/// the trust surface back onto host packages.
pub const APPLIANCE_SERVICES_IMAGE: &str = "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// The lrd-bootstrap repository the services image must come from
/// (ADR-0006: the toolchain-only repository; the prefix
/// [`valid_services_image`] enforces — a bare tag from some other
/// registry must not reach the podman argv).
const APPLIANCE_SERVICES_REPO_BOOTSTRAP: &str =
    "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance";

/// The lrd-staging twin accepted during the ADR-0006 transition
/// (mirrors the tf `appliance_services_image` validation, which
/// accepts both).
const APPLIANCE_SERVICES_REPO_STAGING: &str =
    "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance";

/// The host-side name of the appliance services container.
pub const SERVICES_CONTAINER_NAME: &str = "lrd-appliance-services";

// Step names for error reporting.
const STEP_UNLOCK_RESOLV: &str = "unlock resolv.conf";
const STEP_WRITE_RESOLV: &str = "write resolv.conf";
const STEP_LOCK_RESOLV: &str = "lock resolv.conf";
const STEP_WRITE_DNSMASQ: &str = "write dnsmasq.conf";
const STEP_WRITE_SQUID: &str = "write squid.conf";
const STEP_FIREWALL: &str = "open firewall ports";
const STEP_FETCH_KEY: &str = "fetch inference key";
const STEP_FETCH_FORGE_TOKEN: &str = "fetch forge read token";
const STEP_WRITE_AGENTGATEWAY_CONFIG: &str = "write agentgateway config";
const STEP_PODMAN_RM: &str = "remove old appliance services container";
const STEP_PULL_SERVICES: &str = "pull appliance services image";
const STEP_PODMAN_RUN: &str = "launch appliance services";

/// The trusted-side resolver pin the shim can no longer write (it is
/// re-recorded here so a metadata-driven rebuild is self-contained):
/// the out-of-band DNS server policy suppresses external resolution on
/// the VPC's metadata resolver, so the appliance keeps the
/// public-resolver pin it reaches via its NAT.
#[must_use]
pub fn trusted_resolv_conf() -> &'static str {
    "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"
}

/// The dnsmasq config: the appliance is the sole resolver for the dev
/// subnet. Answers internal names locally and refuses external
/// recursion — unknown names return REFUSED/SERVFAIL, not a guaranteed
/// NXDOMAIN. `bind-dynamic`, not `bind-interfaces`: at boot the NIC
/// (and hence the appliance IP) may not exist yet when dnsmasq starts.
#[must_use]
pub fn dnsmasq_conf(appliance_ip: &str) -> String {
    format!(
        "# lrd: appliance as the sole resolver for the dev subnet.\n\
         # Answer internal names locally; refuse external recursion — unknown\n\
         # names return REFUSED/SERVFAIL (not a guaranteed NXDOMAIN).\n\
         no-resolv\n\
         domain-needed\n\
         bogus-priv\n\
         # The appliance's static internal IP (google_compute_address.appliance).\n\
         address=/lrd-appliance/{appliance_ip}\n\
         # Private Google Access name pins: the dev subnet reaches Google APIs\n\
         # (Artifact Registry, Secret Manager, etc.) via the\n\
         # private.googleapis.com VIP with no internet path, and external DNS is\n\
         # suppressed, so those names must resolve locally. 199.36.153.8 is one\n\
         # address of the private.googleapis.com VIP range 199.36.153.8/30;\n\
         # broader coverage may need the full /30 set later.\n\
         address=/pkg.dev/199.36.153.8\n\
         address=/googleapis.com/199.36.153.8\n\
         # Serve only on the internal interface, never loopback, so the\n\
         # appliance's own resolution (metadata resolver, above) cannot loop\n\
         # through dnsmasq.\n\
         listen-address={appliance_ip}\n\
         # bind-dynamic, not bind-interfaces: at boot the NIC (and hence\n\
         # {appliance_ip}) may not exist yet when dnsmasq starts, which makes\n\
         # bind-interfaces fail outright; bind-dynamic also copes with\n\
         # the address appearing/disappearing later.\n\
         bind-dynamic\n"
    )
}

/// The `allowed_sites` dstdomain entries, in ACL order: the
/// MAINTAINER-GATED FLOOR every environment renders (ADR-0003's
/// audited table). A named const (not string literals inline in the
/// config) so the SAME data drives the renderer ([`squid_conf`]), the
/// generation-time check ([`run_with`] validates the floor MERGED
/// with the spec's additions via [`merged_allowed_sites`] before
/// anything is written), the resolver's spec-boundary overlap check
/// (the spec's `egress.allowlist` entries are validated against this
/// same floor), and the unit tests — the four cannot drift apart.
///
/// INVARIANT (round 4): no entry may be a subdomain of (or equal to,
/// modulo the leading-dot normalization) another — squid
/// hard-rejects such a list at parse. `.quay.io` covers
/// `cdn01.quay.io` (the blob CDN the registries 302 to); the update
/// CDN is listed exactly as `cdn.redhat.com`. The same
/// invariant binds the MERGED set (floor + spec additions), which is
/// why a spec entry overlapping the floor is refused, not merged.
pub const ALLOWED_SITES: [&str; 22] = [
    ".rhui.googlecloud.com",
    "registry.redhat.io",
    ".example.com",
    "cdn.redhat.com",
    ".gitlab.com",
    ".opencode.ai",
    ".github.com",
    ".raw.githubusercontent.com",
    ".objects.githubusercontent.com",
    ".release-assets.githubusercontent.com",
    ".registry.npmjs.org",
    ".cloud.google.com",
    ".curl.se",
    ".sources.stream.centos.org",
    ".quay.io",
    "compute.googleapis.com",
    // The main public package registries (owner directive 2026-12-15:
    // "make it very easy to allowlist access to main public resources
    // like crates.io etc for [packages]"). Toolchain/dependency fetches
    // over read-only GETs, the same risk class as the GitHub-release
    // and curl.se entries above. Each entry rides the same ACL-order
    // placement: appended after compute.googleapis.com; none is a
    // subdomain of (or overlapping) any entry above.
    ".crates.io",
    ".pypi.org",
    ".pythonhosted.org",
    ".golang.org",
    ".rubygems.org",
    // Maven Central's stock host (exact hostname; repo.maven.apache.org
    // is NOT under .maven.org, so a domain entry would miss the
    // common case — and squid rejects the mismatch loudly). Its alias
    // repo1.maven.org serves the same content; if a tool demands it,
    // that is one exact-host entry, deliberately.
    "repo.maven.apache.org",
];

/// The maximum length of one `dstdomain` entry: the DNS limit for a
/// fully-qualified name (253 bytes), which bounds what
/// [`is_valid_dstdomain_entry`] admits.
const MAX_DSTDOMAIN_ENTRY_LEN: usize = 253;

/// Whether one squid `dstdomain` entry is well-formed enough to
/// render into squid.conf: an optional leading `.` (squid's "this
/// domain and its subdomains" wildcard), then dot-separated DNS
/// labels — at least one label, each 1-63 bytes of ASCII lowercase
/// letters, digits, or interior hyphens, at most
/// [`MAX_DSTDOMAIN_ENTRY_LEN`] bytes total.
///
/// Lowercase-only on purpose: squid's dstdomain matching is
/// case-insensitive while [`validate_dstdomain_allowlist`] compares
/// case-sensitively, so an uppercase variant of an existing entry
/// could dodge the overlap check and still FATAL squid at parse —
/// the compiled [`ALLOWED_SITES`] is all-lowercase for the same
/// reason.
///
/// This is the shared grammar for BOTH input paths of spec-sourced
/// additions (the resolver's `egress.allowlist` and the bootstrap's
/// `--egress-allowlist`): the value lands verbatim in a squid.conf
/// ACL line, so anything that is not a hostname — a `*` wildcard, a
/// port, a scheme, a path, whitespace, an injection attempt — must
/// be REFUSED at the boundary, never sanitized.
#[must_use]
pub fn is_valid_dstdomain_entry(entry: &str) -> bool {
    let bytes = entry.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DSTDOMAIN_ENTRY_LEN {
        return false;
    }
    // One optional leading dot (the subdomain wildcard); a second
    // leading dot would leave an empty label.
    let Some(rest) = entry.strip_prefix('.') else {
        return is_valid_dns_labels(entry);
    };
    !rest.is_empty() && is_valid_dns_labels(rest)
}

/// The label half of [`is_valid_dstdomain_entry`]: dot-separated DNS
/// labels, each 1-63 bytes of ASCII alphanumerics with interior
/// hyphens only (no leading/trailing hyphen, no empty label).
fn is_valid_dns_labels(rest: &str) -> bool {
    rest.split('.').all(|label| {
        let label_bytes = label.as_bytes();
        (1..=63).contains(&label_bytes.len())
            && label_bytes[0].is_ascii_alphanumeric()
            && label_bytes[label_bytes.len() - 1].is_ascii_alphanumeric()
            && label_bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// The merged allowlist the appliance renders: the compiled
/// [`ALLOWED_SITES`] floor followed by the spec-sourced additions
/// (`egress.allowlist` in the environment spec, projected through
/// tfvars and instance metadata to the bootstrap's
/// `--egress-allowlist` flag).
///
/// The floor always renders and additions are strictly ADDITIVE: the
/// spec cannot narrow or replace maintainer-reviewed entries, only
/// extend them. Both halves are then checked as ONE set —
/// [`validate_dstdomain_allowlist`] on the merge — because an
/// addition that equals or is a subdomain of a floor entry (or of
/// another addition, or its parent) is the same round-4 FATAL as an
/// overlap inside the floor, and the resolver already refuses the
/// same shape at the spec boundary; this is the generation-time
/// re-check, the last gate before squid.conf is written.
///
/// # Errors
///
/// The grammar or invariant failure, naming the offending entry or
/// pair and the merged-set rule.
pub fn merged_allowed_sites(spec_sites: &[String]) -> Result<Vec<String>, String> {
    for entry in spec_sites {
        if !is_valid_dstdomain_entry(entry) {
            return Err(format!(
                // Debug formatting: the entry is untrusted spec data.
                "{entry:?} is not a valid dstdomain entry (an optional leading \
                 '.' then dot-separated lowercase labels, each 1-63 bytes of \
                 letters/digits/interior '-', at most {MAX_DSTDOMAIN_ENTRY_LEN} \
                 bytes; no wildcard, port, scheme, or path)"
            ));
        }
    }
    let merged: Vec<String> = ALLOWED_SITES
        .iter()
        .map(|s| (*s).to_string())
        .chain(spec_sites.iter().cloned())
        .collect();
    let refs: Vec<&str> = merged.iter().map(String::as_str).collect();
    validate_dstdomain_allowlist(&refs)
        .map_err(|e| format!("spec additions merge with the compiled floor: {e}"))?;
    Ok(merged)
}

/// Reject a squid `dstdomain` list in which one entry is a subdomain
/// of (or equal to, modulo the leading-dot normalization) another.
/// Squid 6 treats that shape as fatal —
/// `ERROR: 'cdn01.quay.io' is a subdomain of '.quay.io'` →
/// `FATAL: Bungled squid.conf line 39` — a sub-second exit that
/// crash-loops the whole services container under
/// `--restart=always` (~1,640 restarts in the round-4 incident:
/// no proxy, dev-init's proxy-wait bound exhausts, the bootstrap
/// marker is never written, the readiness loop burns its full
/// budget). A subdomain-after-parent pair only WARNS today, which
/// is one list reordering away from the same FATAL, so the
/// invariant is order-independent: no overlaps at all.
///
/// Residual: the comparison is case-sensitive while squid's
/// dstdomain matching is not — a case-variant duplicate would pass
/// here and still FATAL squid. Inert for the pinned all-lowercase
/// [`ALLOWED_SITES`], whose exact rendering the tests pin.
///
/// # Errors
///
/// A message naming the offending pair, shaped like squid's own
/// error so the two can be matched in logs.
pub fn validate_dstdomain_allowlist(entries: &[&str]) -> Result<(), String> {
    fn normalized(e: &str) -> &str {
        e.strip_prefix('.').unwrap_or(e)
    }
    for (i, first) in entries.iter().enumerate() {
        for second in &entries[i + 1..] {
            let (a, b) = (normalized(first), normalized(second));
            if a == b {
                return Err(format!(
                    "'{first}' and '{second}' are the same domain \
                     (modulo the leading dot)"
                ));
            }
            if a.ends_with(&format!(".{b}")) {
                return Err(format!("'{first}' is a subdomain of '{second}'"));
            }
            if b.ends_with(&format!(".{a}")) {
                return Err(format!("'{second}' is a subdomain of '{first}'"));
            }
        }
    }
    Ok(())
}

/// The hardened squid allowlist: destination allowlist +
/// GET/HEAD/CONNECT only, refusals first so nothing can shadow the
/// single allow rule, private destinations refused (SSRF guard), and
/// `via`/`forwarded_for` minimized. No TLS interception in this
/// slice: CONNECT passes as a tunnel, so dstdomain policy is
/// hostname-level only. The dstdomain entries render from
/// [`ALLOWED_SITES`] followed by `spec_sites` — the environment
/// spec's `egress.allowlist` additions, projected through tfvars and
/// instance metadata (see [`merged_allowed_sites`]: the merged set
/// is grammar- and invariant-checked before this render runs; an
/// empty `spec_sites` renders the floor alone, byte-identical to the
/// pre-projection configs, so the tf default changes nothing).
///
/// With `forge_token`, a comment block documents why credential
/// injection is disabled (see [`forge_injection_disabled_note`]);
/// the token itself is NEVER embedded in the config.
#[allow(
    clippy::too_many_lines,
    reason = "one fixed policy header plus the parameterized ACL render"
)]
#[must_use]
pub fn squid_conf(forge_token: Option<&str>, spec_sites: &[String]) -> String {
    let mut conf = String::from(concat!(
        "# Egress policy: destination allowlist + GET/HEAD/CONNECT only.\n",
        "# Refusals come FIRST; the allow rule is last so nothing can shadow it.\n",
        "\n",
        "acl manager proto cache_object\n",
        "# Public-data download domains for tooling (opencode installs from\n",
        "# GitHub releases); everything here is reachable without credentials.\n",
        "# rhui.googlecloud.com: the RHEL RHUI package mirror on GCP (public RPMs\n",
        "# for tooling installs such as git on the dev VM).\n",
        "# .example.com: the dev-init proxy-readiness probe's target (an\n",
        "# allowlisted GET that must 200 through the proxy before the\n",
        "# first dnf use; see infra/ssh-poc/dev-init.sh).\n",
        "# .opencode.ai: the OpenCode tool's own site — the pinned v2\n",
        "# installer (opencode.ai/v2/install, dev.rs) downloads the binary\n",
        "# from it, no GitHub hop.\n",
        "# .registry.npmjs.org: the npm registry serving OpenCode's\n",
        "# config-declared provider packages (the generated example\n",
        "# provider is the scoped package ai-sdk/openai-compatible).\n",
        "# .cloud.google.com: GCP documentation reads, plus the GCE guest\n",
        "# repo (packages.cloud.google.com) the RHEL image's dnf refreshes\n",
        "# through the proxy.\n",
        "# curl.se: upstream tarballs named by curl.spec's Source0 (and\n",
        "# spectool -g generally); sources.stream.centos.org: the CentOS\n",
        "# Stream dist-git lookaside serving the same role. .quay.io: the\n",
        "# public registry carrying the CentOS bootc base images (the\n",
        "# boot-tier testing loop's FROM); it also covers cdn01.quay.io,\n",
        "# the blob CDN that registry.access.redhat.com and\n",
        "# registry.redhat.io 302 image-layer GETs to (a past run's\n",
        "# finding: the registry hostname being allowlisted is not\n",
        "# enough when the blob fetch redirects off-host). The CDN rides\n",
        "# the broader entry rather than a listing of its own, and\n",
        "# cdn.redhat.com: the public RHEL update CDN (RHUI covers the\n",
        "# GCE RHEL image; this entry covers registered hosts)\n",
        "# the same way: squid rejects a dstdomain list where one entry\n",
        "# is a subdomain of another (the round-4 FATAL — see\n",
        "# validate_dstdomain_allowlist), so a redundant specific is not\n",
        "# noise, it is a crash loop.\n",
        "# registry.redhat.io: the RHEL container registry (RHEL content,\n",
        "# allowlisted by default per the design doc; pulls authenticate\n",
        "# with the per-run containers auth.json the dispatch forwards,\n",
        "# never a credential the proxy holds).\n",
        "# .gitlab.com: the reachable forge (git smart-HTTP reads; kept for\n",
        "# the future credential-injecting proxy, see the forge block below).\n",
        "# compute.googleapis.com: the vm-launcher's API path (issue #7\n",
        "# phase 1) — instances insert/get/list/delete, getSerialPortOutput,\n",
        "# disks. Its ADC token comes from the GCE metadata server\n",
        "# (169.254.169.254, never proxied), but its gcloud/HTTP clients\n",
        "# honor the dev VM's global https_proxy, so the calls ride this\n",
        "# proxy. Deliberately destination-scoped to the one hostname: NOT\n",
        "# .googleapis.com broadly, and NOT a no_proxy entry (that would\n",
        "# send the traffic PGA-direct via dnsmasq's pinned VIP, silently\n",
        "# bypassing this L7 policy for every client on the VM). Honest\n",
        "# boundary: for a COMPROMISED dev VM the egress path is not the\n",
        "# fence — the launcher's authority is bounded by IAM (the\n",
        "# eight-permission custom role, subnet-only grant), and a\n",
        "# malicious process can reach Google APIs via Private Google\n",
        "# Access regardless; this entry makes the LEGITIMATE tooling\n",
        "# path work under the appliance's audit.\n",
    ));
    // Spec-sourced additions render AFTER the floor's comment block
    // and BEFORE the ACL line: provenance, not rationale — the WHY
    // for each addition lives in the spec file that named it (Nickel
    // comments do not survive export), and this comment says exactly
    // that so an operator reading squid.conf knows where to look.
    // Emitted only when additions exist, keeping the floor-only
    // render byte-identical to the pre-projection configs.
    if !spec_sites.is_empty() {
        let rendered = format!(
            concat!(
                "# Spec-sourced additions (the environment spec's egress.allowlist,\n",
                "# projected through tfvars and instance metadata): merged with the\n",
                "# compiled floor above and invariant-checked as ONE set before this\n",
                "# file was written. The why for each entry lives in the spec that\n",
                "# named it, not here: {}\n",
            ),
            spec_sites.join(", ")
        );
        conf.push_str(&rendered);
    }
    // Rendered from the validated const (see ALLOWED_SITES): the
    // renderer, the generation-time check and the tests all consume
    // the same data — floor first, spec additions after, one line.
    conf.push_str("acl allowed_sites dstdomain ");
    conf.push_str(&ALLOWED_SITES.join(" "));
    if !spec_sites.is_empty() {
        conf.push(' ');
        conf.push_str(&spec_sites.join(" "));
    }
    conf.push('\n');
    conf.push_str(concat!(
        "acl allowed_methods method GET HEAD CONNECT\n",
        "acl safe_ports port 80 443\n",
        "acl ssl_ports port 443\n",
        "# Note: IP-literal destinations cannot match the dstdomain allowlist\n",
        "# below, so they are denied structurally; a dst 0.0.0.0/0 \"IP literal\"\n",
        "# ACL would wrongly match every resolved name.\n",
        "# Private, loopback, and link-local destinations: refuse, even if an\n",
        "# allowed name somehow resolves there (SSRF guard).\n",
        "acl private_dst dst 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 127.0.0.0/8\n",
        "\n",
        "# Manager/cache_object interface: always denied.\n",
        "http_access deny manager\n",
        "# Only approved destination ports.\n",
        "http_access deny !safe_ports\n",
        "# CONNECT only to TLS ports.\n",
        "http_access deny CONNECT !ssl_ports\n",
        "# No private/loopback/link-local destinations.\n",
        "http_access deny private_dst\n",
        "\n",
        "http_port 3128\n",
        "\n",
        "# The single allow rule: allowlisted sites, allowlisted methods.\n",
        "http_access allow allowed_sites allowed_methods\n",
        "http_access deny all\n",
        "\n",
    ));
    if forge_token.is_some() {
        conf.push_str(forge_injection_disabled_note());
    }
    conf.push_str(concat!(
        "# Information minimization (build-supported in squid 5.5).\n",
        "via off\n",
        "forwarded_for delete\n",
    ));
    conf
}

/// The forge-read credential injection note. Injection is DISABLED:
/// without `ssl_bump`, HTTPS git gets no injection at all (CONNECT is
/// an opaque tunnel), while plain HTTP would send the bearer token in
/// the clear — before any HTTPS redirect, over the wire
/// unencrypted. A TLS-terminating forge proxy is the prerequisite
/// (see ADR-0003's CONNECT-tunnel residual). The token fetch and the
/// `.gitlab.com` allowlist entry remain: they are correct, and the
/// validation code ([`validate_forge_token`]) stays for when
/// injection returns.
fn forge_injection_disabled_note() -> &'static str {
    concat!(
        "# Forge-read credential injection: DISABLED. Without ssl_bump,\n",
        "# HTTPS git gets no injection (CONNECT is opaque); plain HTTP would\n",
        "# send the bearer token in the clear. A TLS-terminating forge proxy\n",
        "# is the prerequisite (see ADR-0003's CONNECT-tunnel residual).\n",
        "\n",
    )
}

/// Validate a forge token for the embedding it will eventually get
/// when injection returns (interpolated into a quoted squid.conf
/// directive value): quotes or backslashes could escape the quoting
/// and whitespace could split the directive. Kept (with its tests)
/// even while injection is disabled, so re-enabling it cannot
/// reintroduce an embedding bug.
///
/// # Errors
///
/// A message (never the token) naming the offending character class.
pub fn validate_forge_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("forge read token is empty".to_string());
    }
    if token.contains('"') || token.contains('\\') {
        return Err(
            "forge read token contains a quote or backslash (not embeddable in squid.conf)"
                .to_string(),
        );
    }
    if token.chars().any(char::is_whitespace) {
        return Err("forge read token contains whitespace".to_string());
    }
    Ok(())
}

/// The agentgateway config, embedded as a const (same content as
/// infra/ssh-poc/agentgateway.yaml) so a metadata-driven rebuild is
/// fully self-contained. Frontend: OpenAI-compatible
/// /v1/chat/completions on :4000; backend `Example` with the credential
/// injected from the appliance-held `INFERENCE_KEY` env var; incoming
/// model names `example/*` map to the explicit upstream model with the
/// prefix stripped.
#[must_use]
pub fn agentgateway_config_yaml() -> &'static str {
    concat!(
        "# agentgateway configuration for the egress appliance.\n",
        "# Frontend: OpenAI-compatible /v1/chat/completions on :4000 (dev VM\n",
        "# points OpenCode here). Backend: Example, credential injected from the\n",
        "# appliance-held INFERENCE_KEY env var. Incoming model names example/* map\n",
        "# to the explicit upstream model; the prefix is stripped.\n",
        "# yaml-language-server: $schema=https://agentgateway.dev/schema/config\n",
        "llm:\n",
        "  models:\n",
        "  # gpt-6.2-sol refuses function tools on /v1/chat/completions\n",
        "  # (the inference gateway injects reasoning_effort; none of the admitted values\n",
        "  # pair with tools there). The native `openai` provider kind speaks\n",
        "  # the Responses API upstream, and the gateway translates the seat's\n",
        "  # Completions for it — the conversion the custom provider kind does\n",
        "  # not support. Verified end to end on a live dispatch: 3 s in,\n",
        "  # \"unsupported conversion: from Completions to provider custom\n",
        "  # (supported: [OpenAIResponses])\".\n",
        "  - name: \"example/sol\"\n",
        "    provider: openai\n",
        "    params:\n",
        "      apiKey: \"$INFERENCE_KEY\"\n",
        "      model: \"gpt-6.2-sol\"\n",
        "      baseUrl: \"https://inference.example.com/v1\"\n",
        "  - name: \"example/*\"\n",
        "    provider:\n",
        "      custom:\n",
        "        formats:\n",
        "          # Example speaks Chat Completions.\n",
        "          - type: completions\n",
        "    params:\n",
        "      apiKey: \"$INFERENCE_KEY\"\n",
        "      model: \"zai-org/glm-5-3\"\n",
        "      baseUrl: \"https://inference.example.com/v1\"\n",
    )
}

/// Firewall ports to open (RHEL's firewalld blocks 3128 by default):
/// squid for the dev subnet, TCP+UDP 53 for dnsmasq (the dev VM's
/// resolver), and 4000 for agentgateway.
pub const FIREWALL_PORTS: [&str; 4] = ["3128/tcp", "53/tcp", "53/udp", "4000/tcp"];

/// Validate the appliance services image reference: it must be the
/// `lrd-appliance` repository referenced by a short sha tag or a full
/// sha256 digest (mirroring the tf `appliance_services_image`
/// validation). The value lands in a podman argv (never a shell), so
/// this is provenance hygiene, not injection defense.
///
/// Both repository homes are accepted during the ADR-0006 transition:
/// `lrd-bootstrap` (the toolchain-only repository; where CI pins the
/// image since the registry isolation) and `lrd-staging` (the
/// pre-split twin, kept for the transition).
#[must_use]
pub fn valid_services_image(image: &str) -> bool {
    let Some(rest) = image
        .strip_prefix(APPLIANCE_SERVICES_REPO_BOOTSTRAP)
        .or_else(|| image.strip_prefix(APPLIANCE_SERVICES_REPO_STAGING))
    else {
        return false;
    };
    if let Some(digest) = rest.strip_prefix("@sha256:") {
        return digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit());
    }
    let Some(tag) = rest.strip_prefix(':') else {
        return false;
    };
    (7..=40).contains(&tag.len()) && tag.chars().all(|c| c.is_ascii_hexdigit())
}

/// The `firewall-offline-cmd` argv for one port, chroot-prefixed so
/// the persistent (on-disk) firewalld config of the HOST is edited.
#[must_use]
pub fn firewall_argv(host_root: &Path, port: &str) -> Vec<String> {
    chroot_argv(
        host_root,
        &["firewall-offline-cmd", &format!("--add-port={port}")],
    )
}

/// The host `podman rm` argv for the services container
/// (failure-tolerant: there may be no old container). Riding the
/// nsenter HOST-RUNTIME boundary (not a mere chroot) means the HOST's
/// podman — its storage, and the systemd supervision behind
/// `--restart=always` — owns the container's lifecycle, so the
/// services survive the bootstrap container exiting. A chroot alone
/// would run the host's podman binary but leave the launched container
/// child of the bootstrap container's process tree, i.e.
/// container-supervised in lifecycle terms.
#[must_use]
pub fn podman_rm_argv() -> Vec<String> {
    nsenter_host_argv(&["podman", "rm", "-f", SERVICES_CONTAINER_NAME])
}

/// The host `podman pull` argv for the services image: an explicit
/// pull (rather than relying on `podman run`'s auto-pull) so a missing
/// pinned digest fails at a step whose error names the recovery, per
/// the no-silent-fallback rule. Like the run below, it rides the
/// nsenter host-runtime boundary: the HOST's podman (already logged in
/// to lrd-staging by the shim) does the pull, so the image lands in
/// host storage for the host-supervised container.
#[must_use]
pub fn podman_pull_argv(image: &str) -> Vec<String> {
    nsenter_host_argv(&["podman", "pull", image])
}

/// The host `podman run` argv for the appliance services container:
/// squid + dnsmasq + agentgateway out of the digest-pinned
/// `lrd-appliance` image, with every SECURITY-CRITICAL config
/// bind-mounted read-only from where this bootstrap wrote it on the
/// host — the container carries packages, the tested Rust keeps config
/// generation, so the trust boundary is unchanged from the
/// host-systemd era. Deliberately NOT `--privileged`: no service in
/// the triple needs it (all binds are low ports owned by root, the
/// uid is root, and `--net=host` covers the address bindings), and
/// agentgateway previously ran in an UNPRIVILEGED container —
/// granting host `/dev` and all caps to a compromised service would
/// be a posture WIDENING the review correctly refused. `--net=host`:
/// the services bind the appliance's own addresses (dnsmasq
/// `listen-address={appliance_ip}`) exactly as the host units did —
/// so the dev VM's squid-proxy probe sees the same shape. The
/// `Example` key arrives only via the root-only tmpfs env file, as
/// before. Like [`podman_rm_argv`], this rides the nsenter
/// host-runtime boundary so the HOST's podman+systemd supervise the
/// container. Volume and env-file paths are HOST-absolute: with `-r`
/// the root becomes the host root, so podman resolves them against the
/// host filesystem. The `z` relabels are fine because the bootstrap
/// CREATED these files (/etc/dnsmasq.conf, /etc/squid/squid.conf,
/// /etc/agentgateway/) — podman refuses to relabel distro-owned /etc
/// files, and on a services-free appliance these are not
/// distro-owned.
///
/// The log driver points the container's stdout/stderr at
/// `/dev/console` (round 4's observability fix): by default a
/// detached container's output lands in podman's k8s-file log, which
/// dies with the VM — exactly where the dying squid daemon's FATAL
/// went in the round-4 incident (~1,640 crash-loop restarts, zero
/// captured evidence). There is NO fetch path for that log from a
/// CI teardown: the `after_script` runs under workload-identity
/// federation, where gcloud's OS Login SSH is unusable (the
/// documented SDK bug cascade), and the appliance — unlike the dev
/// VM — carries no `ssh-keys` metadata (OS Login is its operator
/// debug path; provisioning the CI key there would be a trust-model
/// change, widening root SSH on the key-holding appliance to
/// anything that can trigger a dispatch). The serial console IS
/// fetchable under WIF: `gcloud compute instances
/// get-serial-port-output` is a plain API call, and the CI
/// serial-capture machinery (script-phase poll + the teardown backstop)
/// already lands it in the run's artifacts. conmon opens the path
/// HOST-side, so `/dev/console` is the host's kernel console (ttyS0
/// on GCE) regardless of the container's own /dev. TRADE-OFF:
/// `podman logs` no longer has a seekable file to read — the console
/// copy is the canonical container log now; an operator debugging
/// via OS Login reads the same bytes off the serial console (or the
/// run's artifact) instead.
#[must_use]
pub fn podman_run_argv(image: &str) -> Vec<String> {
    nsenter_host_argv(&[
        "podman",
        "run",
        "-d",
        "--name",
        SERVICES_CONTAINER_NAME,
        "--restart=always",
        "--net=host",
        // The crash-log mirror (see the doc comment above): the
        // k8s-file driver with an explicit path is conmon writing the
        // container's streams to a HOST-side file — here the serial
        // console, the one location a run can actually fetch under
        // WIF credentials.
        "--log-driver",
        "k8s-file",
        "--log-opt",
        "path=/dev/console",
        "-v",
        "/etc/dnsmasq.conf:/etc/dnsmasq.conf:ro,z",
        "-v",
        "/etc/squid/squid.conf:/etc/squid/squid.conf:ro,z",
        "-v",
        "/etc/agentgateway:/config:ro,z",
        "--env-file",
        "/run/lrd-agentgateway.env",
        image,
    ])
}

/// Extract `access_token` from the metadata server's token response.
/// Using the raw response as the bearer was the 401 bug on the first
/// from-scratch rebuild — the response is JSON and must be parsed.
///
/// # Errors
///
/// A message (never the token) if the field is missing or empty.
pub fn extract_access_token(json: &serde_json::Value) -> Result<String, String> {
    json.get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "metadata token response has no access_token field".to_string())
}

/// Extract the base64 secret payload (`.payload.data`) from the Secret
/// Manager `:access` response.
///
/// # Errors
///
/// A message (never the payload) if the field is missing or empty.
pub fn extract_secret_base64(json: &serde_json::Value) -> Result<String, String> {
    json.get("payload")
        .and_then(|p| p.get("data"))
        .and_then(serde_json::Value::as_str)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "secret response has no payload.data field".to_string())
}

/// Base64-decode the secret payload (standard alphabet, as Secret
/// Manager returns).
///
/// # Errors
///
/// A message (never the decoded value) if the payload is not valid
/// base64.
pub fn decode_secret_base64(data: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| format!("secret payload is not valid base64: {e}"))
}

/// The agentgateway env file content: the key, one assignment.
#[must_use]
pub fn agentgateway_env_file(key: &str) -> String {
    format!("INFERENCE_KEY={key}\n")
}

/// Fetch a Secret Manager payload with the instance's metadata
/// identity: metadata token (Metadata-Flavor header), then the secret
/// version with the token as a bearer. Never prints or errors with
/// the value.
///
/// # Errors
///
/// A message naming which hop failed (token or secret access, with
/// the SA-grant hint) without the secret.
pub(crate) fn fetch_secret_with_metadata_identity(
    http: &dyn HttpGet,
    secret_url: &str,
    grant_hint: &str,
) -> Result<Vec<u8>, String> {
    let token_body = http
        .get(METADATA_TOKEN_URL, &[("Metadata-Flavor", "Google")])
        .map_err(|e| format!("failed to get metadata token: {e}"))?;
    let token_json: serde_json::Value = serde_json::from_str(&token_body)
        .map_err(|e| format!("metadata token response is not JSON: {e}"))?;
    let token = extract_access_token(&token_json)
        .map_err(|e| format!("failed to get metadata token: {e}"))?;

    let bearer = format!("Bearer {token}");
    let secret_body = http
        .get(secret_url, &[("Authorization", bearer.as_str())])
        .map_err(|e| {
            format!("failed to access secret version (check SA grant: {grant_hint}): {e}")
        })?;
    let secret_json: serde_json::Value = serde_json::from_str(&secret_body)
        .map_err(|e| format!("secret response is not JSON: {e}"))?;
    let data = extract_secret_base64(&secret_json)
        .map_err(|e| format!("failed to access secret version: {e}"))?;
    decode_secret_base64(&data)
}

/// Fetch the `Example` API key (required).
///
/// # Errors
///
/// See [`fetch_secret_with_metadata_identity`].
pub fn fetch_inference_key(http: &dyn HttpGet) -> Result<Vec<u8>, String> {
    fetch_secret_with_metadata_identity(
        http,
        SECRET_URL,
        "roles/secretmanager.secretAccessor on lrd-inference-key",
    )
}

/// Fetch the optional forge read token. `Ok(None)` means the secret
/// does not exist (HTTP 404 from Secret Manager) and the environment
/// simply runs without forge credential injection; any other failure
/// (bad grant, bad payload) is a real error.
///
/// The 404 detection matches on the error string because [`HttpGet`]
/// returns transport errors as messages; ureq includes the numeric
/// status. If the transport ever changes, re-check this.
///
/// # Errors
///
/// See [`fetch_secret_with_metadata_identity`].
pub fn fetch_forge_token(http: &dyn HttpGet) -> Result<Option<Vec<u8>>, String> {
    match fetch_secret_with_metadata_identity(
        http,
        FORGE_TOKEN_SECRET_URL,
        "roles/secretmanager.secretAccessor on lrd-forge-read-token",
    ) {
        Ok(token) => Ok(Some(token)),
        // Absent secret: the operator has not created it (yet).
        Err(e) if e.contains("404") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Run `lrd bootstrap appliance`. All subprocesses resolve via the
/// ambient `PATH`; the key fetch uses production HTTP.
///
/// # Errors
///
/// A [`BootstrapError`] naming the failed step.
pub fn run(args: &BootstrapArgs) -> Result<(), BootstrapError> {
    run_with(args, &UreqHttpGet::default())
}

/// Like [`run`], but with an injectable [`HttpGet`] for tests of the
/// key-fetch logic (a pure function over the transport — no process
/// execution is involved).
///
/// # Errors
///
/// See [`run`].
pub fn run_with(args: &BootstrapArgs, http: &dyn HttpGet) -> Result<(), BootstrapError> {
    let host = &args.host_root;

    // A failed rerun must not leave a stale success marker behind.
    remove_readiness_marker(host);

    // Trusted-side resolv.conf, chattr-guarded as the script did. The
    // HOST's chattr must run (e2fsprogs is not in the ubi-minimal
    // runtime image), so both flags ride the chroot boundary against
    // the host-relative path /etc/resolv.conf (see chattr_argv). -i is
    // best-effort (the file may not be immutable yet), +i is required.
    let resolv_path = host.join("etc/resolv.conf");
    let resolv_s = resolv_path.display().to_string();
    let unlock = chattr_argv(host, "-i");
    let unlock_refs: Vec<&str> = unlock.iter().map(String::as_str).collect();
    let _ = run_command(STEP_UNLOCK_RESOLV, &unlock_refs, &[]);
    write_file_if_changed(&resolv_path, trusted_resolv_conf())
        .map_err(|e| BootstrapError::new(STEP_WRITE_RESOLV, format!("{resolv_s}: {e}")))?;
    let lock = chattr_argv(host, "+i");
    let lock_refs: Vec<&str> = lock.iter().map(String::as_str).collect();
    run_command(STEP_LOCK_RESOLV, &lock_refs, &[])?;

    // The services this bootstrap configures no longer land via host
    // dnf: squid, dnsmasq and agentgateway come from the digest-pinned
    // `lrd-appliance` container image (pulled below), which is the
    // single biggest latency lever — the per-run cold `dnf install`
    // was ~80% of environment readiness (runs bootprof/golive2). Only
    // podman (and firewalld, if the base image lacks it — the shim
    // checks) remain host packages; the shim installs podman before
    // this container exists.

    // Untrusted side: dnsmasq answers internal names and refuses
    // external recursion.
    let dnsmasq_path = host.join("etc/dnsmasq.conf");
    write_file_if_changed(&dnsmasq_path, &dnsmasq_conf(&args.appliance_ip)).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_DNSMASQ,
            format!("{}: {e}", dnsmasq_path.display()),
        )
    })?;

    // Optional forge read token: fetched only when opted in
    // (--forge-token-enabled, mirroring the spec's
    // forge_token_enabled / tf var / metadata flag). With it off, NO
    // Secret Manager call is made for the token at all — a missing
    // grant or an inaccessible secret can never break the bootstrap.
    // When on, Ok(None) (secret absent) just disables the
    // forge-related config block. Injection itself is disabled until
    // TLS termination exists (see forge_injection_disabled_note), so
    // the token is fetched and validated but never embedded in
    // squid.conf.
    let forge_token_str = if args.forge_token_enabled {
        let forge_token =
            fetch_forge_token(http).map_err(|e| BootstrapError::new(STEP_FETCH_FORGE_TOKEN, e))?;
        match forge_token {
            Some(bytes) => {
                let s = String::from_utf8(bytes).map_err(|_| {
                    BootstrapError::new(
                        STEP_FETCH_FORGE_TOKEN,
                        "forge read token is not valid UTF-8",
                    )
                })?;
                validate_forge_token(&s)
                    .map_err(|e| BootstrapError::new(STEP_FETCH_FORGE_TOKEN, e))?;
                Some(s)
            }
            None => None,
        }
    } else {
        None
    };

    // The squid allowlist: the compiled floor MERGED with the
    // environment spec's egress.allowlist additions (projected via
    // tfvars -> instance metadata -> --egress-allowlist). The forge
    // token is never embedded (the injection block is a comment
    // until TLS termination exists), so the plain idempotent write
    // is right regardless.
    // Generation-time invariant (round 4): squid hard-rejects a
    // dstdomain list with subdomain overlaps, and a written-but-
    // bungled config crash-loops the services container REMOTELY
    // (sub-second exits under --restart=always — ~1,640 restarts in
    // the incident, invisible until the readiness loop burned its
    // full budget). Fail HERE, loudly, before squid.conf is written
    // (the resolv.conf and dnsmasq.conf steps above have already run
    // by this point; they are benign without the squid proxy up).
    // The check runs on the MERGED set — an addition overlapping the
    // floor (or another addition) is the same FATAL — and mirrors
    // the resolver's spec-boundary refusal, so a hand-rolled
    // --egress-allowlist cannot smuggle past the spec path either.
    merged_allowed_sites(&args.egress_allowlist).map_err(|e| {
        BootstrapError::new(STEP_WRITE_SQUID, format!("invalid allowed_sites list: {e}"))
    })?;
    let squid_path = host.join("etc/squid/squid.conf");
    let squid_contents = squid_conf(forge_token_str.as_deref(), &args.egress_allowlist);
    write_file_if_changed(&squid_path, &squid_contents).map_err(|e| {
        BootstrapError::new(STEP_WRITE_SQUID, format!("{}: {e}", squid_path.display()))
    })?;

    // Firewall ports (RHEL's firewalld blocks 3128 by default): edit
    // the host's persistent config offline (filesystem-only, chroot),
    // then restart the running daemon (runtime, nsenter) so it picks
    // the new config up.
    for port in FIREWALL_PORTS {
        let fw = firewall_argv(host, port);
        let fw_refs: Vec<&str> = fw.iter().map(String::as_str).collect();
        run_command(STEP_FIREWALL, &fw_refs, &[])?;
    }
    let fw_restart = nsenter_systemctl_argv(&["restart", "firewalld"]);
    let fw_refs: Vec<&str> = fw_restart.iter().map(String::as_str).collect();
    run_command(STEP_FIREWALL, &fw_refs, &[])?;

    // Example key delivery: fetch via the metadata identity, write
    // root-only to (host) tmpfs, atomically (temp file created 0600 +
    // rename, never an in-place truncate, never via a symlink). Never
    // printed.
    let key = fetch_inference_key(http).map_err(|e| BootstrapError::new(STEP_FETCH_KEY, e))?;
    let key_path = host.join("run/lrd-inference-key");
    write_private_atomic(&key_path, &key)
        .map_err(|e| BootstrapError::new(STEP_FETCH_KEY, format!("{}: {e}", key_path.display())))?;
    let key_str = String::from_utf8(key)
        .map_err(|_| BootstrapError::new(STEP_FETCH_KEY, "inference key is not valid UTF-8"))?;
    let env_path = host.join("run/lrd-agentgateway.env");
    write_private_atomic(&env_path, agentgateway_env_file(&key_str).as_bytes())
        .map_err(|e| BootstrapError::new(STEP_FETCH_KEY, format!("{}: {e}", env_path.display())))?;

    // agentgateway config (inlined const so a rebuild is
    // self-contained).
    let config_path = host.join("etc/agentgateway/config.yaml");
    write_file_if_changed(&config_path, agentgateway_config_yaml()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_AGENTGATEWAY_CONFIG,
            format!("{}: {e}", config_path.display()),
        )
    })?;

    // Launch the services container with the HOST's podman via the
    // nsenter host-runtime boundary: container storage, supervision
    // and the --restart=always policy stay host-owned (the host's
    // podman + systemd), so the services survive the bootstrap
    // container exiting — a chroot alone would leave them
    // lifecycle-owned by the bootstrap container. rm -f is
    // failure-tolerant (no old container may exist).
    let rm = podman_rm_argv();
    let rm_refs: Vec<&str> = rm.iter().map(String::as_str).collect();
    let _ = run_command(STEP_PODMAN_RM, &rm_refs, &[]);

    // The pull is explicit and fail-loud: a missing pinned digest
    // (first deploy, registry hiccup) must NOT fall back to a dnf
    // install — a silent fallback would hide the very cost this
    // container removes and fork the trust surface back onto host
    // packages. The error names the recovery.
    let image = &args.appliance_services_image;
    let pull = podman_pull_argv(image);
    let pull_refs: Vec<&str> = pull.iter().map(String::as_str).collect();
    run_command(STEP_PULL_SERVICES, &pull_refs, &[]).map_err(|e| {
        BootstrapError::new(
            STEP_PULL_SERVICES,
            format!(
                "{e}; recovery: the pinned appliance services image must exist in \
                 lrd-bootstrap (or lrd-staging during the transition) — let image-build \
                 run once (it pins the digest back into \
                 infra/ssh-poc/variables.tf), or build+push the image
                 service and re-pin var.appliance_services_image"
            ),
        )
    })?;

    let run_argv = podman_run_argv(image);
    let refs: Vec<&str> = run_argv.iter().map(String::as_str).collect();
    run_command(STEP_PODMAN_RUN, &refs, &[])
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests may unwrap fixed fixtures and panic on impossible branches"
    )]

    use super::*;

    const DNSMASQ: &str = r"# lrd: appliance as the sole resolver for the dev subnet.
# Answer internal names locally; refuse external recursion — unknown
# names return REFUSED/SERVFAIL (not a guaranteed NXDOMAIN).
no-resolv
domain-needed
bogus-priv
# The appliance's static internal IP (google_compute_address.appliance).
address=/lrd-appliance/10.200.1.10
# Private Google Access name pins: the dev subnet reaches Google APIs
# (Artifact Registry, Secret Manager, etc.) via the
# private.googleapis.com VIP with no internet path, and external DNS is
# suppressed, so those names must resolve locally. 199.36.153.8 is one
# address of the private.googleapis.com VIP range 199.36.153.8/30;
# broader coverage may need the full /30 set later.
address=/pkg.dev/199.36.153.8
address=/googleapis.com/199.36.153.8
# Serve only on the internal interface, never loopback, so the
# appliance's own resolution (metadata resolver, above) cannot loop
# through dnsmasq.
listen-address=10.200.1.10
# bind-dynamic, not bind-interfaces: at boot the NIC (and hence
# 10.200.1.10) may not exist yet when dnsmasq starts, which makes
# bind-interfaces fail outright; bind-dynamic also copes with
# the address appearing/disappearing later.
bind-dynamic
";

    const SQUID: &str = r#"# Egress policy: destination allowlist + GET/HEAD/CONNECT only.
# Refusals come FIRST; the allow rule is last so nothing can shadow it.

acl manager proto cache_object
# Public-data download domains for tooling (opencode installs from
# GitHub releases); everything here is reachable without credentials.
# rhui.googlecloud.com: the RHEL RHUI package mirror on GCP (public RPMs
# for tooling installs such as git on the dev VM).
# .example.com: the dev-init proxy-readiness probe's target (an
# allowlisted GET that must 200 through the proxy before the
# first dnf use; see infra/ssh-poc/dev-init.sh).
# .opencode.ai: the OpenCode tool's own site — the pinned v2
# installer (opencode.ai/v2/install, dev.rs) downloads the binary
# from it, no GitHub hop.
# .registry.npmjs.org: the npm registry serving OpenCode's
# config-declared provider packages (the generated example
# provider is the scoped package ai-sdk/openai-compatible).
# .cloud.google.com: GCP documentation reads, plus the GCE guest
# repo (packages.cloud.google.com) the RHEL image's dnf refreshes
# through the proxy.
# curl.se: upstream tarballs named by curl.spec's Source0 (and
# spectool -g generally); sources.stream.centos.org: the CentOS
# Stream dist-git lookaside serving the same role. .quay.io: the
# public registry carrying the CentOS bootc base images (the
# boot-tier testing loop's FROM); it also covers cdn01.quay.io,
# the blob CDN that registry.access.redhat.com and
# registry.redhat.io 302 image-layer GETs to (a past run's
# finding: the registry hostname being allowlisted is not
# enough when the blob fetch redirects off-host). The CDN rides
# the broader entry rather than a listing of its own, and
# cdn.redhat.com: the public RHEL update CDN (RHUI covers the
# GCE RHEL image; this entry covers registered hosts)
# the same way: squid rejects a dstdomain list where one entry
# is a subdomain of another (the round-4 FATAL — see
# validate_dstdomain_allowlist), so a redundant specific is not
# noise, it is a crash loop.
# registry.redhat.io: the RHEL container registry (RHEL content,
# allowlisted by default per the design doc; pulls authenticate
# with the per-run containers auth.json the dispatch forwards,
# never a credential the proxy holds).
# .gitlab.com: the reachable forge (git smart-HTTP reads; kept for
# the future credential-injecting proxy, see the forge block below).
# compute.googleapis.com: the vm-launcher's API path (issue #7
# phase 1) — instances insert/get/list/delete, getSerialPortOutput,
# disks. Its ADC token comes from the GCE metadata server
# (169.254.169.254, never proxied), but its gcloud/HTTP clients
# honor the dev VM's global https_proxy, so the calls ride this
# proxy. Deliberately destination-scoped to the one hostname: NOT
# .googleapis.com broadly, and NOT a no_proxy entry (that would
# send the traffic PGA-direct via dnsmasq's pinned VIP, silently
# bypassing this L7 policy for every client on the VM). Honest
# boundary: for a COMPROMISED dev VM the egress path is not the
# fence — the launcher's authority is bounded by IAM (the
# eight-permission custom role, subnet-only grant), and a
# malicious process can reach Google APIs via Private Google
# Access regardless; this entry makes the LEGITIMATE tooling
# path work under the appliance's audit.
acl allowed_sites dstdomain .rhui.googlecloud.com registry.redhat.io .example.com cdn.redhat.com .gitlab.com .opencode.ai .github.com .raw.githubusercontent.com .objects.githubusercontent.com .release-assets.githubusercontent.com .registry.npmjs.org .cloud.google.com .curl.se .sources.stream.centos.org .quay.io compute.googleapis.com .crates.io .pypi.org .pythonhosted.org .golang.org .rubygems.org repo.maven.apache.org
acl allowed_methods method GET HEAD CONNECT
acl safe_ports port 80 443
acl ssl_ports port 443
# Note: IP-literal destinations cannot match the dstdomain allowlist
# below, so they are denied structurally; a dst 0.0.0.0/0 "IP literal"
# ACL would wrongly match every resolved name.
# Private, loopback, and link-local destinations: refuse, even if an
# allowed name somehow resolves there (SSRF guard).
acl private_dst dst 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 127.0.0.0/8

# Manager/cache_object interface: always denied.
http_access deny manager
# Only approved destination ports.
http_access deny !safe_ports
# CONNECT only to TLS ports.
http_access deny CONNECT !ssl_ports
# No private/loopback/link-local destinations.
http_access deny private_dst

http_port 3128

# The single allow rule: allowlisted sites, allowlisted methods.
http_access allow allowed_sites allowed_methods
http_access deny all

# Information minimization (build-supported in squid 5.5).
via off
forwarded_for delete
"#;

    const AGENTGATEWAY_YAML: &str = r#"# agentgateway configuration for the egress appliance.
# Frontend: OpenAI-compatible /v1/chat/completions on :4000 (dev VM
# points OpenCode here). Backend: Example, credential injected from the
# appliance-held INFERENCE_KEY env var. Incoming model names example/* map
# to the explicit upstream model; the prefix is stripped.
# yaml-language-server: $schema=https://agentgateway.dev/schema/config
llm:
  models:
  # gpt-6.2-sol refuses function tools on /v1/chat/completions
  # (the inference gateway injects reasoning_effort; none of the admitted values
  # pair with tools there). The native `openai` provider kind speaks
  # the Responses API upstream, and the gateway translates the seat's
  # Completions for it — the conversion the custom provider kind does
  # not support. Verified end to end on a live dispatch: 3 s in,
  # "unsupported conversion: from Completions to provider custom
  # (supported: [OpenAIResponses])".
  - name: "example/sol"
    provider: openai
    params:
      apiKey: "$INFERENCE_KEY"
      model: "gpt-6.2-sol"
      baseUrl: "https://inference.example.com/v1"
  - name: "example/*"
    provider:
      custom:
        formats:
          # Example speaks Chat Completions.
          - type: completions
    params:
      apiKey: "$INFERENCE_KEY"
      model: "zai-org/glm-5-3"
      baseUrl: "https://inference.example.com/v1"
"#;

    #[test]
    fn trusted_resolv_conf_matches_script() {
        assert_eq!(
            trusted_resolv_conf(),
            "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"
        );
    }

    #[test]
    fn dnsmasq_conf_matches_script_fixture() {
        assert_eq!(dnsmasq_conf("10.200.1.10"), DNSMASQ);
        // The appliance IP lands in both the address record and the
        // listen-address/bind-dynamic comments.
        let other = dnsmasq_conf("10.9.9.9");
        assert!(other.contains("address=/lrd-appliance/10.9.9.9\n"));
        assert!(other.contains("listen-address=10.9.9.9\n"));
        assert!(!other.contains("10.200.1.10"));
    }

    #[test]
    fn squid_conf_matches_script_fixture() {
        assert_eq!(squid_conf(None, &[]), SQUID);
        assert!(SQUID.ends_with("via off\nforwarded_for delete\n"));
        // An empty additions list is the floor alone: the
        // pre-projection bytes exactly (no additions comment, no
        // trailing space on the ACL line) — the tf-default path.
        assert!(!squid_conf(None, &[]).contains("Spec-sourced"));
    }

    /// One realistic spec-additions set for the render and acceptance
    /// tests: the Rust toolchain hosts the original !58 hardcoded
    /// into the floor (now the canonical example of a spec-sourced
    /// need — dnf cargo made them unnecessary in the LIVE specs, so
    /// they live on as the test-case spec set). The crates.io pair
    /// moved into the compiled floor with the 2026-12-15 packages
    /// addition; the merged-set invariant refuses floor-subsumed
    /// additions, so this fixture uses two hosts that are not in
    /// the floor (fixture-only, never resolved).
    const TEST_SPEC_SITES: [&str; 4] = [
        "sh.rustup.rs",
        "static.rust-lang.org",
        "example.org",
        "example.net",
    ];

    fn owned_sites(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn squid_conf_renders_spec_additions_after_the_floor() {
        // The with-additions render is the floor render with exactly
        // TWO edits, both byte-pinned here: a provenance comment
        // inserted immediately before the ACL line, and the ACL line
        // extended by the spec entries. Everything else is
        // byte-identical, so the SQUID fixture keeps covering the
        // whole floor render and this test covers only the delta.
        let base = squid_conf(None, &[]);
        let sites = owned_sites(&TEST_SPEC_SITES);
        let with = squid_conf(None, &sites);
        let acl = "acl allowed_sites dstdomain ";
        let base_at = base
            .find(acl)
            .unwrap_or_else(|| panic!("floor render has the ACL line"));
        let with_at = with
            .find(acl)
            .unwrap_or_else(|| panic!("additions render has the ACL line"));
        // Same fixed comment block, then the inserted comment.
        assert!(with.starts_with(&base[..base_at]));
        let comment = concat!(
            "# Spec-sourced additions (the environment spec's egress.allowlist,\n",
            "# projected through tfvars and instance metadata): merged with the\n",
            "# compiled floor above and invariant-checked as ONE set before this\n",
            "# file was written. The why for each entry lives in the spec that\n",
            "# named it, not here: sh.rustup.rs, static.rust-lang.org, example.org, example.net\n",
        );
        assert_eq!(&with[base_at..with_at], comment);
        // The ACL line: floor entries then spec entries, one line,
        // single spaces, no trailing space.
        let base_acl_end = base[base_at..]
            .find('\n')
            .unwrap_or_else(|| panic!("floor ACL line terminates"))
            + base_at;
        let with_acl_end = with[with_at..]
            .find('\n')
            .unwrap_or_else(|| panic!("additions ACL line terminates"))
            + with_at;
        assert_eq!(
            &with[with_at..with_acl_end],
            format!(
                "{acl}{} {}",
                ALLOWED_SITES.join(" "),
                TEST_SPEC_SITES.join(" ")
            )
        );
        // The floor-only ACL line stays exactly the const.
        assert_eq!(
            &base[base_at..base_acl_end],
            format!("{acl}{}", ALLOWED_SITES.join(" "))
        );
        // And everything after the ACL line is unchanged.
        assert_eq!(&with[with_acl_end..], &base[base_acl_end..]);
    }

    #[test]
    fn squid_conf_with_forge_token_documents_disabled_injection() {
        let conf = squid_conf(Some("glpat-tok"), &[]);
        // The disabled-injection note is present, explaining WHY.
        assert!(conf.contains("Forge-read credential injection: DISABLED"));
        assert!(conf.contains("TLS-terminating forge proxy"));
        // And critically: NO injection directives and NO token —
        // plain HTTP would send the bearer in the clear (see the
        // note); injection waits for TLS termination.
        assert!(!conf.contains("request_header_add"));
        assert!(!conf.contains("request_header_access"));
        assert!(!conf.contains("glpat-tok"));
        // Same base policy otherwise.
        assert!(conf.contains("http_access deny all\n"));
        assert!(conf.ends_with("via off\nforwarded_for delete\n"));
        // And the no-token config carries none of it.
        assert!(!squid_conf(None, &[]).contains("DISABLED"));
        assert!(!squid_conf(None, &[]).contains("request_header_add"));
    }

    #[test]
    fn squid_allowlist_has_no_subdomain_overlaps() {
        // Round 4's regression, data-driven: squid 6 treats a
        // dstdomain list where one entry is a subdomain of another as
        // FATAL at parse — commit 9b8b7d8 (10d5f7c0) added .quay.io
        // next to cdn01.quay.io, the services container crash-looped
        // (~1,640 restarts), and nothing caught it because the unit
        // tests pin byte-fidelity to a fixture that carried the broken
        // pair. The invariant is enforced at GENERATION (run_with
        // validates this same const before writing squid.conf); this
        // test pins it against the data itself, independent of the
        // fixture, so a future entry re-introduces the overlap HERE
        // and at the write, not 30 minutes into a dispatched run.
        let verdict = validate_dstdomain_allowlist(&ALLOWED_SITES);
        assert!(
            verdict.is_ok(),
            "the squid allowlist violates the subdomain invariant (squid treats \
             this as FATAL at parse; see validate_dstdomain_allowlist): {verdict:?}"
        );
    }

    #[test]
    fn merged_allowed_sites_merges_and_refuses_overlaps() {
        // The merge is strictly additive, floor first: the merged
        // list is exactly the floor entries followed by the spec
        // entries, in order (squid evaluates a dstdomain ACL as a
        // set, but the byte-stable order keeps tf plans and fixtures
        // deterministic). The floor invariant itself is pinned by
        // squid_allowlist_has_no_subdomain_overlaps above.
        let merged = merged_allowed_sites(&owned_sites(&TEST_SPEC_SITES)).unwrap();
        assert_eq!(
            merged,
            ALLOWED_SITES
                .iter()
                .map(|s| (*s).to_string())
                .chain(TEST_SPEC_SITES.iter().map(|s| (*s).to_string()))
                .collect::<Vec<_>>()
        );
        // An empty additions list is the floor alone.
        assert_eq!(merged_allowed_sites(&[]).unwrap(), ALLOWED_SITES.to_vec());

        // Every overlap shape against the FLOOR is refused: an exact
        // duplicate (modulo the leading dot), a subdomain of a floor
        // entry, and a PARENT of a floor entry (which would make the
        // floor entry the redundant specific — the same FATAL).
        for bad in [
            "cdn.redhat.com",      // exact floor duplicate
            ".cdn.redhat.com",     // same domain modulo the dot
            "rpms.cdn.redhat.com", // subdomain of cdn.redhat.com
            "cdn01.quay.io",       // subdomain of .quay.io
            "googlecloud.com",     // parent of .rhui.googlecloud.com
            "sh.rustup.rs",        // duplicate within the additions
        ] {
            let err = merged_allowed_sites(&owned_sites(&["sh.rustup.rs", bad])).unwrap_err();
            assert!(
                err.contains("merge with the compiled floor"),
                "{bad}: {err}"
            );
        }

        // Overlaps BETWEEN two additions are refused the same way
        // (the invariant is about the merged set, not just the
        // floor's boundary).
        let err = merged_allowed_sites(&owned_sites(&["a.example.org", ".sub.a.example.org"]))
            .unwrap_err();
        assert!(err.contains("is a subdomain of"), "{err}");

        // Grammar: anything that is not a hostname must be refused
        // here too — the generation-time gate is the last one before
        // the value lands in a squid.conf ACL line.
        for bad in ["", "* example", "*.example.com", "example.com:443", "a..b"] {
            assert!(
                merged_allowed_sites(&owned_sites(&[bad])).is_err(),
                "{bad:?} must be refused"
            );
        }

        // Near-misses that must NOT trip: a suffix without the dot
        // boundary is a different domain, not a subdomain.
        assert!(merged_allowed_sites(&owned_sites(&["notquay.io", "example.org"])).is_ok());
    }

    #[test]
    fn dstdomain_entry_grammar_admits_only_hostnames() {
        // Good: exact hostnames, the leading-dot wildcard, numeric
        // labels, hyphens interior, a single label.
        for good in [
            "example.com",
            ".example.com",
            "sh.rustup.rs",
            "static.rust-lang.org",
            "a.b.c.example.org",
            "localhost",
            "123.example.com",
            "a-b.example.com",
            &format!("{}.example.com", "a".repeat(63)),
        ] {
            assert!(is_valid_dstdomain_entry(good), "{good:?} must pass");
        }
        // Bad: every way a string can fail to be a dstdomain entry.
        for bad in [
            "",
            ".",
            "..example.com",
            "example.com..",
            "a..b",
            ".example.com.",
            "*.example.com",
            "example.com:443",
            "https://example.com",
            "example.com/path",
            "example.com?q=1",
            "user@example.com",
            "EXAMPLE.COM",
            "Éxample.com",
            "-lead.example.com",
            "trail-.example.com",
            "a b.example.com",
            "a\nb.example.com",
            &format!("{}.example.com", "a".repeat(64)),
            &format!("{}.com", "a".repeat(250)),
        ] {
            assert!(!is_valid_dstdomain_entry(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn dstdomain_validator_rejects_overlaps_in_every_shape() {
        // The broken pairs, from the round-4 incident: these are the
        // shapes squid 6.10 warns vs FATALs on — the demonstration
        // that the invariant test above FAILS on a list carrying a
        // redundant specific.
        let cdn_pair_err =
            validate_dstdomain_allowlist(&[".example.com", "cdn01.quay.io", ".quay.io"])
                .unwrap_err();
        assert!(
            cdn_pair_err.contains("'cdn01.quay.io' is a subdomain of '.quay.io'"),
            "{cdn_pair_err}"
        );
        // The historical broken pair: rpms.cdn.redhat.com under
        // cdn.redhat.com only WARNED in squid 6.10 (parent listed before
        // subdomain), but the invariant is order-independent — the
        // warning is one list reordering away from the same FATAL.
        let cdn_child_err =
            validate_dstdomain_allowlist(&["cdn.redhat.com", "rpms.cdn.redhat.com"]).unwrap_err();
        assert!(
            cdn_child_err.contains("'rpms.cdn.redhat.com' is a subdomain of 'cdn.redhat.com'"),
            "{cdn_child_err}"
        );
        // The same pair REVERSED must fail identically (the FATAL vs
        // warning split in squid is an ordering artifact; the
        // invariant must not be).
        let reversed_err =
            validate_dstdomain_allowlist(&["rpms.cdn.redhat.com", "cdn.redhat.com"]).unwrap_err();
        assert!(reversed_err.contains("is a subdomain of"), "{reversed_err}");
        // The leading-dot normalization: quay.io and .quay.io are the
        // same domain to squid.
        let dot_err = validate_dstdomain_allowlist(&["quay.io", ".quay.io"]).unwrap_err();
        assert!(dot_err.contains("same domain"), "{dot_err}");
        // Non-overlapping lists pass, including near-misses that must
        // NOT trip the suffix check (a suffix without the dot
        // boundary is a different domain, not a subdomain).
        assert!(validate_dstdomain_allowlist(&ALLOWED_SITES).is_ok());
        assert!(validate_dstdomain_allowlist(&["notquay.io", ".quay.io"]).is_ok());
        assert!(validate_dstdomain_allowlist(&["a.example.com", "b.example.com"]).is_ok());
        assert!(validate_dstdomain_allowlist(&[]).is_ok());
    }

    #[test]
    fn squid_allowlist_renders_every_entry_and_only_the_const() {
        // The renderer and the validated data are the same thing:
        // every floor entry and every spec entry appears in the
        // rendered ACL line, and the ACL line carries no entries
        // beyond them (a hand-edited line drifting from
        // ALLOWED_SITES + the spec additions would silently bypass
        // the generation-time check). Both the floor-only and the
        // with-additions renders are pinned.
        for (conf, expected) in [
            (squid_conf(None, &[]), ALLOWED_SITES.to_vec()),
            (
                squid_conf(None, &owned_sites(&TEST_SPEC_SITES)),
                ALLOWED_SITES
                    .iter()
                    .chain(TEST_SPEC_SITES.iter())
                    .copied()
                    .collect(),
            ),
        ] {
            let acl = conf
                .lines()
                .find(|l| l.starts_with("acl allowed_sites"))
                .unwrap();
            let entries: Vec<&str> = acl
                .split_whitespace()
                .skip_while(|t| *t != "dstdomain")
                .skip(1)
                .collect();
            assert_eq!(entries, expected, "{acl}");
        }
    }

    #[test]
    fn squid_allowlist_admits_the_vm_launcher_api_path_alone() {
        // Issue #7 phase 1: the vm-launcher's gcloud/HTTP clients honor
        // the dev VM's global https_proxy, so its compute API calls
        // (instances insert/get/list/delete, getSerialPortOutput, disks)
        // die at the squid allowlist unless the hostname is admitted —
        // the ADC token needs nothing here (metadata server, never
        // proxied). The SCOPE is the invariant, in both directions:
        // the exact hostname must be present, and the broad forms must
        // not (a `.googleapis.com` dstdomain would fold every Google
        // API into the allowlist; a no_proxy entry would bypass the L7
        // policy entirely via the PGA VIP — see the ACL comment).
        // The token checks below cover EVERY `acl allowed_sites` line:
        // squid ORs multiple ACL definitions sharing a name, and
        // splitting a long dstdomain list across lines is the standard
        // squid idiom, so a broad entry on a second line would be
        // honored by squid while a first-line-only check sailed past.
        // The positive check is any()-over-lines and the negative
        // check per-line — squid's own semantics for a split — and
        // the count assertion pins the single-line shape the byte
        // fixture above relies on, so splitting the list must be a
        // deliberate act that re-examines this test.
        let conf = squid_conf(None, &[]);
        let acl_lines: Vec<&str> = conf
            .lines()
            .filter(|l| l.starts_with("acl allowed_sites"))
            .collect();
        assert!(
            acl_lines.len() == 1,
            "expected exactly one `acl allowed_sites` line (the byte fixture's shape), found {}: {acl_lines:?}",
            acl_lines.len()
        );
        assert!(
            acl_lines.iter().any(|acl| acl
                .split_whitespace()
                .any(|t| t == "compute.googleapis.com")),
            "the squid allowlist no longer admits compute.googleapis.com (the vm-launcher's API path would die at the proxy): {acl_lines:?}"
        );
        for acl in &acl_lines {
            for broad in [".googleapis.com", "googleapis.com"] {
                assert!(
                    !acl.split_whitespace().any(|t| t == broad),
                    "the squid allowlist admits the broad {broad} form (keep the vm-launcher path scoped to compute.googleapis.com): {acl}"
                );
            }
        }
    }

    #[test]
    fn the_tf_egress_allowlist_validation_matches_the_rust_grammar() {
        // The tf validation must mirror is_valid_dstdomain_entry
        // (plus the 253-byte cap, which the regex alone cannot
        // express) so a bad entry fails at PLAN time, not
        // mid-bootstrap — the agent_user lockstep precedent. The
        // literal is pinned (not re-implemented) so any change to
        // either side forces this test to be revisited; the Rust
        // rule itself is covered by the grammar test above.
        let tf = std::fs::read_to_string(format!(
            "{}/../../infra/ssh-poc/variables.tf",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let block = tf
            .split("variable \"")
            .find(|b| b.starts_with("egress_allowlist\""))
            .unwrap_or_else(|| panic!("egress_allowlist variable missing from variables.tf"));
        let expected_regex =
            "^[.]?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$";
        assert!(
            block.contains(&format!("regex(\"{expected_regex}\"")),
            "the tf egress_allowlist validation regex drifted from the Rust \
             is_valid_dstdomain_entry rule; keep them in lockstep: the tf block is\n{block}"
        );
        assert!(
            block.contains("length(entry) <= 253"),
            "the tf egress_allowlist validation lost the length cap: {block}"
        );
    }

    #[test]
    fn validate_forge_token_rejects_unembeddable_values() {
        validate_forge_token("glpat-abc123").unwrap();
        for bad in ["", "has space", "has\"quote", "has\\backslash", "new\nline"] {
            assert!(validate_forge_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn agentgateway_config_matches_yaml_fixture() {
        assert_eq!(agentgateway_config_yaml(), AGENTGATEWAY_YAML);
    }

    #[test]
    fn valid_services_image_accepts_both_pinned_repos() {
        // Digest form (what CI pins) and sha-tag form (the bootstrap
        // convenience) — ADR-0006: CI pins lrd-bootstrap; lrd-staging
        // remains accepted during the transition (the tf side mirrors
        // exactly this).
        for repo in [
            APPLIANCE_SERVICES_REPO_BOOTSTRAP,
            APPLIANCE_SERVICES_REPO_STAGING,
        ] {
            assert!(valid_services_image(&format!(
                "{repo}@sha256:{}",
                "a".repeat(64)
            )));
            assert!(valid_services_image(&format!("{repo}:{}", "a".repeat(7))));
            assert!(valid_services_image(&format!("{repo}:{}", "f".repeat(40))));
        }
        // The placeholder default is validly shaped (it fails at the
        // PULL, loudly, not at parse).
        assert!(valid_services_image(APPLIANCE_SERVICES_IMAGE));
        // Wrong repo, bare tag, digest of wrong length, non-hex.
        assert!(!valid_services_image(
            "ghcr.io/agentgateway/agentgateway@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        // A bare reference with no tag/digest is refused, whatever the
        // repo.
        assert!(!valid_services_image(
            "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance"
        ));
        assert!(!valid_services_image(
            "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance"
        ));
        // A digest of the wrong length / a tag that is too short or
        // non-hex is refused for either repo.
        for repo in [
            APPLIANCE_SERVICES_REPO_BOOTSTRAP,
            APPLIANCE_SERVICES_REPO_STAGING,
        ] {
            assert!(!valid_services_image(&format!(
                "{repo}@sha256:{}",
                "a".repeat(63)
            )));
            assert!(!valid_services_image(&format!("{repo}:{}", "a".repeat(6))));
            assert!(!valid_services_image(&format!("{repo}:zzzzzzz")));
        }
    }

    #[test]
    fn firewall_argv_and_ports_match_script() {
        assert_eq!(FIREWALL_PORTS, ["3128/tcp", "53/tcp", "53/udp", "4000/tcp"]);
        assert_eq!(
            firewall_argv(Path::new("/host"), "3128/tcp"),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "firewall-offline-cmd".to_string(),
                "--add-port=3128/tcp".to_string()
            ]
        );
    }

    #[test]
    fn chattr_argv_uses_the_host_chattr_and_host_relative_path() {
        // Regression for the from-scratch bootstrap failure: chattr is
        // e2fsprogs (absent from the ubi-minimal runtime image), so it
        // must ride the chroot boundary, and the path argument must be
        // host-relative /etc/resolv.conf — NOT <host-root>/etc/...,
        // which inside the chroot would resolve to
        // <host-root>/<host-root>/etc/...
        for flag in ["-i", "+i"] {
            assert_eq!(
                chattr_argv(Path::new("/host"), flag),
                [
                    "chroot".to_string(),
                    "/host".to_string(),
                    "chattr".to_string(),
                    flag.to_string(),
                    "/etc/resolv.conf".to_string(),
                ]
            );
        }
    }

    #[test]
    fn nsenter_systemctl_argv_targets_the_host_systemd() {
        // Runtime operations enter host PID 1's mount namespace (the
        // container runs with --pid=host): a chroot is not enough,
        // since it does not change the mount namespace and so cannot
        // reach the host systemd's bus under /run. Entering the mount
        // namespace alone does NOT switch the process root either —
        // -r and -w make /usr/bin/systemctl resolve against the HOST
        // filesystem instead of the container's, and -- guards the
        // command against being read as an nsenter flag.
        assert_eq!(
            nsenter_systemctl_argv(&["restart", "firewalld"]),
            [
                "nsenter".to_string(),
                "-t".to_string(),
                "1".to_string(),
                "-m".to_string(),
                "-r".to_string(),
                "-w".to_string(),
                "--".to_string(),
                "/usr/bin/systemctl".to_string(),
                "restart".to_string(),
                "firewalld".to_string(),
            ]
        );
    }

    #[test]
    fn podman_run_argv_binds_the_generated_configs_into_the_services_container() {
        let argv = podman_run_argv(APPLIANCE_SERVICES_IMAGE);
        assert_eq!(
            &argv[..7],
            &[
                "nsenter".to_string(),
                "-t".to_string(),
                "1".to_string(),
                "-m".to_string(),
                "-r".to_string(),
                "-w".to_string(),
                "--".to_string(),
            ]
        );
        assert_eq!(argv[7], "podman");
        assert!(argv.contains(&"--restart=always".to_string()));
        // The crash-log mirror onto the serial console (round 4):
        // conmon writes the container's streams to the HOST's
        // /dev/console, the one location a WIF-credential teardown
        // can fetch (get-serial-port-output). Pinned here so the
        // observability fix cannot silently regress to the dying
        // podman log.
        assert!(argv.contains(&"--log-driver".to_string()));
        assert!(argv.contains(&"k8s-file".to_string()));
        assert!(argv.contains(&"--log-opt".to_string()));
        assert!(argv.contains(&"path=/dev/console".to_string()));
        // Deliberately NOT privileged: no service needs it, and
        // agentgateway ran unprivileged before this container
        // existed — the posture must not widen.
        assert!(!argv.contains(&"--privileged".to_string()));
        assert!(argv.contains(&"--net=host".to_string()));
        // Host-absolute paths: with -r the root becomes the host root,
        // so the host's podman sees the host's /etc and /run. Every
        // SECURITY-CRITICAL config is bind-mounted read-only from where
        // this bootstrap wrote it — the container carries only the
        // packages.
        assert!(argv.contains(&"/etc/dnsmasq.conf:/etc/dnsmasq.conf:ro,z".to_string()));
        assert!(argv.contains(&"/etc/squid/squid.conf:/etc/squid/squid.conf:ro,z".to_string()));
        assert!(argv.contains(&"/etc/agentgateway:/config:ro,z".to_string()));
        assert!(argv.contains(&"--env-file".to_string()));
        assert!(argv.contains(&"/run/lrd-agentgateway.env".to_string()));
        // Digest pin, not a mutable tag, and it is the LAST argument.
        assert_eq!(argv.last(), Some(&APPLIANCE_SERVICES_IMAGE.to_string()));
        assert!(argv.last().unwrap().contains("@sha256:"));
    }

    #[test]
    fn podman_pull_argv_is_explicit_and_targets_the_host_runtime() {
        // An explicit pull (not run's auto-pull) so a missing pinned
        // digest fails at a step whose error names the recovery.
        assert_eq!(
            podman_pull_argv("us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            [
                "nsenter".to_string(),
                "-t".to_string(),
                "1".to_string(),
                "-m".to_string(),
                "-r".to_string(),
                "-w".to_string(),
                "--".to_string(),
                "podman".to_string(),
                "pull".to_string(),
                "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            ]
        );
    }

    #[test]
    fn podman_rm_argv_targets_the_host_runtime() {
        // Same nsenter host-runtime boundary as the run: the HOST's
        // podman owns the rm, not the bootstrap container.
        assert_eq!(
            podman_rm_argv(),
            [
                "nsenter".to_string(),
                "-t".to_string(),
                "1".to_string(),
                "-m".to_string(),
                "-r".to_string(),
                "-w".to_string(),
                "--".to_string(),
                "podman".to_string(),
                "rm".to_string(),
                "-f".to_string(),
                SERVICES_CONTAINER_NAME.to_string(),
            ]
        );
    }

    #[test]
    fn extract_access_token_requires_nonempty_field() {
        let ok: serde_json::Value = serde_json::from_str(r#"{"access_token":"tok"}"#).unwrap();
        assert_eq!(extract_access_token(&ok).unwrap(), "tok");
        for bad in [r"{}", r#"{"access_token":""}"#, r#"{"access_token":5}"#] {
            let json: serde_json::Value = serde_json::from_str(bad).unwrap();
            assert!(extract_access_token(&json).is_err());
        }
    }

    #[test]
    fn extract_secret_base64_requires_payload_data() {
        let ok: serde_json::Value =
            serde_json::from_str(r#"{"payload":{"data":"c2VjcmV0"}}"#).unwrap();
        assert_eq!(extract_secret_base64(&ok).unwrap(), "c2VjcmV0");
        for bad in [r"{}", r#"{"payload":{}}"#, r#"{"payload":{"data":""}}"#] {
            let json: serde_json::Value = serde_json::from_str(bad).unwrap();
            assert!(extract_secret_base64(&json).is_err());
        }
    }

    #[test]
    fn decode_secret_base64_round_trips() {
        assert_eq!(decode_secret_base64("dGVzdC1rZXk=").unwrap(), b"test-key");
        assert!(decode_secret_base64("not base64!").is_err());
    }

    #[test]
    fn agentgateway_env_file_format() {
        assert_eq!(agentgateway_env_file("k"), "INFERENCE_KEY=k\n");
    }

    /// A fake `HttpGet` serving the secret hops, checking the headers.
    /// `forge_*` controls the `lrd-forge-read-token` hop: `None`
    /// simulates the secret being absent (404).
    struct FakeHttp {
        token: String,
        secret_b64: String,
        forge_secret_b64: Option<String>,
    }

    impl super::super::HttpGet for FakeHttp {
        fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, String> {
            match url {
                METADATA_TOKEN_URL => {
                    assert!(headers.contains(&("Metadata-Flavor", "Google")));
                    Ok(format!(r#"{{"access_token":"{}"}}"#, self.token))
                }
                SECRET_URL => {
                    assert!(
                        headers.iter().any(|(k, v)| *k == "Authorization"
                            && *v == format!("Bearer {}", self.token))
                    );
                    Ok(format!(r#"{{"payload":{{"data":"{}"}}}}"#, self.secret_b64))
                }
                FORGE_TOKEN_SECRET_URL => match &self.forge_secret_b64 {
                    Some(b64) => {
                        assert!(headers.iter().any(|(k, v)| *k == "Authorization"
                            && *v == format!("Bearer {}", self.token)));
                        Ok(format!(r#"{{"payload":{{"data":"{b64}"}}}}"#))
                    }
                    None => Err(format!(
                        "GET {url} failed: https://secretmanager.googleapis.com/...: status code 404 Not Found"
                    )),
                },
                other => Err(format!("unexpected url {other}")),
            }
        }
    }

    #[test]
    fn fetch_inference_key_end_to_end_with_fake_http() {
        let http = FakeHttp {
            token: "tok".to_string(),
            secret_b64: "dGVzdC1rZXk=".to_string(),
            forge_secret_b64: None,
        };
        assert_eq!(fetch_inference_key(&http).unwrap(), b"test-key");
    }

    #[test]
    fn fetch_forge_token_present_absent_and_failing() {
        // Other failures (here: metadata token unreachable) are real
        // errors and must not be swallowed as "absent".
        struct Failing;
        impl super::super::HttpGet for Failing {
            fn get(&self, url: &str, _headers: &[(&str, &str)]) -> Result<String, String> {
                let _ = url;
                Err("unreachable".to_string())
            }
        }
        let err = fetch_forge_token(&Failing).unwrap_err();
        assert!(err.contains("failed to get metadata token"));

        // Present: the decoded token.
        let http = FakeHttp {
            token: "tok".to_string(),
            secret_b64: "dGVzdC1rZXk=".to_string(),
            forge_secret_b64: Some("Z2xwYXQtdG9r".to_string()),
        };
        assert_eq!(
            fetch_forge_token(&http).unwrap(),
            Some(b"glpat-tok".to_vec())
        );

        // Absent (404): None, not an error — the environment runs
        // without forge credential injection.
        let http = FakeHttp {
            token: "tok".to_string(),
            secret_b64: "dGVzdC1rZXk=".to_string(),
            forge_secret_b64: None,
        };
        assert_eq!(fetch_forge_token(&http).unwrap(), None);
    }

    #[test]
    fn fetch_inference_key_surfaces_hop_failures() {
        struct Failing;
        impl super::super::HttpGet for Failing {
            fn get(&self, url: &str, _headers: &[(&str, &str)]) -> Result<String, String> {
                let _ = url;
                Err("unreachable".to_string())
            }
        }
        let err = fetch_inference_key(&Failing).unwrap_err();
        assert!(err.contains("failed to get metadata token"));
    }
}
