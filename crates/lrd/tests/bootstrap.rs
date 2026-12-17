//! Pure integration tests for `lrd bootstrap`: the argv DATA every
//! host-mutating subprocess is constructed from, and argument
//! parsing. No process is ever executed here — per the bootstrap
//! module's testing contract, subprocess execution is verified by
//! real from-scratch environment rebuilds, and anything unit-testable
//! must be a pure function (argv vectors, config text — the latter is
//! byte-fixture tested inside the module).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::Path;

use lrd::bootstrap::{self, appliance, dev};

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn argv_eq(actual: &[String], expected: &[&str]) {
    assert_eq!(actual, strings(expected).as_slice());
}

// --- the two host-execution boundaries ---

#[test]
fn chroot_argv_prefixes_the_host_root() {
    argv_eq(
        &bootstrap::chroot_argv(Path::new("/host"), &["dnf", "-y", "install", "git"]),
        &["chroot", "/host", "dnf", "-y", "install", "git"],
    );
    // Paths inside the payload are host-absolute, never re-prefixed:
    // the chroot's root IS the host root.
    argv_eq(
        &bootstrap::chroot_argv(Path::new("/host"), &["chattr", "+i", "/etc/resolv.conf"]),
        &["chroot", "/host", "chattr", "+i", "/etc/resolv.conf"],
    );
}

#[test]
fn nsenter_argv_targets_host_pid_1_with_root_and_cwd() {
    // -m alone does not switch the process root; -r and -w make
    // absolute paths resolve host-side, and -- guards the payload
    // against flag injection.
    argv_eq(
        &bootstrap::nsenter_host_argv(&["podman", "rm", "-f", "agentgateway"]),
        &[
            "nsenter",
            "-t",
            "1",
            "-m",
            "-r",
            "-w",
            "--",
            "podman",
            "rm",
            "-f",
            "agentgateway",
        ],
    );
    argv_eq(
        &bootstrap::nsenter_systemctl_argv(&["restart", "firewalld"]),
        &[
            "nsenter",
            "-t",
            "1",
            "-m",
            "-r",
            "-w",
            "--",
            "/usr/bin/systemctl",
            "restart",
            "firewalld",
        ],
    );
}

#[test]
fn chattr_argv_rides_chroot_with_a_host_relative_path() {
    // Regression for the from-scratch bootstrap failure: chattr is
    // e2fsprogs (absent from the ubi-minimal runtime image), so it
    // must ride the chroot boundary, and the path argument must be
    // host-relative /etc/resolv.conf — NOT <host-root>/etc/..., which
    // inside the chroot would resolve to <host-root>/<host-root>/etc.
    for flag in ["-i", "+i"] {
        argv_eq(
            &bootstrap::chattr_argv(Path::new("/host"), flag),
            &["chroot", "/host", "chattr", flag, "/etc/resolv.conf"],
        );
    }
}

// --- dev: every argv the run path constructs ---

#[test]
fn dev_dnf_install_targets_the_host_via_chroot() {
    argv_eq(
        &dev::dnf_install_argv(Path::new("/host")),
        &["chroot", "/host", "dnf", "-y", "install", "git", "podman"],
    );
}

#[test]
fn dev_installer_fetch_is_the_one_container_local_pair() {
    argv_eq(
        &dev::opencode_curl_argv(),
        &["curl", "-fsSL", dev::OPENCODE_INSTALL_URL],
    );
}

// --- appliance: every argv the run path constructs ---

#[test]
fn appliance_firewall_edits_the_persistent_config_via_chroot() {
    assert_eq!(appliance::FIREWALL_PORTS.len(), 4);
    for port in appliance::FIREWALL_PORTS {
        argv_eq(
            &appliance::firewall_argv(Path::new("/host"), port),
            &[
                "chroot",
                "/host",
                "firewall-offline-cmd",
                &format!("--add-port={port}"),
            ],
        );
    }
}

#[test]
fn appliance_podman_launches_ride_the_host_runtime_boundary() {
    // The services container: squid+dnsmasq+agentgateway from the
    // digest-pinned lrd-appliance image, every config bind-mounted
    // read-only from where the bootstrap wrote it on the host, env
    // key delivery via the root-only env-file, host network so the
    // services bind the appliance's addresses exactly as the host
    // units did.
    let run = appliance::podman_run_argv(appliance::APPLIANCE_SERVICES_IMAGE);
    argv_eq(&run[..7], &["nsenter", "-t", "1", "-m", "-r", "-w", "--"]);
    argv_eq(
        &run[7..],
        &[
            "podman",
            "run",
            "-d",
            "--name",
            appliance::SERVICES_CONTAINER_NAME,
            "--restart=always",
            "--net=host",
            // The crash-log mirror onto the serial console: conmon
            // writes the container's streams to the HOST's
            // /dev/console — the one fetchable copy under WIF
            // credentials (see podman_run_argv's doc comment).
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
            appliance::APPLIANCE_SERVICES_IMAGE,
        ],
    );
    assert!(appliance::APPLIANCE_SERVICES_IMAGE.contains("@sha256:"));

    argv_eq(
        &appliance::podman_rm_argv(),
        &[
            "nsenter",
            "-t",
            "1",
            "-m",
            "-r",
            "-w",
            "--",
            "podman",
            "rm",
            "-f",
            appliance::SERVICES_CONTAINER_NAME,
        ],
    );
}

// --- daemon acceptance of the rendered configs (round 4) ---
//
// The unit tests inside the bootstrap module pin byte-fidelity to a
// fixture — and in round 4 the fixture itself carried a squid-FATAL
// dstdomain pair, so every test was green while the appliance
// crash-looped. Fidelity to a reference says nothing about the
// daemon: these tests render the REAL configs and hand them to the
// REAL squid/dnsmasq (`squid -k parse`, `dnsmasq --test`), turning
// "byte-faithful" into "accepted by the thing that has to run it".
// They SKIP (with a notice) where the daemons are not installed;
// CI's rust-lint job installs squid+dnsmasq from the UBI repos so
// the check always runs there — the bug class must not stay
// invisible until a dispatched run burns 30 minutes again.

/// A private temp directory for one rendered config, removed on
/// Drop (`tempfile::TempDir`: unpredictable name, 0700, cleaned on
/// drop; the configs under test are repo content).
struct TempConfDir {
    dir: tempfile::TempDir,
}

impl TempConfDir {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// Write `body` to `<name>` inside the dir, returning its path.
    fn write(&self, name: &str, body: &str) -> std::path::PathBuf {
        let file = self.dir.path().join(name);
        std::fs::write(&file, body).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        file
    }
}

/// Run one daemon check, `None` when the binary is not installed
/// (the caller skips with a notice). Any other spawn failure is a
/// real error: it must not silently degrade the check to a skip.
fn daemon_check(binary: &str, args: &[&str]) -> Option<std::process::Output> {
    match std::process::Command::new(binary).args(args).output() {
        Ok(out) => Some(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("failed to run {binary}: {e}"),
    }
}

/// Both captured streams of a failed daemon run, labeled, for
/// assertion messages (squid writes some parse diagnostics to stdout
/// and some to stderr).
fn both_streams(out: &std::process::Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn rendered_configs_are_accepted_by_the_real_daemons() {
    let squid_tmp = TempConfDir::new();
    let squid_conf = squid_tmp.write("squid.conf", &appliance::squid_conf(None, &[]));
    let squid_arg = squid_conf.display().to_string();
    if let Some(out) = daemon_check("squid", &["-k", "parse", "-f", squid_arg.as_str()]) {
        assert!(
            out.status.success(),
            "squid -k parse REJECTED the rendered squid.conf — the config the \
             bootstrap writes would crash-loop the appliance services container:\n{}",
            both_streams(&out)
        );
    } else {
        eprintln!(
            "SKIP: squid is not installed — the rendered-config acceptance check \
             does not run here (CI's rust-lint installs squid from UBI so it \
             always runs there)"
        );
    }

    let dnsmasq_tmp = TempConfDir::new();
    let dnsmasq_conf = dnsmasq_tmp.write("dnsmasq.conf", &appliance::dnsmasq_conf("10.200.1.10"));
    let dnsmasq_arg = dnsmasq_conf.display().to_string();
    if let Some(out) = daemon_check("dnsmasq", &["--test", "-C", dnsmasq_arg.as_str()]) {
        assert!(
            out.status.success(),
            "dnsmasq --test REJECTED the rendered dnsmasq.conf:\n{}",
            both_streams(&out)
        );
    } else {
        eprintln!(
            "SKIP: dnsmasq is not installed — the rendered-config acceptance check \
             does not run here (CI's rust-lint installs dnsmasq from UBI so it \
             always runs there)"
        );
    }
}

#[test]
fn rendered_configs_with_spec_additions_are_accepted_by_the_real_daemons() {
    // The same acceptance as above, over the config a spec with
    // egress.allowlist ADDITIONS renders: the merged floor + spec
    // set (here: the four Rust toolchain hosts the original !58
    // hardcoded — the canonical test-case spec set). The unit tests
    // pin that the additions reach the ACL line; THIS test hands the
    // merged render to the real squid so the merged-set shape is
    // accepted by the thing that has to run it, not just by the
    // invariant checker.
    let additions: Vec<String> = [
        "sh.rustup.rs",
        "static.rust-lang.org",
        // example.org/example.net are fixture stand-ins for the
        // original index/static.crates.io pair, which moved into the
        // compiled floor (2026-12-15 packages set); the merged-set
        // invariant refuses floor-subsumed additions, and squid
        // rejects overlapping dstdomain entries outright.
        "example.org",
        "example.net",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let conf = appliance::squid_conf(None, &additions);
    // The additions really are in the render under test (the
    // acceptance proves nothing if the set silently dropped).
    assert!(conf.contains("sh.rustup.rs"), "{conf}");
    let tmp = TempConfDir::new();
    let path = tmp.write("squid.conf", &conf);
    let arg = path.display().to_string();
    let Some(out) = daemon_check("squid", &["-k", "parse", "-f", arg.as_str()]) else {
        eprintln!(
            "SKIP: squid is not installed — the spec-additions acceptance check \
             does not run here (CI's rust-lint installs squid from UBI so it \
             always runs there)"
        );
        return;
    };
    assert!(
        out.status.success(),
        "squid -k parse REJECTED the rendered squid.conf with spec additions:\n{}",
        both_streams(&out)
    );
}

#[test]
fn the_acceptance_check_bites_squid_rejects_the_round4_pair() {
    // A green acceptance check proves nothing if `squid -k parse`
    // would exit 0 on anything: the negative control re-introduces
    // the historical broken pair (cdn01.quay.io ahead of .quay.io,
    // exactly as commit 9b8b7d8 shipped it) into the rendered config
    // and asserts squid REFUSES it — the same FATAL that crash-looped
    // the appliance-1 run. If this ever fails because squid stopped
    // rejecting subdomain overlaps, the invariant is still enforced
    // upstream of here (validate_dstdomain_allowlist); revisit which
    // layer should own it rather than deleting this control.
    let conf = appliance::squid_conf(None, &[]);
    let anchor = ".quay.io compute.googleapis.com";
    assert!(conf.contains(anchor), "ACL anchor moved; update this test");
    let broken = conf.replacen(anchor, "cdn01.quay.io .quay.io compute.googleapis.com", 1);
    let tmp = TempConfDir::new();
    let broken_path = tmp.write("squid.conf", &broken);
    let broken_arg = broken_path.display().to_string();
    let Some(out) = daemon_check("squid", &["-k", "parse", "-f", broken_arg.as_str()]) else {
        eprintln!(
            "SKIP: squid is not installed — the negative acceptance control does \
             not run here (CI's rust-lint installs squid from UBI so it always \
             runs there)"
        );
        return;
    };
    assert!(
        !out.status.success(),
        "squid -k parse ACCEPTED a config carrying the round-4 subdomain pair — \
         the acceptance check would not have caught the incident:\n{}",
        both_streams(&out)
    );
    let streams = both_streams(&out);
    assert!(
        streams.contains("is a subdomain of"),
        "squid rejected the broken config, but not for the expected reason (no \
         'is a subdomain of' in the output — the failure mode this control \
         pins has changed):\n{streams}"
    );
}

// --- argument parsing (pure) ---

#[test]
fn parse_defaults_and_overrides() {
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    let default = bootstrap::parse_args(&owned(&["dev"])).unwrap();
    assert_eq!(default.appliance_ip, bootstrap::DEFAULT_APPLIANCE_IP);
    assert_eq!(default.host_root, Path::new(bootstrap::DEFAULT_HOST_ROOT));
    let overridden = bootstrap::parse_args(&owned(&[
        "appliance",
        "--appliance-ip",
        "10.0.0.9",
        "--host-root",
        "/tmp/h",
    ]))
    .unwrap();
    assert_eq!(overridden.appliance_ip, "10.0.0.9");
    assert_eq!(overridden.host_root, Path::new("/tmp/h"));
}

#[test]
fn parse_rejects_bad_input() {
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(
        bootstrap::parse_args(&[]).unwrap_err(),
        bootstrap::BootstrapParseError::MissingMode
    );
    assert_eq!(
        bootstrap::parse_args(&owned(&["staging"])).unwrap_err(),
        bootstrap::BootstrapParseError::UnknownMode("staging".to_string())
    );
    // The appliance IP is embedded into config files: a non-IPv4
    // literal must never reach them.
    assert_eq!(
        bootstrap::parse_args(&owned(&["dev", "--appliance-ip", "evil; rm -rf /"])).unwrap_err(),
        bootstrap::BootstrapParseError::InvalidApplianceIp("evil; rm -rf /".to_string())
    );
    assert_eq!(
        bootstrap::parse_args(&owned(&["dev", "--bogus"])).unwrap_err(),
        bootstrap::BootstrapParseError::UnknownArgument("--bogus".to_string())
    );
}
