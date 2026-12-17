//! The `bootstrap` subcommands: idempotent host configuration for
//! the dev VM, the egress appliance and the runner control VM,
//! ported from the (now-retired)
//! `infra/ssh-poc/{dev,appliance}-init.sh` shell scripts into
//! compiled, tested Rust — the design doc's "The container is the
//! bootstrap" implementation contract. The GCE startup shims keep
//! only the unavoidable shell: wait for the proxy (dev only),
//! `dnf install podman`, and the privileged container launch
//! itself.
//!
//! Each subcommand runs INSIDE a privileged container with the host
//! root mounted at `/host`: every file write lands under `--host-root`
//! (default `/host`). Subprocesses (`chattr`, `chroot`, `nsenter`,
//! `dnf`, `curl`, `bash`, `systemctl`, `firewall-offline-cmd`,
//! `podman`) are resolved via the ambient `PATH`.
//!
//! # Testing contract
//!
//! Subprocess EXECUTION is verified by real from-scratch environment
//! rebuilds (`tofu apply` plus a fresh bootstrap), not by local tests:
//! there are no fake-command runners here. An earlier argv-logging
//! fake-runner layer produced false confidence — tests were green
//! locally while CI (real Linux) executed real `dnf`, because the
//! fake `chroot` exec'd its payload with `/usr/bin` ahead of the fake
//! dir on `PATH`. Anything that needs a unit test must therefore be a
//! PURE function: argv construction is data ([`chroot_argv`],
//! [`nsenter_host_argv`], `dnf_install_argv`, ...) and is unit-tested
//! as exact vectors; config text generation is byte-fixture tested.
//! The runner ([`run_command`]) stays one small, branch-free function
//! with no injectable parameters — its correctness is the rebuild's
//! job.
//!
//! # Host execution boundary
//!
//! The container is trusted host provisioning, not a sandbox:
//! `--privileged` is the AUTHORIZATION to touch the host, not
//! isolation. Anything that must execute against the HOST goes through
//! one of two boundaries, chosen by what the command touches:
//!
//! * **Filesystem-only host operations** — package installs (`dnf`),
//!   `systemctl enable`, `firewall-offline-cmd` and the resolv.conf
//!   `chattr` pin — are constructed as `chroot <host-root> <cmd...>`
//!   argv (see [`chroot_argv`]) and run through [`run_command`]. `chroot` is coreutils (present in the
//!   ubi-minimal runtime image at `/usr/sbin/chroot`) and pivots the
//!   process into the host filesystem, so the HOST's `dnf`/`chattr`
//!   act on host state. Arguments are host-relative paths (`/etc/...`,
//!   not `<host-root>/etc/...`): the chroot's root IS the host root.
//! * **Host RUNTIME operations** — anything that must run as the
//!   host's own daemon-supervised process tree, not merely mutate
//!   host files — go through [`nsenter_host_argv`]:
//!   `nsenter -t 1 -m -r -w -- <cmd...>`. Two categories:
//!   `systemctl restart` (must talk to the HOST's systemd bus) and
//!   the appliance services-container `podman` pull/rm/run (so the
//!   HOST's podman and systemd own container storage, supervision and
//!   the restart
//!   policy, and the container survives the bootstrap container
//!   exiting). Note the semantics carefully: entering a mount
//!   namespace (`-m`) does NOT by itself change the process's root
//!   directory — without `-r`, `/usr/bin/systemctl` still resolves
//!   against the CONTAINER's root. `-r` sets the root to the target
//!   (host PID 1's) root and `-w` the working directory, so after
//!   setns absolute paths resolve host-side; `--` guards the command
//!   against flag injection. A chroot alone is not enough for these
//!   operations either: it changes the root directory, not the mount
//!   namespace, so a chrooted `systemctl restart` cannot reach the
//!   host's systemd bus (the container has `--net=host` but its
//!   `/run` is its own). This requires the container to run with
//!   `--pid=host` (see the GCE shims) so PID 1 is the HOST's init,
//!   and `nsenter` in the runtime image (util-linux).
//!
//! Commands that are deliberately container-local — the `curl | bash`
//! `OpenCode` installer, which downloads into the container and whose
//! binary Rust then copies onto the host — run directly and are
//! commented as such where they appear.
//!
//! Structure mirrors the rest of the crate: config-text generation is
//! pure and unit-tested byte-for-byte against fixtures ported from the
//! scripts; the runners are thin and step-named — a failure exits
//! nonzero with an error naming the failed step.

pub mod appliance;
pub mod dev;
pub mod runner_host;

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// The appliance's static internal IP
/// (`google_compute_address.appliance` in appliance.tf); the default
/// for `--appliance-ip`.
pub const DEFAULT_APPLIANCE_IP: &str = "10.200.1.10";

/// Where the privileged bootstrap container mounts the host root; the
/// default for `--host-root`.
pub const DEFAULT_HOST_ROOT: &str = "/host";

/// Which host `bootstrap` configures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapMode {
    /// The dev VM: proxy env, dnf, registries, tooling, opencode.
    Dev,
    /// The egress appliance: dnsmasq, squid, firewall, key fetch,
    /// agentgateway.
    Appliance,
    /// The runner control VM: gitlab-runner + the lrd driver, tf
    /// module and job spec out of the image (see
    /// docs/research/runner-control-vm.md).
    RunnerHost,
}

impl BootstrapMode {
    /// The subcommand name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Appliance => "appliance",
            Self::RunnerHost => "runner-host",
        }
    }
}

/// Parsed arguments for the `bootstrap` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapArgs {
    /// Which host to configure.
    pub mode: BootstrapMode,
    /// The appliance's internal IP, embedded into resolver and proxy
    /// configuration. Validated as an IPv4 literal: it lands in config
    /// files, so a free-form value must never reach them.
    pub appliance_ip: String,
    /// Root of the host filesystem to configure (default `/host`).
    pub host_root: PathBuf,
    /// Whether the appliance attempts the optional forge read token
    /// fetch (appliance mode only; the dev mode ignores it). Opt-in:
    /// with it off the bootstrap makes no Secret Manager call for the
    /// token, so a missing grant or absent secret can never break the
    /// bootstrap.
    pub forge_token_enabled: bool,
    /// The appliance services container image (`lrd-appliance`,
    /// Containerfile.appliance) the appliance bootstrap pulls and
    /// runs via the host's podman (appliance mode only; dev mode
    /// ignores it). Validated against the lrd-bootstrap repo (post
    /// ADR-0006) or the lrd-staging twin (transition) + tag/digest
    /// shape: a bare mutable tag from another registry must not
    /// reach the podman argv. The default is the placeholder digest
    /// that fails loudly at the pull until CI pins a real one.
    pub appliance_services_image: String,
    /// The pinned gitlab-runner version to install (runner-host
    /// mode only; the other modes ignore it). Defaults to
    /// [`runner_host::GITLAB_RUNNER_VERSION`]; the tf side passes
    /// the same pin via instance metadata so the module and the
    /// bootstrap cannot drift.
    pub gitlab_runner_version: String,
    /// The SEAT user (dev mode only; the other modes ignore it):
    /// the unprivileged account the dispatched agent session runs
    /// as (work item #16, seat slice 1). Validated as a POSIX login
    /// name and refused when "root" — the seat being unprivileged
    /// is the slice's whole point. Defaults to
    /// [`dev::DEFAULT_SEAT_USER`]; the tf side passes the same
    /// value via instance metadata (`lrd-agent-user` → the shim's
    /// `--agent-user`).
    pub agent_user: String,
    /// Whether the seat user gets passwordless sudo (dev mode only):
    /// the spec-declared exception to the unprivileged-by-default
    /// seat. When true the bootstrap writes and validates a sudoers
    /// drop-in; when false any stale drop-in is REMOVED, so the opt
    /// flips both ways deterministically across rebuilds.
    pub agent_sudo: bool,
    /// Spec-sourced squid dstdomain ADDITIONS (appliance mode only;
    /// the other modes ignore it): the environment spec's
    /// `egress.allowlist`, projected via tfvars into the appliance's
    /// `lrd-egress-allowlist` instance metadata and forwarded by the
    /// shim as `--egress-allowlist a,b,c` (comma-separated, because
    /// metadata values are single strings). Merged at generation
    /// with the compiled floor ([`appliance::ALLOWED_SITES`]) and
    /// invariant-checked as one set (see
    /// [`appliance::merged_allowed_sites`]). Every entry must pass
    /// the dstdomain grammar ([`appliance::is_valid_dstdomain_entry`])
    /// — the value reaches a squid.conf ACL line, so a free-form
    /// string must never get there. Empty (default): the floor alone,
    /// byte-identical to the pre-projection configs.
    pub egress_allowlist: Vec<String>,
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// No `dev`/`appliance` subcommand was given.
    MissingMode,
    /// The first argument was not a known mode.
    UnknownMode(String),
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// `--appliance-ip` was not an IPv4 literal.
    InvalidApplianceIp(String),
    /// `--appliance-ip` was given more than once.
    DuplicateApplianceIp,
    /// `--host-root` was given more than once.
    DuplicateHostRoot,
    /// `--appliance-services-image` was not a lrd-bootstrap (or
    /// lrd-staging, transition) `lrd-appliance` tag/digest reference.
    InvalidApplianceServicesImage(String),
    /// `--appliance-services-image` was given more than once.
    DuplicateApplianceServicesImage,
    /// `--gitlab-runner-version` was not `N.N.N` (an optional
    /// leading `v` is accepted and stripped).
    InvalidGitlabRunnerVersion(String),
    /// `--gitlab-runner-version` was given more than once.
    DuplicateGitlabRunnerVersion,
    /// `--agent-user` was not a POSIX login name, or was "root".
    InvalidAgentUser(String),
    /// `--agent-user` was given more than once.
    DuplicateAgentUser,
    /// An `--egress-allowlist` entry was not a valid dstdomain entry.
    InvalidEgressAllowlistEntry(String),
    /// `--egress-allowlist` was given more than once.
    DuplicateEgressAllowlist,
}

impl fmt::Display for BootstrapParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::MissingMode => write!(f, "a mode is required: dev, appliance or runner-host"),
            Self::UnknownMode(mode) => {
                write!(
                    f,
                    "unknown mode {mode:?} (expected dev, appliance or runner-host)"
                )
            }
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::InvalidApplianceIp(ip) => write!(
                f,
                "invalid --appliance-ip {ip:?}: must be an IPv4 literal (it is embedded \
                 into resolver and proxy configuration)"
            ),
            Self::DuplicateApplianceIp => write!(f, "--appliance-ip may only be given once"),
            Self::DuplicateHostRoot => write!(f, "--host-root may only be given once"),
            Self::InvalidApplianceServicesImage(image) => write!(
                f,
                "invalid --appliance-services-image {image:?}: must be \
                 us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance \
                 (or lrd-staging/lrd-appliance during the transition), \
                 referenced by sha tag (<repo>:<7-40 hex>) or digest \
                 (<repo>@sha256:<64 hex>)"
            ),
            Self::DuplicateApplianceServicesImage => {
                write!(f, "--appliance-services-image may only be given once")
            }
            Self::InvalidGitlabRunnerVersion(v) => write!(
                f,
                "invalid --gitlab-runner-version {v:?}: must be N.N.N (an optional \
                 leading 'v' is accepted; it is interpolated into the pinned download URL)"
            ),
            Self::DuplicateGitlabRunnerVersion => {
                write!(f, "--gitlab-runner-version may only be given once")
            }
            Self::InvalidAgentUser(user) => write!(
                f,
                "invalid --agent-user {user:?}: must be a POSIX login name (ASCII \
                 letters/digits with interior '-', '_', '.') and must not be \"root\" — \
                 it becomes a useradd LOGIN, a sudoers subject, and directory ownership"
            ),
            Self::DuplicateAgentUser => write!(f, "--agent-user may only be given once"),
            Self::InvalidEgressAllowlistEntry(entry) => write!(
                f,
                "invalid --egress-allowlist entry {entry:?}: must be a dstdomain entry \
                 (an optional leading '.' then dot-separated lowercase labels, each \
                 1-63 bytes of letters/digits/interior '-', at most 253 bytes; no \
                 wildcard, port, scheme, or path) — the value is rendered into \
                 squid.conf's allowlist ACL"
            ),
            Self::DuplicateEgressAllowlist => {
                write!(f, "--egress-allowlist may only be given once")
            }
        }
    }
}

/// Parse the argument list following `bootstrap`.
///
/// # Errors
///
/// [`BootstrapParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
#[allow(
    clippy::too_many_lines,
    reason = "one linear flag loop, one arm per flag"
)]
pub fn parse_args(args: &[String]) -> Result<BootstrapArgs, BootstrapParseError> {
    let mode = match args.first().map(String::as_str) {
        None => return Err(BootstrapParseError::MissingMode),
        Some("dev") => BootstrapMode::Dev,
        Some("appliance") => BootstrapMode::Appliance,
        Some("runner-host") => BootstrapMode::RunnerHost,
        Some("-h" | "--help" | "help") => return Err(BootstrapParseError::HelpRequested),
        Some(other) => return Err(BootstrapParseError::UnknownMode(other.to_string())),
    };
    let mut appliance_ip: Option<String> = None;
    let mut host_root: Option<PathBuf> = None;
    let mut forge_token_enabled = false;
    let mut appliance_services_image: Option<String> = None;
    let mut gitlab_runner_version: Option<String> = None;
    let mut agent_user: Option<String> = None;
    let mut agent_sudo = false;
    let mut egress_allowlist: Option<Vec<String>> = None;
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(BootstrapParseError::HelpRequested),
            "--appliance-ip" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue("--appliance-ip"));
                };
                if appliance_ip.is_some() {
                    return Err(BootstrapParseError::DuplicateApplianceIp);
                }
                if v.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(BootstrapParseError::InvalidApplianceIp(v.clone()));
                }
                appliance_ip = Some(v.clone());
            }
            "--host-root" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue("--host-root"));
                };
                if host_root.is_some() {
                    return Err(BootstrapParseError::DuplicateHostRoot);
                }
                if v.is_empty() || v.starts_with('-') {
                    return Err(BootstrapParseError::UnknownArgument(v.clone()));
                }
                host_root = Some(PathBuf::from(v));
            }
            "--forge-token-enabled" => forge_token_enabled = true,
            "--agent-sudo" => agent_sudo = true,
            "--egress-allowlist" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue("--egress-allowlist"));
                };
                if egress_allowlist.is_some() {
                    return Err(BootstrapParseError::DuplicateEgressAllowlist);
                }
                // The tf side joins the spec's list into ONE comma-
                // separated metadata value (metadata values are
                // single strings) and the shim forwards it verbatim,
                // so the comma is the separator here. An empty value
                // is an empty list (the floor alone); anything else
                // is split and every entry must pass the dstdomain
                // grammar — the entries land verbatim in a
                // squid.conf ACL line, so a malformed or injection-
                // shaped value is refused at the boundary, here,
                // exactly where the resolver refuses the same shape
                // at the spec boundary.
                let list = if v.is_empty() {
                    Vec::new()
                } else {
                    v.split(',')
                        .map(|entry| {
                            if appliance::is_valid_dstdomain_entry(entry) {
                                Ok(entry.to_string())
                            } else {
                                Err(BootstrapParseError::InvalidEgressAllowlistEntry(
                                    entry.to_string(),
                                ))
                            }
                        })
                        .collect::<Result<Vec<_>, _>>()?
                };
                egress_allowlist = Some(list);
            }
            "--agent-user" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue("--agent-user"));
                };
                if agent_user.is_some() {
                    return Err(BootstrapParseError::DuplicateAgentUser);
                }
                // The value becomes a useradd LOGIN, a sudoers
                // subject and directory ownership: the same POSIX
                // login-name rule the resolver applies at the spec
                // boundary, enforced again here so a hand-written
                // metadata value cannot smuggle a privileged or
                // malformed seat name past the shim. "root" is
                // refused outright — the unprivileged seat is the
                // point of the field (the operator's root SSH path
                // is LRD_SSH_USER, outside the bootstrap).
                if v == "root" || !crate::resolve::is_posix_login_name(v) {
                    return Err(BootstrapParseError::InvalidAgentUser(v.clone()));
                }
                agent_user = Some(v.clone());
            }
            "--appliance-services-image" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue(
                        "--appliance-services-image",
                    ));
                };
                if appliance_services_image.is_some() {
                    return Err(BootstrapParseError::DuplicateApplianceServicesImage);
                }
                if !appliance::valid_services_image(v) {
                    return Err(BootstrapParseError::InvalidApplianceServicesImage(
                        v.clone(),
                    ));
                }
                appliance_services_image = Some(v.clone());
            }
            "--gitlab-runner-version" => {
                let Some(v) = it.next() else {
                    return Err(BootstrapParseError::MissingValue("--gitlab-runner-version"));
                };
                if gitlab_runner_version.is_some() {
                    return Err(BootstrapParseError::DuplicateGitlabRunnerVersion);
                }
                let v = v.strip_prefix('v').unwrap_or(v);
                let valid = v.split('.').count() == 3
                    && v.split('.')
                        .all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()));
                if !valid {
                    return Err(BootstrapParseError::InvalidGitlabRunnerVersion(
                        v.to_string(),
                    ));
                }
                gitlab_runner_version = Some(v.to_string());
            }
            other => return Err(BootstrapParseError::UnknownArgument(other.to_string())),
        }
    }
    Ok(BootstrapArgs {
        mode,
        appliance_ip: appliance_ip.unwrap_or_else(|| DEFAULT_APPLIANCE_IP.to_string()),
        host_root: host_root.unwrap_or_else(|| PathBuf::from(DEFAULT_HOST_ROOT)),
        forge_token_enabled,
        appliance_services_image: appliance_services_image
            .unwrap_or_else(|| appliance::APPLIANCE_SERVICES_IMAGE.to_string()),
        gitlab_runner_version: gitlab_runner_version
            .unwrap_or_else(|| runner_host::GITLAB_RUNNER_VERSION.to_string()),
        agent_user: agent_user.unwrap_or_else(|| dev::DEFAULT_SEAT_USER.to_string()),
        agent_sudo,
        egress_allowlist: egress_allowlist.unwrap_or_default(),
    })
}

/// A bootstrap failure: the step that failed (the same vocabulary the
/// readiness marker records) plus a specific message. Exit nonzero
/// with this printed.
#[derive(Debug)]
pub struct BootstrapError {
    /// Name of the failed step, e.g. `write resolv.conf`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl BootstrapError {
    pub(crate) fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

/// Run `argv[0] argv[1..]` with the given extra env vars, stdin
/// closed and output inherited. The binary is resolved through the
/// ambient `PATH`.
///
/// This is the ONLY place in the bootstrap that spawns a process, and
/// it is deliberately thin and branch-free: per the module docs'
/// testing contract, its verification is the real from-scratch
/// environment rebuild, not local tests.
///
/// # Errors
///
/// A [`BootstrapError`] naming `step` if the command could not be
/// spawned or exited nonzero.
pub(crate) fn run_command(
    step: &'static str,
    argv: &[&str],
    envs: &[(&str, &str)],
) -> Result<(), BootstrapError> {
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..])
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let status = cmd
        .status()
        .map_err(|e| BootstrapError::new(step, format!("failed to run {}: {e}", argv[0])))?;
    if status.success() {
        Ok(())
    } else {
        Err(BootstrapError::new(
            step,
            format!("`{}` exited with {status}", argv.join(" ")),
        ))
    }
}

/// The full argv for running `argv` against the HOST:
/// `chroot <host-root> argv...`. Paths inside `argv` are
/// host-absolute (the chroot's root IS the host root), not
/// `<host-root>/`-prefixed.
#[must_use]
pub fn chroot_argv(host_root: &Path, argv: &[&str]) -> Vec<String> {
    let mut full = vec!["chroot".to_string(), host_root.display().to_string()];
    full.extend(argv.iter().map(|s| (*s).to_string()));
    full
}

/// The `chattr` argv for flipping the host's resolv.conf immutable
/// bit: `chroot <host-root> chattr <flag> /etc/resolv.conf`. `chattr`
/// is e2fsprogs, which is NOT in the ubi-minimal runtime image — the
/// HOST's copy must run via the chroot boundary. The path argument is
/// host-relative (`/etc/resolv.conf`): the chroot's root IS the host
/// root, so a `<host-root>/etc/...` argument would be wrong (it would
/// look for `<host-root>/<host-root>/etc/...` inside the chroot).
#[must_use]
pub fn chattr_argv(host_root: &Path, flag: &str) -> Vec<String> {
    chroot_argv(host_root, &["chattr", flag, "/etc/resolv.conf"])
}

/// The argv for running `argv` against the HOST's runtime:
/// `nsenter -t 1 -m -r -w -- argv...`. Entering host PID 1's mount
/// namespace alone does NOT switch the process root — without `-r`,
/// absolute paths such as `/usr/bin/systemctl` still resolve against
/// the CONTAINER's filesystem. `-r` (root) and `-w` (working
/// directory) come from the target process, so after setns absolute
/// paths resolve host-side; `--` ends nsenter's own flags so the
/// command cannot be read as one. Requires the bootstrap container to
/// run with `--pid=host` (see the GCE shims) so PID 1 is the HOST's
/// init, and `nsenter` in the runtime image (util-linux).
#[must_use]
pub fn nsenter_host_argv(argv: &[&str]) -> Vec<String> {
    let mut full = vec![
        "nsenter".to_string(),
        "-t".to_string(),
        "1".to_string(),
        "-m".to_string(),
        "-r".to_string(),
        "-w".to_string(),
        "--".to_string(),
    ];
    full.extend(argv.iter().map(|s| (*s).to_string()));
    full
}

/// The argv for a `systemctl` invocation that must reach the HOST's
/// running systemd: `nsenter -t 1 -m -r -w -- /usr/bin/systemctl
/// <ops...>`. Runtime operations (`restart`) cannot ride the chroot
/// boundary — chroot changes the root directory, not the mount
/// namespace, so a chrooted systemctl cannot reach the host systemd's
/// bus under `/run`. Entering host PID 1's mount namespace with `-r`
/// gives both the bus and the host's own systemctl binary (the
/// absolute path is resolved after setns with the host root, i.e.
/// against the HOST's filesystem). See [`nsenter_host_argv`].
#[must_use]
pub fn nsenter_systemctl_argv(ops: &[&str]) -> Vec<String> {
    let mut argv = vec!["/usr/bin/systemctl"];
    argv.extend_from_slice(ops);
    nsenter_host_argv(&argv)
}

/// Write `contents` to `path` only if they differ, creating parent
/// directories as needed. Returning whether a write happened keeps the
/// bootstrap idempotent down to file timestamps: a second run over an
/// already-configured host rewrites nothing.
///
/// # Errors
///
/// The underlying [`std::io::Error`] on read or write failure.
pub(crate) fn write_file_if_changed(path: &Path, contents: &str) -> std::io::Result<bool> {
    if std::fs::read(path).is_ok_and(|old| old == contents.as_bytes()) {
        return Ok(false);
    }
    create_parent(path)?;
    std::fs::write(path, contents)?;
    Ok(true)
}

/// Write `contents` to `path` privately and atomically: a sibling temp
/// file is created with mode 0600 FROM THE OUTSET (never a
/// world-readable window, never an in-place truncate), written,
/// fsynced, then renamed over `path` — interruption safety is by
/// rename, readers never observe a partial secret. Refuses to follow a
/// symlinked destination (`symlink_metadata` check), so a planted link
/// cannot redirect the secret elsewhere. Creating parent directories
/// as needed; returns whether a write happened so callers stay
/// idempotent down to timestamps (an identical 0600 file is left
/// untouched).
///
/// # Errors
///
/// The underlying [`std::io::Error`] on write or rename failure, or
/// `InvalidInput` if `path` is a symlink.
pub(crate) fn write_private_atomic(path: &Path, contents: &[u8]) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // Never write through a symlink: a planted link must not
        // redirect the secret or race the rename.
        if std::fs::symlink_metadata(path).is_ok_and(|md| md.file_type().is_symlink()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write through symlink {}", path.display()),
            ));
        }

        // Idempotent short-circuit: same bytes AND still 0600.
        if std::fs::read(path).is_ok_and(|old| old == contents)
            && std::fs::metadata(path)?.permissions().mode() & 0o777 == 0o600
        {
            return Ok(false);
        }

        create_parent(path)?;
        let tmp_name = format!(
            ".{}.lrd-tmp-{}",
            path.file_name().map_or("secret".to_string(), |n| {
                n.to_string_lossy().into_owned()
            }),
            std::process::id()
        );
        let tmp = path.with_file_name(tmp_name);
        // 0600 from the outset: the secret is never on disk
        // world-readable, even mid-write.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, path)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        if std::fs::read(path).is_ok_and(|old| old == contents) {
            return Ok(false);
        }
        create_parent(path)?;
        std::fs::write(path, contents)?;
        Ok(true)
    }
}

/// Write `contents` to a sibling temp file then rename over `path`:
/// readers never observe a partial marker.
///
/// # Errors
///
/// The underlying [`std::io::Error`] on write or rename failure.
pub(crate) fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    create_parent(path)?;
    let file_name = path.file_name().map_or_else(
        || std::ffi::OsString::from("lrd-bootstrap.tmp"),
        std::ffi::OsString::from,
    );
    let mut tmp_name = file_name;
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

fn create_parent(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Minimal HTTP GET abstraction so the Secret Manager key fetch is
/// unit-testable without network access.
pub trait HttpGet {
    /// GET `url` with `headers`, returning the response body.
    ///
    /// # Errors
    ///
    /// A message describing the failure (never the body or header
    /// values, which may be sensitive).
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, String>;
}

/// Production [`HttpGet`]: `ureq` with redirects disabled (a 3xx from
/// the metadata server or Secret Manager is a failure, not something to
/// follow to an attacker-chosen route) and hard timeouts so a hung
/// endpoint fails the bootstrap rather than stalling it forever.
#[derive(Debug)]
pub struct UreqHttpGet(ureq::Agent);

impl Default for UreqHttpGet {
    fn default() -> Self {
        let agent: ureq::Agent = ureq::config::Config::builder()
            .max_redirects(0)
            .timeout_connect(Some(std::time::Duration::from_secs(10)))
            .timeout_global(Some(std::time::Duration::from_mins(1)))
            .build()
            .into();
        Self(agent)
    }
}

impl HttpGet for UreqHttpGet {
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, String> {
        let mut request = self.0.get(url);
        for &(name, value) in headers {
            request = request.header(name, value);
        }
        let mut response = request
            .call()
            .map_err(|e| format!("GET {url} failed: {e}"))?;
        response
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("reading body of {url} failed: {e}"))
    }
}

/// The step name recorded (and reported on failure) for the readiness
/// marker write itself.
pub(crate) const STEP_MARKER: &str = "write readiness marker";

/// Render the readiness marker record. The bootstrap writes it LAST,
/// only on full success, to `<host-root>/var/lib/lrd/bootstrap.json` —
/// it doubles as the observable feature-readiness input for status
/// display (the persona report's ask) and replaces the shell-era
/// `/var/lib/lrd-opencode-version` marker.
pub(crate) fn readiness_marker_json(
    bootstrap: &str,
    steps: &[&'static str],
    completed_utc: &str,
    version: &str,
) -> String {
    // Built by hand (not serde_json::json!, whose map sorts keys) so
    // the field order is stable: version, bootstrap, completed_utc,
    // steps. Individual strings still go through serde_json for
    // correct JSON escaping.
    let quote = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let steps = steps
        .iter()
        .map(|s| format!("    {}", quote(s)))
        .collect::<Vec<_>>()
        .join(",\n");
    format!(
        "{{\n\
         \x20 \"version\": {},\n\
         \x20 \"bootstrap\": {},\n\
         \x20 \"completed_utc\": {},\n\
         \x20 \"steps\": [\n{}\n\x20 ]\n\
         }}\n",
        quote(version),
        quote(bootstrap),
        quote(completed_utc),
        steps
    )
}

/// Delete the readiness marker at the START of every bootstrap run: a
/// failed rerun must not leave the previous run's success marker
/// lying around (a stale marker would read as "ready" to status
/// display and the rebuild's readiness check). The marker is
/// rewritten only on full success, at the end.
pub(crate) fn remove_readiness_marker(host_root: &Path) {
    let _ = std::fs::remove_file(host_root.join("var/lib/lrd/bootstrap.json"));
}

/// Write the readiness marker atomically (temp file + rename) under
/// `<host-root>/var/lib/lrd/`.
///
/// # Errors
///
/// A [`BootstrapError`] naming [`STEP_MARKER`] on write failure.
pub(crate) fn write_readiness_marker(
    host_root: &Path,
    bootstrap: &str,
    steps: &[&'static str],
) -> Result<(), BootstrapError> {
    let path = host_root.join("var/lib/lrd/bootstrap.json");
    let body = readiness_marker_json(
        bootstrap,
        steps,
        &utc_rfc3339(SystemTime::now()),
        env!("CARGO_PKG_VERSION"),
    );
    write_atomic(&path, &body)
        .map_err(|e| BootstrapError::new(STEP_MARKER, format!("{}: {e}", path.display())))
}

/// Format a `SystemTime` as an RFC 3339 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`). Times before the Unix epoch (clocks
/// skewed pre-1970 do not occur on cloud VMs) clamp to the epoch.
///
/// Hand-rolled rather than pulling a datetime crate: the bootstrap
/// needs exactly one field, and the civil-from-days algorithm below is
/// the standard Howard Hinnant derivation, unit-tested against known
/// instants including a leap day.
#[must_use]
pub fn utc_rfc3339(t: SystemTime) -> String {
    // u64 seconds since the epoch, clamped at zero.
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (year, month, day) = civil_from_days(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), unsigned throughout
/// (the input is nonnegative by construction). Hinnant's
/// `civil_from_days`.
fn civil_from_days(z: u64) -> (u64, u64, u64) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (y + u64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]

    use super::*;

    fn owned(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_defaults_apply() {
        assert_eq!(
            parse_args(&owned(&["dev"])).unwrap(),
            BootstrapArgs {
                mode: BootstrapMode::Dev,
                appliance_ip: "10.200.1.10".to_string(),
                host_root: PathBuf::from("/host"),
                forge_token_enabled: false,
                appliance_services_image: appliance::APPLIANCE_SERVICES_IMAGE.to_string(),
                gitlab_runner_version: runner_host::GITLAB_RUNNER_VERSION.to_string(),
                agent_user: dev::DEFAULT_SEAT_USER.to_string(),
                agent_sudo: false,
                egress_allowlist: Vec::new(),
            }
        );
        assert_eq!(
            parse_args(&owned(&["appliance"])).unwrap(),
            BootstrapArgs {
                mode: BootstrapMode::Appliance,
                appliance_ip: "10.200.1.10".to_string(),
                host_root: PathBuf::from("/host"),
                forge_token_enabled: false,
                appliance_services_image: appliance::APPLIANCE_SERVICES_IMAGE.to_string(),
                gitlab_runner_version: runner_host::GITLAB_RUNNER_VERSION.to_string(),
                agent_user: dev::DEFAULT_SEAT_USER.to_string(),
                agent_sudo: false,
                egress_allowlist: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_overrides_apply() {
        assert_eq!(
            parse_args(&owned(&[
                "dev",
                "--appliance-ip",
                "10.0.0.9",
                "--host-root",
                "/tmp/h"
            ]))
            .unwrap(),
            BootstrapArgs {
                mode: BootstrapMode::Dev,
                appliance_ip: "10.0.0.9".to_string(),
                host_root: PathBuf::from("/tmp/h"),
                forge_token_enabled: false,
                appliance_services_image: appliance::APPLIANCE_SERVICES_IMAGE.to_string(),
                gitlab_runner_version: runner_host::GITLAB_RUNNER_VERSION.to_string(),
                agent_user: dev::DEFAULT_SEAT_USER.to_string(),
                agent_sudo: false,
                egress_allowlist: Vec::new(),
            }
        );
        // The forge-token flag is appliance-mode opt-in.
        assert_eq!(
            parse_args(&owned(&["appliance", "--forge-token-enabled"])).unwrap(),
            BootstrapArgs {
                mode: BootstrapMode::Appliance,
                appliance_ip: "10.200.1.10".to_string(),
                host_root: PathBuf::from("/host"),
                forge_token_enabled: true,
                appliance_services_image: appliance::APPLIANCE_SERVICES_IMAGE.to_string(),
                gitlab_runner_version: runner_host::GITLAB_RUNNER_VERSION.to_string(),
                agent_user: dev::DEFAULT_SEAT_USER.to_string(),
                agent_sudo: false,
                egress_allowlist: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_services_image_overrides_and_rejects_foreign_references() {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let good = "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/lrd-appliance:abcdef1";
        let parsed =
            parse_args(&owned(&["appliance", "--appliance-services-image", good])).unwrap();
        assert_eq!(parsed.appliance_services_image, good);
        // ADR-0006: the bootstrap twin is accepted identically.
        let good_bootstrap =
            "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-bootstrap/lrd-appliance:abcdef1";
        let parsed = parse_args(&owned(&[
            "appliance",
            "--appliance-services-image",
            good_bootstrap,
        ]))
        .unwrap();
        assert_eq!(parsed.appliance_services_image, good_bootstrap);
        // A foreign registry / bare tag must never reach the podman
        // argv.
        assert_eq!(
            parse_args(&owned(&[
                "appliance",
                "--appliance-services-image",
                "docker.io/evil/lrd-appliance:latest"
            ]))
            .unwrap_err(),
            BootstrapParseError::InvalidApplianceServicesImage(
                "docker.io/evil/lrd-appliance:latest".to_string()
            )
        );
        assert_eq!(
            parse_args(&owned(&[
                "appliance",
                "--appliance-services-image",
                good,
                "--appliance-services-image",
                good
            ]))
            .unwrap_err(),
            BootstrapParseError::DuplicateApplianceServicesImage
        );
        assert_eq!(
            parse_args(&owned(&["appliance", "--appliance-services-image"])).unwrap_err(),
            BootstrapParseError::MissingValue("--appliance-services-image")
        );
    }

    #[test]
    fn parse_runner_host_mode_and_version_pin() {
        // Defaults: the compiled pin, so the image's bootstrap and
        // the tf module's metadata default agree.
        assert_eq!(
            parse_args(&owned(&["runner-host"])).unwrap(),
            BootstrapArgs {
                mode: BootstrapMode::RunnerHost,
                appliance_ip: "10.200.1.10".to_string(),
                host_root: PathBuf::from("/host"),
                forge_token_enabled: false,
                appliance_services_image: appliance::APPLIANCE_SERVICES_IMAGE.to_string(),
                gitlab_runner_version: runner_host::GITLAB_RUNNER_VERSION.to_string(),
                agent_user: dev::DEFAULT_SEAT_USER.to_string(),
                agent_sudo: false,
                egress_allowlist: Vec::new(),
            }
        );
        // The tf var rides metadata → --gitlab-runner-version; a
        // leading v is stripped, and anything that is not N.N.N
        // must never reach the pinned download URL.
        assert_eq!(
            parse_args(&owned(&[
                "runner-host",
                "--gitlab-runner-version",
                "v18.7.0"
            ]))
            .unwrap()
            .gitlab_runner_version,
            "18.7.0"
        );
        assert_eq!(
            parse_args(&owned(&[
                "runner-host",
                "--gitlab-runner-version",
                "latest"
            ]))
            .unwrap_err(),
            BootstrapParseError::InvalidGitlabRunnerVersion("latest".to_string())
        );
        assert_eq!(
            parse_args(&owned(&[
                "runner-host",
                "--gitlab-runner-version",
                "1.2.3",
                "--gitlab-runner-version",
                "1.2.3"
            ]))
            .unwrap_err(),
            BootstrapParseError::DuplicateGitlabRunnerVersion
        );
        assert_eq!(
            parse_args(&owned(&["runner-host", "--gitlab-runner-version"])).unwrap_err(),
            BootstrapParseError::MissingValue("--gitlab-runner-version")
        );
    }

    #[test]
    fn parse_agent_user_and_sudo_flags() {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // Defaults: the unprivileged seat, no sudo.
        let default = parse_args(&owned(&["dev"])).unwrap();
        assert_eq!(default.agent_user, "agent");
        assert!(!default.agent_sudo);
        // A custom seat name and the sudo opt-in.
        let seat = parse_args(&owned(&[
            "dev",
            "--agent-user",
            "dev-agent",
            "--agent-sudo",
        ]))
        .unwrap();
        assert_eq!(seat.agent_user, "dev-agent");
        assert!(seat.agent_sudo);
        // "root" is refused: the seat is the UNPRIVILEGED user by
        // design (the operator's root path is LRD_SSH_USER).
        assert_eq!(
            parse_args(&owned(&["dev", "--agent-user", "root"])).unwrap_err(),
            BootstrapParseError::InvalidAgentUser("root".to_string())
        );
        // Malformed names (injection-shaped or not login names) are
        // refused: the value reaches useradd, sudoers content and
        // chown argv.
        for bad in ["", "-x", "x-", "a b", "evil;rm", "uß", "a:b"] {
            assert_eq!(
                parse_args(&owned(&["dev", "--agent-user", bad])).unwrap_err(),
                BootstrapParseError::InvalidAgentUser(bad.to_string()),
                "{bad:?} must be refused"
            );
        }
        assert_eq!(
            parse_args(&owned(&["dev", "--agent-user"])).unwrap_err(),
            BootstrapParseError::MissingValue("--agent-user")
        );
        assert_eq!(
            parse_args(&owned(&[
                "dev",
                "--agent-user",
                "one",
                "--agent-user",
                "two"
            ]))
            .unwrap_err(),
            BootstrapParseError::DuplicateAgentUser
        );
    }

    #[test]
    fn parse_egress_allowlist_splits_and_validates() {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // Default: no flag, no additions — the compiled floor alone.
        assert_eq!(
            parse_args(&owned(&["appliance"])).unwrap().egress_allowlist,
            Vec::<String>::new()
        );
        // The comma-separated shape the shim forwards (tf joins the
        // spec's list into one metadata value).
        let parsed = parse_args(&owned(&[
            "appliance",
            "--egress-allowlist",
            "sh.rustup.rs,static.rust-lang.org",
        ]))
        .unwrap();
        assert_eq!(
            parsed.egress_allowlist,
            [
                "sh.rustup.rs".to_string(),
                "static.rust-lang.org".to_string()
            ]
        );
        // An empty value is the empty list (the floor), not an error:
        // the shim omits the flag when metadata is absent, and a
        // hand-run empty value means the same thing.
        assert_eq!(
            parse_args(&owned(&["appliance", "--egress-allowlist", ""]))
                .unwrap()
                .egress_allowlist,
            Vec::<String>::new()
        );
        // Malformed entries are refused at the boundary — the values
        // land verbatim in a squid.conf ACL line (the same grammar
        // the resolver enforces on the spec side).
        for bad in [
            "*.example.com",
            "example.com:443",
            "a b.example.com",
            "EXAMPLE.COM",
        ] {
            assert_eq!(
                parse_args(&owned(&["appliance", "--egress-allowlist", bad])).unwrap_err(),
                BootstrapParseError::InvalidEgressAllowlistEntry(bad.to_string()),
                "{bad:?} must be refused"
            );
        }
        // An empty entry between commas is refused like any other
        // malformed entry.
        assert_eq!(
            parse_args(&owned(&["appliance", "--egress-allowlist", "a,,b"])).unwrap_err(),
            BootstrapParseError::InvalidEgressAllowlistEntry(String::new())
        );
        assert_eq!(
            parse_args(&owned(&["appliance", "--egress-allowlist"])).unwrap_err(),
            BootstrapParseError::MissingValue("--egress-allowlist")
        );
        assert_eq!(
            parse_args(&owned(&[
                "appliance",
                "--egress-allowlist",
                "a.example.org",
                "--egress-allowlist",
                "b.example.org"
            ]))
            .unwrap_err(),
            BootstrapParseError::DuplicateEgressAllowlist
        );
    }

    #[test]
    fn parse_rejects_missing_mode() {
        assert_eq!(
            parse_args(&[]).unwrap_err(),
            BootstrapParseError::MissingMode
        );
    }

    #[test]
    fn parse_rejects_unknown_mode() {
        assert_eq!(
            parse_args(&owned(&["staging"])).unwrap_err(),
            BootstrapParseError::UnknownMode("staging".to_string())
        );
    }

    #[test]
    fn parse_rejects_non_ip_appliance_ip() {
        // The value is embedded into resolver/proxy config; anything
        // that is not an IPv4 literal must be refused.
        assert_eq!(
            parse_args(&owned(&[
                "dev",
                "--appliance-ip",
                "lrd-appliance; rm -rf /"
            ]))
            .unwrap_err(),
            BootstrapParseError::InvalidApplianceIp("lrd-appliance; rm -rf /".to_string())
        );
    }

    #[test]
    fn parse_rejects_unknown_argument_and_missing_value() {
        assert_eq!(
            parse_args(&owned(&["dev", "--bogus"])).unwrap_err(),
            BootstrapParseError::UnknownArgument("--bogus".to_string())
        );
        assert_eq!(
            parse_args(&owned(&["dev", "--appliance-ip"])).unwrap_err(),
            BootstrapParseError::MissingValue("--appliance-ip")
        );
    }

    #[test]
    fn parse_rejects_duplicates() {
        assert_eq!(
            parse_args(&owned(&["dev", "--host-root", "/a", "--host-root", "/b"])).unwrap_err(),
            BootstrapParseError::DuplicateHostRoot
        );
        assert_eq!(
            parse_args(&owned(&[
                "dev",
                "--appliance-ip",
                "10.0.0.1",
                "--appliance-ip",
                "10.0.0.2"
            ]))
            .unwrap_err(),
            BootstrapParseError::DuplicateApplianceIp
        );
    }

    #[test]
    fn parse_help_is_requested() {
        for args in [["--help"], ["help"]] {
            assert_eq!(
                parse_args(&owned(&args)).unwrap_err(),
                BootstrapParseError::HelpRequested
            );
        }
    }

    #[test]
    fn utc_rfc3339_known_instants() {
        let at = |secs: u64| UNIX_EPOCH + std::time::Duration::from_secs(secs);
        assert_eq!(utc_rfc3339(at(0)), "1970-01-01T00:00:00Z");
        assert_eq!(utc_rfc3339(at(86_400)), "1970-01-02T00:00:00Z");
        assert_eq!(utc_rfc3339(at(1_000_000_000)), "2001-09-09T01:46:40Z");
        assert_eq!(utc_rfc3339(at(1_700_000_000)), "2023-11-14T22:13:20Z");
        // Leap day: the civil algorithm must handle February 29.
        assert_eq!(utc_rfc3339(at(1_709_164_800)), "2024-02-29T00:00:00Z");
        assert_eq!(utc_rfc3339(at(1_709_251_199)), "2024-02-29T23:59:59Z");
    }

    #[test]
    fn readiness_marker_is_exact() {
        assert_eq!(
            readiness_marker_json(
                "dev",
                &["write resolv.conf", "install tooling"],
                "2026-11-18T12:00:00Z",
                "0.1.0"
            ),
            concat!(
                "{\n",
                "  \"version\": \"0.1.0\",\n",
                "  \"bootstrap\": \"dev\",\n",
                "  \"completed_utc\": \"2026-11-18T12:00:00Z\",\n",
                "  \"steps\": [\n",
                "    \"write resolv.conf\",\n",
                "    \"install tooling\"\n",
                "  ]\n",
                "}\n"
            )
        );
    }

    #[test]
    fn write_file_if_changed_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("nested/file.conf");
        assert!(write_file_if_changed(&path, "a\n").unwrap());
        assert!(!write_file_if_changed(&path, "a\n").unwrap());
        assert!(write_file_if_changed(&path, "b\n").unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "b\n");
    }

    #[test]
    fn write_atomic_replaces_whole_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("marker.json");
        std::fs::write(&path, "stale\n").unwrap();
        write_atomic(&path, "fresh\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "fresh\n");
        // No temp file left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn write_private_atomic_is_0600_and_atomic() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        // Fresh write: 0600 from the outset (never a world-readable
        // window), 0600 after the rename, nothing else in the dir.
        let path = dir.join("run/key");
        assert!(write_private_atomic(&path, b"secret\n").unwrap());
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read_dir(dir.join("run")).unwrap().count(), 1);

        // Replacing a world-readable file must end 0600 (the write is
        // a rename, so the old file is never truncated in place).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(write_private_atomic(&path, b"secret2\n").unwrap());
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"secret2\n");

        // Idempotent: same bytes and 0600 means no rewrite.
        assert!(!write_private_atomic(&path, b"secret2\n").unwrap());
        // A drifted mode is repaired (counts as a write).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(write_private_atomic(&path, b"secret2\n").unwrap());
        assert_eq!(mode_of(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_atomic_refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let target = dir.join("target");
        std::fs::write(&target, b"original\n").unwrap();
        let link = dir.join("run/key");
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_private_atomic(&link, b"secret\n").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // The symlink was not followed and nothing was written.
        assert_eq!(std::fs::read(&target).unwrap(), b"original\n");
    }
}
