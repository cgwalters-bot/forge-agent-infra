//! CLI parsing and subprocess construction.
//!
//! Parsing is pure so it can be regression-tested without cloud access;
//! only execution touches the outside world.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

/// Default project the `PoC` deploys into.
pub const DEFAULT_PROJECT: &str = "REPLACE_ME_PROJECT";
/// Default zone the `PoC` deploys into.
pub const DEFAULT_ZONE: &str = "us-east1-b";
/// There is deliberately NO default instance name: instances are
/// named `lrd-<run-id>-vm` per run, so a constant default can only
/// ever match nothing. `--name` is required; `lrd attach <run-id>`
/// derives it for you.
/// Remote user for the metadata-key SSH path when none is named.
/// The dev VM bootstrap runs as root and the design's stance is that
/// the environment (not any in-VM account) is the principal, so root
/// is not a privilege escalation; documented `PoC` choice.
pub const DEFAULT_SSH_USER: &str = "root";

/// How long to wait for `start-iap-tunnel` to bind the local port
/// before giving up (the tunnel is normally listening in ~1s).
const TUNNEL_READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval while waiting for the tunnel's local port.
const TUNNEL_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Seconds of connection silence before the ssh client sends a
/// protocol-level keepalive request through the whole chain (see
/// [`build_plain_ssh_argv`]).
pub const SSH_SERVER_ALIVE_INTERVAL_SECS: u32 = 30;
/// Consecutive unanswered keepalive requests before the ssh client
/// declares the connection dead and exits (see
/// [`build_plain_ssh_argv`]).
pub const SSH_SERVER_ALIVE_COUNT_MAX: u32 = 8;
/// The keepalive pair's silence tolerance: interval x count. 30s x 8
/// = 240s = 4 minutes — the ride-out window for transient IAP
/// blips (see [`build_plain_ssh_argv`] for the calibration).
pub const SSH_SILENCE_TOLERANCE_SECS: u32 =
    SSH_SERVER_ALIVE_INTERVAL_SECS * SSH_SERVER_ALIVE_COUNT_MAX;

/// The exit code `lrd iap-ssh` uses when the SSH session could not
/// be BROUGHT UP (the tunnel child failed to spawn, exited early, or
/// never listened; ssh failed to spawn). The point is the contract
/// with callers that retry: 254 = transport bring-up failure, 255 =
/// ssh's own connection failure after bring-up (ssh's documented
/// convention), anything else = the REMOTE command's exit status.
/// A bounded-retry wrapper retries exactly {254, 255} and fails fast
/// on the command's own rc — retrying a genuinely failed script
/// only delays its real error (and relies on idempotence it may not
/// have).
pub const IAP_SSH_TRANSPORT_FAILURE_EXIT: u8 = 254;

/// Parsed arguments for the `iap-ssh` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IapSshArgs {
    /// GCP project of the instance.
    pub project: String,
    /// Zone of the instance.
    pub zone: String,
    /// Instance name.
    pub name: String,
    /// Remote command if any. With `--`, arguments were shell-quoted and
    /// joined (boundaries preserved); with `--command`, the string is
    /// passed through verbatim for the remote shell to interpret.
    pub remote: Option<String>,
    /// Account email for gcloud's `--account`. Needed under
    /// workload-identity-federation, where the SDK cannot derive the
    /// (impersonated) account email for OS Login and crashes;
    /// `None` for regular user credentials.
    pub account: Option<String>,
    /// Path to an SSH private key held by the environment OWNER
    /// (the CI job or the operator). When set, `iap-ssh` uses the
    /// metadata-key path — `gcloud compute start-iap-tunnel` plus
    /// plain `ssh -i <key>` — instead of gcloud's OS Login SSH,
    /// whose federated-credential support is broken in CI. The
    /// matching PUBLIC key must have been provisioned into the dev
    /// VM's `ssh-keys` instance metadata at apply time.
    pub ssh_private_key: Option<String>,
    /// Remote login user for the metadata-key path (default
    /// [`DEFAULT_SSH_USER`]).
    pub ssh_user: Option<String>,
}

/// Parse failures for [`parse_iap_ssh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none, or its value looked like a flag.
    MissingValue(&'static str),
    /// `--` and `--command` were mixed, or one was repeated.
    MixedModes,
    /// `--name` was not given. There is no default: instance names
    /// are run-derived (`lrd-<run-id>-vm`), so a constant fallback
    /// would name an instance that does not exist.
    MissingInstanceName,
}

/// Parse the argument list following `iap-ssh`.
///
/// # Errors
///
/// [`ParseError::HelpRequested`] asks the caller to print usage;
/// other variants are user input errors.
///
/// Values for options must not begin with `-`; this catches the common
/// `--project --zone` typo instead of silently consuming a flag as a
/// value.
pub fn parse_iap_ssh(args: &[String]) -> Result<IapSshArgs, ParseError> {
    let mut project = DEFAULT_PROJECT.to_string();
    let mut zone = DEFAULT_ZONE.to_string();
    let mut name: Option<String> = None;
    let mut remote: Vec<String> = Vec::new();
    let mut command_mode = false;
    let mut account: Option<String> = None;
    let mut ssh_private_key: Option<String> = None;
    let mut ssh_user: Option<String> = None;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(ParseError::HelpRequested),
            "--" => {
                // A verbatim command plus trailing arguments is
                // ambiguous; refuse the mix.
                if command_mode {
                    return Err(ParseError::MixedModes);
                }
                remote.extend(it.by_ref().cloned());
                break;
            }
            "--command" | "-c" => {
                let Some(v) = it.next() else {
                    return Err(ParseError::MissingValue("--command"));
                };
                if command_mode {
                    // A second --command after the first consumed its
                    // string; the word itself is now an unknown flag.
                    return Err(ParseError::UnknownArgument(arg.clone()));
                }
                command_mode = true;
                remote = vec![v.clone()];
            }
            "--project" => project = take_value(&mut it, "--project")?,
            "--zone" => zone = take_value(&mut it, "--zone")?,
            "--name" => name = Some(take_value(&mut it, "--name")?),
            "--account" => account = Some(take_value(&mut it, "--account")?),
            "--ssh-private-key" => {
                ssh_private_key = Some(take_value(&mut it, "--ssh-private-key")?);
            }
            "--ssh-user" => ssh_user = Some(take_value(&mut it, "--ssh-user")?),
            other => return Err(ParseError::UnknownArgument(other.to_string())),
        }
    }

    let remote = if remote.is_empty() {
        None
    } else if command_mode {
        // Explicitly shell-interpreted: verbatim, boundaries are the
        // caller's responsibility. Exactly one string; extra arguments
        // were already rejected as unknown flags during parsing.
        Some(remote.join(" "))
    } else {
        Some(join_remote_command(&remote))
    };
    Ok(IapSshArgs {
        project,
        zone,
        name: name.ok_or(ParseError::MissingInstanceName)?,
        remote,
        // CI sets LRD_GCLOUD_ACCOUNT to the impersonated provisioner
        // SA; without it the SDK crashes building the OS Login
        // profile URL under federated credentials.
        account: account.or_else(env_account),
        // LRD_SSH_PRIVATE_KEY/LRD_SSH_USER select the metadata-key
        // path (CI sets them; the private key never leaves the job).
        ssh_private_key: ssh_private_key.or_else(env_ssh_private_key),
        ssh_user: ssh_user.or_else(env_ssh_user),
    })
}

/// The account CI wants gcloud to act as, from `LRD_GCLOUD_ACCOUNT`.
/// `None` when unset (operator machines with user credentials).
#[must_use]
pub fn env_account() -> Option<String> {
    std::env::var("LRD_GCLOUD_ACCOUNT")
        .ok()
        .filter(|s| !s.is_empty())
}

/// The environment owner's SSH private key path, from
/// `LRD_SSH_PRIVATE_KEY`. `None` when unset: `iap-ssh` then uses the
/// legacy `gcloud beta compute ssh` OS Login path, which works with
/// regular operator credentials.
#[must_use]
pub fn env_ssh_private_key() -> Option<String> {
    std::env::var("LRD_SSH_PRIVATE_KEY")
        .ok()
        .filter(|s| !s.is_empty())
}

/// The dev VM's SSH public key CONTENT, from `LRD_SSH_PUBLIC_KEY`
/// (what `ssh-keygen` writes to the `.pub` file). Consumed by
/// `lrd run` — which injects it into the tfvars so it is provisioned
/// into the dev VM's instance metadata — not by `iap-ssh` itself.
#[must_use]
pub fn env_ssh_public_key() -> Option<String> {
    std::env::var("LRD_SSH_PUBLIC_KEY")
        .ok()
        .filter(|s| !s.is_empty())
}

/// The COORDINATOR's SSH public key content, from
/// `AGENT_COORDINATOR_SSH_KEY` — a per-dispatch pipeline variable
/// set by `scripts/agent-dispatch.sh --ssh-key` so the dispatching
/// machine's keypair lands in the dev VM's `ssh-keys` metadata
/// alongside the CI owner key (the design's dispatch-time
/// coordinator key). A public key is not a secret; the private half
/// stays on the coordinator's machine. Consumed by `lrd run`.
#[must_use]
pub fn coordinator_ssh_public_key() -> Option<String> {
    std::env::var("AGENT_COORDINATOR_SSH_KEY")
        .ok()
        .filter(|s| !s.is_empty())
}

/// The remote login user for the metadata-key path, from
/// `LRD_SSH_USER` ([`DEFAULT_SSH_USER`] when unset).
#[must_use]
pub fn env_ssh_user() -> Option<String> {
    std::env::var("LRD_SSH_USER").ok().filter(|s| !s.is_empty())
}

fn take_value<'a, I>(it: &mut I, flag: &'static str) -> Result<String, ParseError>
where
    I: Iterator<Item = &'a String>,
{
    match it.next() {
        Some(v) if !v.starts_with('-') => Ok(v.clone()),
        _ => Err(ParseError::MissingValue(flag)),
    }
}

#[must_use]
/// Join remote command arguments into one shell string, preserving
/// argument boundaries: each argument is single-quoted POSIX-style.
///
/// `lrd` does not run a local shell, but `gcloud ... --command` passes
/// the string to a remote shell, so boundaries must survive that hop.
pub fn join_remote_command(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[must_use]
/// Minimal POSIX single-quoting: wrap in single quotes, escaping any
/// embedded quote as `'\''`.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'='))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[must_use]
/// Build the `gcloud` argv (including argv[0]) for the LEGACY OS
/// Login path, used when no private key is configured.
///
/// The keepalive layer rides along as `--ssh-flag` values (each is
/// passed to the underlying ssh as one argument, hence the attached
/// `-o<Option>=<value>` form with no space): the operator's
/// interactive `lrd attach` sessions cross the same IAP
/// relay as the CI session channel and get the same blip hardening —
/// the KISS transport ruling does not distinguish paths. See
/// [`build_plain_ssh_argv`] for the calibration.
pub fn build_gcloud_argv(parsed: &IapSshArgs) -> Vec<String> {
    let mut argv = vec![
        // `beta` is required, not optional: the GA surface of
        // `gcloud compute ssh` refuses workload-identity-federation
        // credentials ("SSH using federated workforce identities is
        // not yet generally available"), which is how CI
        // authenticates. The beta surface supports them; regular
        // user accounts work identically through it.
        "gcloud".to_string(),
        "beta".to_string(),
        "compute".to_string(),
        "ssh".to_string(),
        match &parsed.ssh_user {
            // OS Login maps service accounts to unprivileged users;
            // the runner-host jobs run as root (the environment, not
            // any in-VM account, is the principal — the agent-run
            // PoC stance), so the login prefix is `root@<name>`.
            Some(user) => format!("{user}@{}", parsed.name),
            None => parsed.name.clone(),
        },
        "--project".to_string(),
        parsed.project.clone(),
        "--zone".to_string(),
        parsed.zone.clone(),
        "--tunnel-through-iap".to_string(),
        // The keepalive pair, attached-form so gcloud's passthrough
        // keeps each as ONE ssh argument.
        format!("--ssh-flag=-oServerAliveInterval={SSH_SERVER_ALIVE_INTERVAL_SECS}"),
        format!("--ssh-flag=-oServerAliveCountMax={SSH_SERVER_ALIVE_COUNT_MAX}"),
        "--ssh-flag=-oTCPKeepAlive=yes".to_string(),
    ];
    // Under workload-identity-federation the SDK cannot derive the
    // account email for the OS Login profile lookup and crashes
    // (TypeError: quote_from_bytes() expected bytes) unless the
    // impersonated account is named explicitly. `--account` sets it
    // on the CLI; unset means a regular user credential, where
    // gcloud resolves the account itself.
    if let Some(account) = &parsed.account {
        argv.push("--account".to_string());
        argv.push(account.clone());
    }
    if let Some(remote) = &parsed.remote {
        argv.push("--command".to_string());
        argv.push(remote.clone());
    }
    argv
}

#[must_use]
/// Build the `gcloud compute start-iap-tunnel` argv (including
/// argv[0]) for the metadata-key path. Unlike `gcloud compute ssh`,
/// the tunnel command only needs IAP forwarding authority (no OS
/// Login profile derivation), which works under
/// workload-identity-federation credentials. The local bind address
/// MUST be `host:port` — a bare port number is parsed by gcloud as a
/// HOST with an unspecified port (verified: `--local-host-port 2222`
/// binds nothing), so the tunnel would never listen.
pub fn build_tunnel_argv(parsed: &IapSshArgs, local_port: u16) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "compute".to_string(),
        "start-iap-tunnel".to_string(),
        parsed.name.clone(),
        "22".to_string(),
        "--local-host-port".to_string(),
        format!("127.0.0.1:{local_port}"),
        "--project".to_string(),
        parsed.project.clone(),
        "--zone".to_string(),
        parsed.zone.clone(),
    ]
}

#[must_use]
/// Build the plain `ssh` argv (including argv[0]) for the
/// metadata-key path, targeting the tunnel's local port. Requires
/// `parsed.ssh_private_key` to be set.
///
/// Isolation from ambient configuration is enforced, not assumed:
/// `-F /dev/null` ignores the owner's `~/.ssh/config` (a `Host *`
/// block with `ForwardAgent yes` or an `IdentityFile` would
/// otherwise widen the credential set), and `-o ForwardAgent=no` /
/// `-o ClearAllForwardings=yes` pin the same properties even if a
/// config is ever loaded another way. `IdentitiesOnly=yes` confines
/// authentication to the provisioned key.
///
/// Server identity: the provisioned key authenticates the CLIENT.
/// The server side rests on the authenticated IAP route (IAM-gated
/// and audited) plus trust in the local endpoint — host-key checking
/// is disabled because the ephemeral VM could never accumulate a
/// `known_hosts` entry, and a competing local listener that raced us
/// onto the forwarding port could satisfy the TCP readiness check.
/// That local-host trust assumption is the same one every local
/// port-forward consumer makes; the environment owner controls the
/// machine holding the private key.
///
/// # Blip hardening (the KISS transport ruling's keepalive layer)
///
/// The connection this argv opens can be held for hours (the CI
/// session job's budget is 3h) over a chain the ssh client only
/// partially owns: `127.0.0.1` → gcloud's tunnel listener → the IAP
/// relay → the VM's sshd. `gcloud compute start-iap-tunnel` exposes
/// NO keepalive or reconnect knobs (verified against `--help`; its
/// only connection flag, `--iap-tunnel-disable-connection-check`,
/// would REMOVE the startup probe rather than add liveness), so the
/// SSH protocol-level probes are the only end-to-end keepalive
/// mechanism — and the only way a silently-dead middle leg (an IAP
/// relay that dropped its websocket without a TCP reset) becomes a
/// prompt, legible failure instead of a session hung on a
/// healthy-looking loopback socket until the job timeout.
///
/// Calibration: `ServerAliveInterval=30` sends a request after 30s
/// of connection silence — keeping every relay's state warm and
/// asking the chain to prove liveness — and
/// `ServerAliveCountMax=8` declares death after 8 unanswered probes
/// (30s × 8 = 240s = 4 minutes of silence; the arithmetic is pinned
/// as [`SSH_SILENCE_TOLERANCE_SECS`]). Four minutes rides the
/// transient-blip class the ruling targets (seconds to a couple of
/// minutes of IAP hiccup) with margin, while bounding zombie
/// detection at ~2% of the 3h budget: a shorter tolerance (say
/// 30s × 3 = 90s) would fail exactly the sessions the ruling means
/// to ride out, and a longer one (30s × 30 = 15min) would hold a
/// dead environment open, stalling the `when: always` teardown and
/// the failure note it owes the target issue. `TCPKeepAlive=yes`
/// (OpenSSH's default, pinned for the record) covers only the
/// loopback hop to gcloud's listener; the long-haul legs have no
/// TCP keepalive we control, which is precisely why the
/// protocol-level probes carry the chain.
///
/// Residual (accepted per the KISS ruling, ROADMAP "Owner rulings:
/// KISS on the VM transport"): a disconnect beyond this tolerance
/// fails the session — the ssh client exits non-zero, the session
/// step fails through the `pipefail`+tee pipe, and teardown
/// follows. The remote process is NOT signaled: this argv never
/// requests a pty (no `-t`, and the CI invocation passes a remote
/// command with non-tty stdio), so per OpenSSH's session handling
/// (`do_exec_no_pty`: the child `setsid()`s over pipes with no
/// controlling terminal; on channel death `session_close_by_channel`
/// only HUPs sessions that HAVE a pty, via
/// `session_pty_cleanup`'s master close) the orphaned command keeps
/// running until its next write to the dead channel (SIGPIPE,
/// restored to default in `do_child`) or the teardown's destroy
/// kills the VM.
///
/// `ExitOnForwardFailure=yes` is a no-op today (no `-L/-R/-D` is
/// passed and `ClearAllForwardings=yes` pins that) but free
/// future-proofing: any forwarding added to this argv later must
/// fail the connection when it cannot be established, not silently
/// continue without it.
pub fn build_plain_ssh_argv(parsed: &IapSshArgs, local_port: u16) -> Vec<String> {
    let key = parsed
        .ssh_private_key
        .as_deref()
        .unwrap_or_default()
        .to_string();
    let user = parsed
        .ssh_user
        .as_deref()
        .unwrap_or(DEFAULT_SSH_USER)
        .to_string();
    let mut argv = vec![
        "ssh".to_string(),
        // No ~/.ssh/config: only the explicit options below apply.
        "-F".to_string(),
        "/dev/null".to_string(),
        "-i".to_string(),
        key,
        "-l".to_string(),
        user,
        "-p".to_string(),
        local_port.to_string(),
        // Only the provisioned key: never the agent, never defaults,
        // never config-injected forwardings.
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=no".to_string(),
        "-o".to_string(),
        "UserKnownHostsFile=/dev/null".to_string(),
        // Connection bring-up and liveness: ConnectTimeout bounds
        // only the initial TCP connect to the tunnel's loopback
        // listener; the ServerAlive pair is the end-to-end blip
        // hardening (see the calibration above).
        "-o".to_string(),
        "ConnectTimeout=30".to_string(),
        "-o".to_string(),
        format!("ServerAliveInterval={SSH_SERVER_ALIVE_INTERVAL_SECS}"),
        "-o".to_string(),
        format!("ServerAliveCountMax={SSH_SERVER_ALIVE_COUNT_MAX}"),
        // The loopback hop's own TCP keepalive (the long-haul legs
        // have none we control — see above).
        "-o".to_string(),
        "TCPKeepAlive=yes".to_string(),
        "localhost".to_string(),
    ];
    if let Some(remote) = &parsed.remote {
        // One argument: the `--` form was shell-quoted into
        // boundaries at parse time, the `--command` form is verbatim;
        // either way the REMOTE shell interprets the string.
        argv.push(remote.clone());
    }
    argv
}

/// A local TCP port free at the time of the call. gcloud's
/// `--local-host-port 0` output format is not a stable interface, so
/// `lrd` picks the port itself (bind to port 0, read the assigned
/// port, drop the listener). The tiny race between dropping the
/// listener and gcloud binding it is acceptable: a collision makes
/// the tunnel fail loudly, not silently misroute.
fn pick_free_port() -> io::Result<u16> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    Ok(listener.local_addr()?.port())
}

/// A running `gcloud compute start-iap-tunnel` for one SSH session,
/// killed and reaped on Drop so the tunnel never outlives the ssh
/// child it serves.
pub struct IapTunnel {
    child: Child,
    port: u16,
}

impl IapTunnel {
    fn spawn(parsed: &IapSshArgs, path: &str, port: u16) -> io::Result<Self> {
        let argv = build_tunnel_argv(parsed, port);
        let child = Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", path)
            .stdin(Stdio::null())
            // The tunnel's stdout is connection chatter; its stderr
            // carries real errors and stays visible.
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?;
        Ok(Self { child, port })
    }

    /// Wait until the local forwarding port accepts TCP connections
    /// (gcloud binds the listener before the IAP session is fully
    /// established, and the first ssh connection completes the
    /// bring-up), or until the tunnel child dies.
    fn wait_ready(&mut self) -> io::Result<()> {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let deadline = Instant::now() + TUNNEL_READY_TIMEOUT;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(io::Error::other(format!(
                    "IAP tunnel exited early with {status}"
                )));
            }
            if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(format!(
                    "IAP tunnel did not listen on 127.0.0.1:{} within {}s",
                    self.port,
                    TUNNEL_READY_TIMEOUT.as_secs()
                )));
            }
            std::thread::sleep(TUNNEL_POLL_INTERVAL);
        }
    }
}

impl Drop for IapTunnel {
    fn drop(&mut self) {
        // Best-effort: the tunnel dies with the session by design.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A spawned SSH session over IAP: the ssh (or legacy gcloud) child
/// plus, on the metadata-key path, the tunnel it rides. Dropping
/// this value kills the tunnel; the ssh child is the caller's to
/// wait on (or reap via `wait_with_output` after destructuring).
pub struct IapSshChild {
    /// The `ssh` (metadata-key path) or `gcloud` (legacy path)
    /// process. Stdio is whatever [`spawn_iap_ssh`] was given.
    pub child: Child,
    /// The IAP tunnel, when the metadata-key path is in use. Held
    /// for the child's lifetime; killed on drop.
    pub tunnel: Option<IapTunnel>,
}

/// Spawn the SSH session for `parsed`: the metadata-key path
/// (`start-iap-tunnel` + plain `ssh -i`) when a private key is
/// configured, the legacy `gcloud beta compute ssh` OS Login path
/// otherwise. `path` is the `PATH` for the children (tests inject
/// fakes this way). This is the one execution entry point every
/// consumer rides — `lrd iap-ssh` (the CI session job's held
/// channel AND its short commands), `lrd run`'s probe/seat/
/// collection, `lrd runner-exec` — so the keepalive layer in
/// [`build_plain_ssh_argv`] (the KISS transport ruling's blip
/// hardening) applies to all of them, and any future consumer
/// (the ACP session client) inherits it for free by spawning here.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if gcloud, the tunnel
/// bring-up, or ssh could not be spawned.
pub fn spawn_iap_ssh(
    parsed: &IapSshArgs,
    path: &str,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> io::Result<IapSshChild> {
    if parsed.ssh_private_key.is_none() {
        return spawn_legacy_gcloud_ssh(parsed, path, stdin, stdout, stderr);
    }
    let port = pick_free_port()?;
    spawn_iap_ssh_with_port(parsed, path, port, stdin, stdout, stderr)
}

/// Like [`spawn_iap_ssh`], but with a caller-chosen local tunnel
/// port instead of a freshly picked free one. The port is part of
/// the tunnel path's contract with `gcloud` (`--local-host-port
/// 127.0.0.1:<port>`), so pinning it lets the execution tests hold
/// the listening end themselves and verify the tunnel/ssh process
/// lifecycle without a real gcloud. With no private key configured
/// this is the legacy path and the port is unused.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if gcloud, the tunnel
/// bring-up, or ssh could not be spawned.
pub fn spawn_iap_ssh_with_port(
    parsed: &IapSshArgs,
    path: &str,
    local_port: u16,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> io::Result<IapSshChild> {
    if parsed.ssh_private_key.is_none() {
        return spawn_legacy_gcloud_ssh(parsed, path, stdin, stdout, stderr);
    }
    let mut tunnel = IapTunnel::spawn(parsed, path, local_port)?;
    tunnel.wait_ready()?;
    let argv = build_plain_ssh_argv(parsed, local_port);
    let child = Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", path)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()?;
    Ok(IapSshChild {
        child,
        tunnel: Some(tunnel),
    })
}

/// The legacy `gcloud beta compute ssh` OS Login path, used when no
/// private key is configured (operator machines with user
/// credentials).
fn spawn_legacy_gcloud_ssh(
    parsed: &IapSshArgs,
    path: &str,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> io::Result<IapSshChild> {
    let argv = build_gcloud_argv(parsed);
    let child = Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", path)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()?;
    Ok(IapSshChild {
        child,
        tunnel: None,
    })
}

/// Run the `iap-ssh` subcommand. `path` is the `PATH` for the child
/// (tests inject a fake `gcloud` this way).
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if the session could
/// not be spawned.
pub fn run_iap_ssh(args: &IapSshArgs, path: &str) -> io::Result<ExitCode> {
    let mut session = spawn_iap_ssh(
        args,
        path,
        Stdio::inherit(),
        Stdio::inherit(),
        Stdio::inherit(),
    )?;
    let status = session.child.wait()?;
    if status.success() {
        Ok(ExitCode::SUCCESS)
    } else {
        let code = status.code().unwrap_or(1);
        Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument '{arg}'"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::MixedModes => {
                write!(f, "-- and --command are mutually exclusive")
            }
            Self::MissingInstanceName => write!(
                f,
                "--name is required: instances are named lrd-<run-id>-vm \
                 (use `lrd attach <run-id>` to derive it)"
            ),
        }
    }
}
