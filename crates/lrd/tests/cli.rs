//! Regression tests for the `lrd` CLI: parsing, quoting, command
//! construction, and exit-code propagation via a fake `gcloud`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::process::ExitCode;

use lrd::cli::{self, IapSshArgs, ParseError};

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn parsed(project: &str, zone: &str, name: &str, remote: Option<&str>) -> IapSshArgs {
    IapSshArgs {
        project: project.to_string(),
        zone: zone.to_string(),
        name: name.to_string(),
        remote: remote.map(str::to_string),
        account: None,
        ssh_private_key: None,
        ssh_user: None,
    }
}

#[test]
fn name_is_required_and_other_defaults_apply() {
    // There is no default instance name: instances are lrd-<run-id>-vm,
    // one per run, so a constant default would name an instance that
    // does not exist. Omitting --name is a parse error naming the
    // convention (and the attach shortcut).
    assert_eq!(
        cli::parse_iap_ssh(&[]).unwrap_err(),
        ParseError::MissingInstanceName
    );
    // project/zone keep their PoC defaults when --name is given.
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--name", "lrd-my-run-vm"])).unwrap(),
        parsed("REPLACE_ME_PROJECT", "us-east1-b", "lrd-my-run-vm", None)
    );
}

#[test]
fn overrides_apply() {
    let args = owned(&["--project", "p", "--zone", "z", "--name", "n"]);
    assert_eq!(
        cli::parse_iap_ssh(&args).unwrap(),
        parsed("p", "z", "n", None)
    );
}

#[test]
fn missing_value_is_an_error() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--project"])).unwrap_err(),
        ParseError::MissingValue("--project")
    );
}

#[test]
fn flag_like_value_is_diagnosed() {
    // `--project --zone` is a typo, not a project literally named
    // "--zone"; refuse it rather than silently consuming the flag.
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--project", "--zone"])).unwrap_err(),
        ParseError::MissingValue("--project")
    );
}

#[test]
fn unknown_argument_is_an_error() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--bogus"])).unwrap_err(),
        ParseError::UnknownArgument("--bogus".to_string())
    );
}

#[test]
fn help_is_requested() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--help"])).unwrap_err(),
        ParseError::HelpRequested
    );
}

#[test]
fn remote_command_boundaries_are_preserved() {
    let args = owned(&["--name", "n", "--", "echo", "a b", "it's"]);
    assert_eq!(
        cli::parse_iap_ssh(&args).unwrap(),
        parsed(
            "REPLACE_ME_PROJECT",
            "us-east1-b",
            "n",
            Some("echo 'a b' 'it'\\''s'")
        )
    );
}

#[test]
fn command_option_passes_verbatim() {
    let args = owned(&["--name", "n", "--command", "echo a | b; c"]);
    assert_eq!(
        cli::parse_iap_ssh(&args).unwrap(),
        parsed(
            "REPLACE_ME_PROJECT",
            "us-east1-b",
            "n",
            Some("echo a | b; c")
        )
    );
}

#[test]
fn command_option_works_after_other_flags() {
    let args = owned(&["--name", "n", "--command", "echo a | b"]);
    assert_eq!(
        cli::parse_iap_ssh(&args).unwrap(),
        parsed("REPLACE_ME_PROJECT", "us-east1-b", "n", Some("echo a | b"))
    );
}

#[test]
fn command_option_short_form() {
    let args = owned(&["--name", "n", "-c", "id"]);
    assert_eq!(
        cli::parse_iap_ssh(&args).unwrap(),
        parsed("REPLACE_ME_PROJECT", "us-east1-b", "n", Some("id"))
    );
}

#[test]
fn command_option_requires_a_value() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--command"])).unwrap_err(),
        ParseError::MissingValue("--command")
    );
}

#[test]
fn command_option_rejects_extra_args() {
    // --command takes exactly one string; a second word is an unknown
    // argument, not silently part of the command.
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--command", "id", "extra"])).unwrap_err(),
        ParseError::UnknownArgument("extra".to_string())
    );
}

#[test]
fn command_modes_are_mutually_exclusive() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--command", "id", "--", "x"])).unwrap_err(),
        ParseError::MixedModes
    );
    // After --, a literal --command is just a remote argument.
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--name", "n", "--", "x", "--command", "id"])).unwrap(),
        parsed(
            "REPLACE_ME_PROJECT",
            "us-east1-b",
            "n",
            Some("x --command id")
        )
    );
    // A repeated --command is an unknown flag, not a second command.
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--command", "id", "--command", "x"])).unwrap_err(),
        ParseError::UnknownArgument("--command".to_string())
    );
}

#[test]
fn shell_quote_leaves_safe_words_alone() {
    assert_eq!(cli::shell_quote("abc123/._=-"), "abc123/._=-");
    assert_eq!(cli::shell_quote("a b"), "'a b'");
    assert_eq!(cli::shell_quote("it's"), "'it'\\''s'");
    assert_eq!(cli::shell_quote(""), "''");
}

#[test]
fn gcloud_argv_user_prefix_applies_on_the_legacy_path() {
    // The runner-host jobs run as root (the environment is the
    // principal); OS Login would otherwise map the control-VM SA to
    // an unprivileged `sa_<unique-id>` user.
    let mut args = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    args.ssh_user = Some("root".to_string());
    let with_root = cli::build_gcloud_argv(&args);
    assert_eq!(with_root[4], "root@vm2");
    // And without it, the bare instance name (the interactive
    // operator path keeps OS Login semantics).
    let args = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    let bare = cli::build_gcloud_argv(&args);
    assert_eq!(bare[4], "vm2");
}

#[test]
fn gcloud_argv_is_exact() {
    let args = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    assert_eq!(
        cli::build_gcloud_argv(&args),
        [
            "gcloud",
            "beta",
            "compute",
            "ssh",
            "vm2",
            "--project",
            "REPLACE_ME_PROJECT",
            "--zone",
            "us-east1-b",
            "--tunnel-through-iap",
            // The keepalive layer rides the legacy path too, in
            // gcloud's --ssh-flag passthrough form. The value must be
            // attached (--ssh-flag=-o...): a dash-leading value passed
            // as the next argv is parsed by gcloud as another flag,
            // not as the flag's argument (runtime: "argument
            // --ssh-flag: expected one argument", observed on the
            // runner host's IAM/WIF path).
            "--ssh-flag=-oServerAliveInterval=30",
            "--ssh-flag=-oServerAliveCountMax=8",
            "--ssh-flag=-oTCPKeepAlive=yes",
            "--command",
            "id",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>()
    );
}

#[test]
fn gcloud_argv_keepalives_mirror_the_plain_path() {
    // The same calibration must reach both transport paths: the
    // values pinned on the metadata-key path (plain ssh -o) and the
    // values passed through gcloud's --ssh-flag must agree, or an
    // operator's interactive attach would ride a different blip
    // tolerance than the CI session channel.
    let mut args = cli::parse_iap_ssh(&owned(&["--name", "vm2"])).unwrap();
    let gcloud_argv = cli::build_gcloud_argv(&args);
    args.ssh_private_key = Some("/keys/lrd".to_string());
    let plain_argv = cli::build_plain_ssh_argv(&args, 2222);
    for opt in ["ServerAliveInterval", "ServerAliveCountMax", "TCPKeepAlive"] {
        let via_gcloud = gcloud_argv
            .iter()
            .find(|a| a.starts_with(&format!("--ssh-flag=-o{opt}=")))
            .unwrap_or_else(|| panic!("no --ssh-flag=-o{opt}= in {gcloud_argv:?}"));
        let via_plain = plain_argv
            .windows(2)
            .find_map(|w| (w[0] == "-o" && w[1].starts_with(&format!("{opt}="))).then_some(&w[1]))
            .unwrap_or_else(|| panic!("no {opt}= in {plain_argv:?}"));
        assert_eq!(
            via_gcloud.strip_prefix("--ssh-flag=-o").unwrap(),
            via_plain.as_str(),
            "{opt} differs between the gcloud and plain paths"
        );
    }
}

#[test]
fn gcloud_argv_passes_account_when_given() {
    // Under WIF the SDK cannot derive the impersonated account for
    // OS Login and crashes; --account names it explicitly.
    let args = cli::parse_iap_ssh(&owned(&[
        "--name",
        "vm2",
        "--account",
        "sa@example.iam.gserviceaccount.com",
        "--",
        "id",
    ]))
    .unwrap();
    let gcloud_argv = cli::build_gcloud_argv(&args);
    assert!(
        gcloud_argv.contains(&"--account".to_string()),
        "{gcloud_argv:?}"
    );
    assert!(
        gcloud_argv.contains(&"sa@example.iam.gserviceaccount.com".to_string()),
        "{gcloud_argv:?}"
    );
    // Without --account (and no LRD_GCLOUD_ACCOUNT in the test env),
    // the flag is absent.
    let plain = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    assert!(!cli::build_gcloud_argv(&plain).contains(&"--account".to_string()));
}

/// A fake `gcloud` that records its argv and exits with a chosen code.
struct FakeGcloud {
    dir: tempfile::TempDir,
}

impl FakeGcloud {
    fn new(exit_code: i32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("gcloud");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}/argv\ncat\nexit {exit_code}\n",
                dir.path().display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir }
    }

    fn path(&self) -> String {
        self.dir.path().display().to_string()
    }

    fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn exit_code_propagates_and_argv_is_passed() {
    let fake = FakeGcloud::new(42);
    let args = parsed("p", "z", "n", Some("id"));
    let code = cli::run_iap_ssh(&args, &fake.path()).unwrap();
    assert_eq!(code, ExitCode::from(42));
    assert_eq!(fake.argv()[0], "beta");

    let fake_ok = FakeGcloud::new(0);
    let code = cli::run_iap_ssh(&args, &fake_ok.path()).unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
}

// --- the metadata-key path: parsing and argv construction ---

#[test]
fn ssh_key_flags_parse() {
    let args = cli::parse_iap_ssh(&owned(&[
        "--name",
        "vm2",
        "--ssh-private-key",
        "/tmp/lrd_ci_ssh_key",
        "--ssh-user",
        "ciagent",
        "--",
        "id",
    ]))
    .unwrap();
    assert_eq!(args.ssh_private_key.as_deref(), Some("/tmp/lrd_ci_ssh_key"));
    assert_eq!(args.ssh_user.as_deref(), Some("ciagent"));
    // Without the flags (and no LRD_SSH_* in the test env), both are
    // None: the legacy gcloud OS Login path.
    let plain = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    assert!(plain.ssh_private_key.is_none());
    assert!(plain.ssh_user.is_none());
}

#[test]
fn ssh_key_flags_require_values() {
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--ssh-private-key"])).unwrap_err(),
        ParseError::MissingValue("--ssh-private-key")
    );
    assert_eq!(
        cli::parse_iap_ssh(&owned(&["--ssh-user"])).unwrap_err(),
        ParseError::MissingValue("--ssh-user")
    );
}

#[test]
fn tunnel_argv_is_exact() {
    // The tunnel command needs only IAP forwarding authority — no
    // OS Login profile derivation, which is what breaks under
    // workload-identity federation. Note: NOT the beta surface.
    // The local bind address MUST be host:port — a bare port is
    // parsed by gcloud as a HOST with an unspecified port, so the
    // tunnel would never listen (this exact bug shipped once).
    let args = cli::parse_iap_ssh(&owned(&["--name", "vm2", "--", "id"])).unwrap();
    assert_eq!(
        cli::build_tunnel_argv(&args, 2222),
        [
            "gcloud",
            "compute",
            "start-iap-tunnel",
            "vm2",
            "22",
            "--local-host-port",
            "127.0.0.1:2222",
            "--project",
            "REPLACE_ME_PROJECT",
            "--zone",
            "us-east1-b",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>()
    );
}

#[test]
fn plain_ssh_argv_is_exact() {
    let args = cli::parse_iap_ssh(&owned(&[
        "--name",
        "vm2",
        "--ssh-private-key",
        "/keys/lrd",
        "--ssh-user",
        "ciagent",
        "--",
        "echo",
        "a b",
    ]))
    .unwrap();
    assert_eq!(
        cli::build_plain_ssh_argv(&args, 2222),
        [
            "ssh",
            // No ~/.ssh/config: ambient Host blocks (ForwardAgent,
            // IdentityFile, ...) must not widen the credential set.
            "-F",
            "/dev/null",
            "-i",
            "/keys/lrd",
            "-l",
            "ciagent",
            "-p",
            "2222",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            // Free hardening: a forwarding that cannot be
            // established must fail the connection, not silently
            // continue without it (a no-op while ClearAllForwardings
            // pins no forwardings at all).
            "ExitOnForwardFailure=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=30",
            // The KISS transport ruling's keepalive layer: the
            // ServerAlive pair is the end-to-end blip hardening;
            // TCPKeepAlive covers the loopback hop only.
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=8",
            "-o",
            "TCPKeepAlive=yes",
            "localhost",
            "echo 'a b'",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>()
    );
}

#[test]
fn plain_ssh_keepalive_calibration_is_pinned() {
    // The ride-out window is policy, not an implementation detail:
    // the held session survives interval x count of connection
    // silence, and a disconnect beyond it fails the session
    // (accepted residual per the KISS transport ruling). 30s x 8 =
    // 240s (4 minutes) rides the transient IAP blip class (seconds
    // to a couple of minutes) while bounding zombie detection at
    // ~2% of the CI session job's 3h budget — the calibration
    // comment on build_plain_ssh_argv states the rejected
    // alternatives (90s too fragile, 15min too generous).
    assert_eq!(cli::SSH_SERVER_ALIVE_INTERVAL_SECS, 30);
    assert_eq!(cli::SSH_SERVER_ALIVE_COUNT_MAX, 8);
    assert_eq!(
        cli::SSH_SILENCE_TOLERANCE_SECS,
        cli::SSH_SERVER_ALIVE_INTERVAL_SECS * cli::SSH_SERVER_ALIVE_COUNT_MAX
    );
    assert_eq!(cli::SSH_SILENCE_TOLERANCE_SECS, 240);
    let parsed_args =
        cli::parse_iap_ssh(&owned(&["--name", "n", "--ssh-private-key", "/keys/lrd"])).unwrap();
    let argv = cli::build_plain_ssh_argv(&parsed_args, 2222);
    assert!(argv.contains(&format!(
        "ServerAliveInterval={}",
        cli::SSH_SERVER_ALIVE_INTERVAL_SECS
    )));
    assert!(argv.contains(&format!(
        "ServerAliveCountMax={}",
        cli::SSH_SERVER_ALIVE_COUNT_MAX
    )));
}

#[test]
fn iap_ssh_exit_codes_distinguish_transport_from_command_failures() {
    // The retry contract (see IAP_SSH_TRANSPORT_FAILURE_EXIT's doc):
    // a bounded-retry caller retries exactly the transport-shaped
    // codes — 254 (session bring-up failed: tunnel spawn/listen)
    // and 255 (ssh's own connection failure) — and fails fast on
    // any remote command rc. 254 must not collide with ssh's 255 or
    // with 1, the rc every failing VM-side script uses.
    assert_eq!(cli::IAP_SSH_TRANSPORT_FAILURE_EXIT, 254);
    assert_ne!(cli::IAP_SSH_TRANSPORT_FAILURE_EXIT, 255);
    assert_ne!(cli::IAP_SSH_TRANSPORT_FAILURE_EXIT, 1);
}

#[test]
fn plain_ssh_argv_defaults_user_to_root() {
    // The design's stance: the environment, not any in-VM account,
    // is the principal, so root is not a privilege escalation.
    let parsed_args = cli::parse_iap_ssh(&owned(&[
        "--name",
        "n",
        "--ssh-private-key",
        "/keys/lrd",
        "-c",
        "id",
    ]))
    .unwrap();
    let argv = cli::build_plain_ssh_argv(&parsed_args, 2223);
    let user = argv
        .iter()
        .zip(argv.iter().skip(1))
        .find_map(|(a, b)| (a == "-l").then_some(b.clone()))
        .unwrap();
    assert_eq!(user, cli::DEFAULT_SSH_USER);
    assert_eq!(user, "root");
    // A remote command rides as ONE argument (the --command form is
    // verbatim; the -- form was shell-quoted at parse time).
    assert_eq!(argv.last().unwrap(), "id");
}

#[test]
fn plain_ssh_argv_has_no_remote_command_for_interactive_seat() {
    let parsed_args =
        cli::parse_iap_ssh(&owned(&["--name", "n", "--ssh-private-key", "/keys/lrd"])).unwrap();
    assert_eq!(
        cli::build_plain_ssh_argv(&parsed_args, 2222)
            .last()
            .unwrap(),
        "localhost"
    );
}

#[test]
fn legacy_gcloud_argv_ignores_ssh_key_fields() {
    // The legacy builder is only reached when no key is configured
    // (spawn_iap_ssh guards it); it must not leak key/user flags.
    let mut parsed_args = parsed("p", "z", "n", Some("id"));
    parsed_args.ssh_private_key = Some("/keys/lrd".to_string());
    parsed_args.ssh_user = Some("ciagent".to_string());
    let argv = cli::build_gcloud_argv(&parsed_args);
    assert!(!argv.contains(&"-i".to_string()), "{argv:?}");
    assert!(!argv.contains(&"-l".to_string()), "{argv:?}");
    assert!(!argv.iter().any(|a| a.contains("keys/lrd")), "{argv:?}");
}

// --- execution of the metadata-key path with fake binaries ---
//
// The port-pinned spawn (spawn_iap_ssh_with_port) is the seam that
// makes this testable: the TEST holds the TCP listener that
// wait_ready connects to, the fake gcloud stands in for the tunnel
// process, and the fake ssh records what it was invoked with. These
// tests exist because a bare-port --local-host-port argument once
// shipped: gcloud parsed it as a HOST, the tunnel never listened,
// and no pure-argv test could tell.

/// A temp directory of fake executables, each recording its argv to
/// `<name>-argv` (and its pid to `<name>-pid`) inside the dir.
struct FakeIapBins {
    dir: tempfile::TempDir,
}

impl FakeIapBins {
    /// Install an executable `name` running `body` (a `/bin/sh`
    /// script). `$REC` inside the body expands to the recording
    /// directory, so scripts can write their argv/pid files.
    fn install(&self, name: &str, body: &str) {
        let script = self.dir.path().join(name);
        let body = body.replace("$REC", &self.dir.path().display().to_string());
        std::fs::write(&script, format!("#!/bin/sh\n{body}")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// The PATH containing the fakes (and nothing else).
    fn path(&self) -> String {
        self.dir.path().display().to_string()
    }

    /// The recorded argv of `name`, one argument per line. Retried
    /// briefly: the test's own listener satisfies the readiness
    /// connect, so the fake may not have written its files yet when
    /// the spawn returns (see [`FakeIapBins::read_recorded`] for the
    /// empty-file window).
    fn argv(&self, name: &str) -> Vec<String> {
        self.read_recorded(&format!("{name}-argv"))
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Whether `name` ever ran (no retry: a negative answer after
    /// the process was reaped is final).
    fn ran(&self, name: &str) -> bool {
        self.dir.path().join(format!("{name}-argv")).exists()
    }

    /// The recorded pid of `name` (retried like `argv`).
    fn pid(&self, name: &str) -> u32 {
        self.read_recorded(&format!("{name}-pid"))
            .trim()
            .parse()
            .unwrap()
    }

    /// Read a recording file, retrying for up to ~5s while the fake
    /// gets around to writing it.
    /// Read a fake's recorded file, retrying until it exists AND is
    /// non-empty. The retry must cover the empty-file window, not
    /// just a missing file: the fakes record with shell redirection
    /// (`printf ... > file`), which CREATES the file before the shell
    /// writes any bytes — a read landing in that window returned an
    /// empty argv and failed the assertion (the rust-lint flake on
    /// MR !37's pipeline). No recording is legitimately empty: every
    /// fake is spawned with at least one argument (argv) or writes a
    /// pid.
    fn read_recorded(&self, name: &str) -> String {
        let path = self.dir.path().join(name);
        for _ in 0..100 {
            if let Ok(s) = std::fs::read_to_string(&path)
                && !s.is_empty()
            {
                return s;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::fs::read_to_string(&path).unwrap()
    }
}

fn fake_iap_bins() -> FakeIapBins {
    FakeIapBins {
        dir: tempfile::tempdir().unwrap(),
    }
}

/// A standing fake `gcloud` tunnel: records argv and pid, then
/// holds (exec sleep) until killed — the shape of a real
/// start-iap-tunnel.
const TUNNEL_HOLD: &str = r#"printf '%s\n' "$@" > $REC/gcloud-argv
echo $$ > $REC/gcloud-pid
exec sleep 600"#;

/// A fake `ssh` that records argv and exits with `code`.
fn ssh_exit(code: i32) -> String {
    format!(
        r#"printf '%s\n' "$@" > $REC/ssh-argv
exit {code}"#
    )
}

/// Whether `pid` is still a live process (`kill -0`).
fn pid_is_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// Poll until `pid` is gone, panicking after ~5s (a leaked tunnel
/// process would otherwise wedge the test's Drop cleanup).
fn wait_pid_gone(pid: u32) {
    for _ in 0..50 {
        if !pid_is_alive(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("fake tunnel pid {pid} was not killed");
}

#[test]
fn tunnel_path_runs_ssh_and_propagates_exit_code() {
    let bins = fake_iap_bins();
    bins.install("gcloud", TUNNEL_HOLD);
    bins.install("ssh", &ssh_exit(42));
    // The TEST holds the listening end that wait_ready connects to;
    // a listener's backlog accepts the connect without an accept()
    // call, standing in for gcloud's local forwarding port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let args = cli::parse_iap_ssh(&owned(&[
        "--name",
        "n",
        "--ssh-private-key",
        "/keys/lrd",
        "--ssh-user",
        "ciagent",
        "--",
        "id",
    ]))
    .unwrap();

    let mut session = cli::spawn_iap_ssh_with_port(
        &args,
        &bins.path(),
        port,
        std::process::Stdio::null(),
        std::process::Stdio::null(),
        std::process::Stdio::null(),
    )
    .unwrap();
    // The tunnel binds host:port, never a bare port.
    let tunnel_argv = bins.argv("gcloud");
    assert!(
        tunnel_argv.contains(&format!("127.0.0.1:{port}")),
        "{tunnel_argv:?}"
    );
    // The ssh child targets the pinned port with the provisioned
    // key, and no config (-F /dev/null) or agent leakage.
    let ssh_argv = bins.argv("ssh");
    assert!(ssh_argv.contains(&"-p".to_string()), "{ssh_argv:?}");
    assert!(ssh_argv.contains(&port.to_string()), "{ssh_argv:?}");
    assert!(ssh_argv.contains(&"/keys/lrd".to_string()), "{ssh_argv:?}");
    assert!(ssh_argv.contains(&"-F".to_string()), "{ssh_argv:?}");
    assert_eq!(
        ssh_argv.last().unwrap(),
        "id",
        "the remote command rides as one argument: {ssh_argv:?}"
    );
    // The exit code propagates through the session child.
    let status = session.child.wait().unwrap();
    assert_eq!(status.code(), Some(42));
    // The tunnel OUTLIVES the ssh child (it is dropped with the
    // session, not with the command) ...
    assert!(pid_is_alive(bins.pid("gcloud")));
    // ... and dropping the session kills it.
    drop(session);
    wait_pid_gone(bins.pid("gcloud"));
}

#[test]
fn tunnel_early_exit_fails_fast_without_spawning_ssh() {
    let bins = fake_iap_bins();
    bins.install(
        "gcloud",
        "printf '%s\\n' \"$@\" > $REC/gcloud-argv\necho $$ > $REC/gcloud-pid\nexit 3",
    );
    bins.install("ssh", &ssh_exit(0));
    // No listener here: wait_ready must observe the dead tunnel via
    // try_wait, not hang on the connect loop.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let args =
        cli::parse_iap_ssh(&owned(&["--name", "n", "--ssh-private-key", "/keys/lrd"])).unwrap();
    let Err(err) = cli::spawn_iap_ssh_with_port(
        &args,
        &bins.path(),
        port,
        std::process::Stdio::null(),
        std::process::Stdio::null(),
        std::process::Stdio::null(),
    ) else {
        panic!("expected the early-exiting tunnel to fail the spawn")
    };
    assert!(err.to_string().contains("exited early"), "{err}");
    // ssh must never have been spawned.
    assert!(!bins.ran("ssh"));
}

#[test]
fn ssh_spawn_failure_kills_the_tunnel() {
    let bins = fake_iap_bins();
    bins.install("gcloud", TUNNEL_HOLD);
    // Deliberately NO ssh executable on the PATH: the spawn fails
    // after the tunnel is up, and the error path must not leak the
    // tunnel process.
    //
    // A helper thread binds the listening port only AFTER the fake
    // tunnel has recorded its pid: readiness (and therefore the
    // failing ssh spawn and the tunnel kill) cannot happen before
    // the pid file exists, so the kill assertion has a witness
    // instead of racing the fake's startup.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let pidfile = bins.dir.path().join("gcloud-pid");
    std::thread::spawn(move || {
        for _ in 0..400 {
            if pidfile.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        // Hold the listener long enough for wait_ready's connect;
        // the thread (and listener) die with the test process.
        let _listener = std::net::TcpListener::bind(("127.0.0.1", port));
        std::thread::sleep(std::time::Duration::from_secs(5));
    });
    let args =
        cli::parse_iap_ssh(&owned(&["--name", "n", "--ssh-private-key", "/keys/lrd"])).unwrap();
    let Err(err) = cli::spawn_iap_ssh_with_port(
        &args,
        &bins.path(),
        port,
        std::process::Stdio::null(),
        std::process::Stdio::null(),
        std::process::Stdio::null(),
    ) else {
        panic!("expected the missing ssh binary to fail the spawn")
    };
    assert!(!err.to_string().is_empty(), "empty");
    wait_pid_gone(bins.pid("gcloud"));
}

// --- validate-outputs argument parsing ---

#[test]
fn validate_outputs_help_is_help_not_a_filename() {
    // Round-1 persona finding: `--help` was matched as the single
    // path argument and failed at open() time. It must parse as a
    // help request, like every other subcommand.
    for flag in ["-h", "--help", "help"] {
        assert_eq!(
            lrd::safe_outputs::parse_args(&owned(&[flag])).unwrap_err(),
            lrd::safe_outputs::ValidateOutputsParseError::HelpRequested,
            "{flag}"
        );
    }
}

#[test]
fn validate_outputs_requires_exactly_one_file() {
    use lrd::safe_outputs::ValidateOutputsParseError;
    // No file, two files, or an option where the file belongs:
    // a usage error (the message text is the shared usage line).
    for args in [&[][..], &["a.jsonl", "b.jsonl"][..], &["--bogus"][..]] {
        match lrd::safe_outputs::parse_args(&owned(args)) {
            Err(ValidateOutputsParseError::Usage(usage)) => {
                assert!(usage.starts_with("usage:"), "{usage}");
            }
            other => panic!("expected Usage for {args:?}, got {other:?}"),
        }
    }
    assert_eq!(
        lrd::safe_outputs::parse_args(&owned(&["outputs.jsonl"])).unwrap(),
        "outputs.jsonl"
    );
}
