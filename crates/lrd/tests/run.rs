//! Integration tests for `lrd run`: the PURE parts only, per the
//! testing contract — questionnaire-to-spec generation, the
//! readiness-check command construction, and the tofu argv vectors
//! as data. Subprocess execution (tofu, gcloud) is verified by real
//! runs, never faked here.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::process::ExitCode;

use lrd::cli;
use lrd::resolve::{self, ResolveArgs};
use lrd::run::{self, Questionnaire, QuestionnaireError, RunArgs, RunParseError};

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

// --- parse_args ---

#[test]
fn parse_args_defaults() {
    assert_eq!(
        run::parse_args(&[]).unwrap(),
        RunArgs {
            spec: None,
            run_id: None,
            tf_dir: None,
            detach: false,
            untrusted_job: false,
            lease_ttl: None,
        }
    );
}

#[test]
fn parse_args_full_form() {
    assert_eq!(
        run::parse_args(&owned(&[
            "environments/ssh-poc.ncl",
            "--run-id",
            "ssh-poc",
            "--tf-dir",
            "infra/other",
            "--detach"
        ]))
        .unwrap(),
        RunArgs {
            spec: Some("environments/ssh-poc.ncl".to_string()),
            run_id: Some("ssh-poc".to_string()),
            tf_dir: Some("infra/other".to_string()),
            detach: true,
            untrusted_job: false,
            lease_ttl: None,
        }
    );
}

#[test]
fn parse_args_detach_flag() {
    // Present alone (no spec: parse-time only, before the
    // interactive checks).
    let parsed = run::parse_args(&owned(&["--detach"])).unwrap();
    assert!(parsed.detach);
    // Present alongside other flags, in any position.
    let parsed = run::parse_args(&owned(&["--run-id", "mr123-p456", "--detach", "a.ncl"])).unwrap();
    assert!(parsed.detach);
    assert_eq!(parsed.spec.as_deref(), Some("a.ncl"));
    let parsed = run::parse_args(&owned(&["a.ncl", "--detach"])).unwrap();
    assert!(parsed.detach);
    // Absent by default.
    assert!(!run::parse_args(&owned(&["a.ncl"])).unwrap().detach);
    // It takes no value: `--detach x` parses as the flag plus a spec.
    let parsed = run::parse_args(&owned(&["--detach", "x.ncl"])).unwrap();
    assert!(parsed.detach);
    assert_eq!(parsed.spec.as_deref(), Some("x.ncl"));
}

#[test]
fn parse_args_errors() {
    assert_eq!(
        run::parse_args(&owned(&["-h"])).unwrap_err(),
        RunParseError::HelpRequested
    );
    assert_eq!(
        run::parse_args(&owned(&["--run-id"])).unwrap_err(),
        RunParseError::MissingValue("--run-id")
    );
    assert_eq!(
        run::parse_args(&owned(&["--tf-dir"])).unwrap_err(),
        RunParseError::MissingValue("--tf-dir")
    );
    assert_eq!(
        run::parse_args(&owned(&["--bogus"])).unwrap_err(),
        RunParseError::UnknownArgument("--bogus".to_string())
    );
    assert_eq!(
        run::parse_args(&owned(&["a.ncl", "b.ncl"])).unwrap_err(),
        RunParseError::DuplicateSpec
    );
    assert_eq!(
        run::parse_args(&owned(&["--run-id", "a", "--run-id", "b"])).unwrap_err(),
        RunParseError::DuplicateRunId
    );
    // The run id is optional at PARSE time (prompted or refused at
    // run time), but still validated when given.
    assert_eq!(
        run::parse_args(&owned(&["--run-id", "Bad!"])).unwrap_err(),
        RunParseError::InvalidRunId("Bad!".to_string())
    );
    let long = "x".repeat(resolve::MAX_RUN_ID_LEN + 1);
    assert_eq!(
        run::parse_args(&owned(&["--run-id", &long])).unwrap_err(),
        RunParseError::RunIdTooLong(long.clone())
    );
    assert!(
        RunParseError::RunIdTooLong(long)
            .to_string()
            .contains("30 characters")
    );
}

// --- questionnaire validation ---

fn answers() -> Questionnaire {
    Questionnaire {
        run_id: "mr123-p456".to_string(),
        machine_type: "n2-standard-2".to_string(),
        image_family: "rhel-10".to_string(),
        egress_mode: "get-proxy".to_string(),
    }
}

#[test]
fn questionnaire_defaults_validate() {
    run::validate_questionnaire(&answers()).unwrap();
}

#[test]
fn questionnaire_validation_errors() {
    let bad_ids = ["", "-lead", "trail-", "Uppercase", "a b", "under_score"];
    for bad in bad_ids {
        let mut q = answers();
        q.run_id = bad.to_string();
        assert_eq!(
            run::validate_questionnaire(&q).unwrap_err(),
            QuestionnaireError::InvalidRunId(bad.to_string()),
            "run id {bad:?}"
        );
    }
    let mut q = answers();
    q.run_id = "x".repeat(resolve::MAX_RUN_ID_LEN + 1);
    assert_eq!(
        run::validate_questionnaire(&q).unwrap_err(),
        QuestionnaireError::RunIdTooLong(q.run_id.clone())
    );

    // Machine types and image families must be GCP-style tokens:
    // they land in the generated Nickel spec.
    for bad in [
        "",
        "N2-Standard-2",
        "n2 standard",
        "-x",
        "x-",
        "a;b",
        "rm -rf /",
    ] {
        let mut q = answers();
        q.machine_type = bad.to_string();
        assert_eq!(
            run::validate_questionnaire(&q).unwrap_err(),
            QuestionnaireError::InvalidMachineType(bad.to_string()),
            "machine type {bad:?}"
        );
        let mut q = answers();
        q.image_family = bad.to_string();
        assert_eq!(
            run::validate_questionnaire(&q).unwrap_err(),
            QuestionnaireError::InvalidImageFamily(bad.to_string()),
            "image family {bad:?}"
        );
    }

    // Egress modes outside the resolver's enum are refused.
    let mut q = answers();
    q.egress_mode = "wide-open".to_string();
    assert_eq!(
        run::validate_questionnaire(&q).unwrap_err(),
        QuestionnaireError::InvalidEgressMode("wide-open".to_string())
    );
}

// --- questionnaire -> spec -> resolve (one source of truth) ---

#[test]
fn questionnaire_spec_resolves_through_the_identical_path() {
    // The generated Nickel document must pass the SAME closed-world
    // validation + tfvars projection the file-based path uses,
    // evaluated in-process by the vendored interpreter. This is the
    // "no questionnaire->tfvars shortcut" contract.
    let q = answers();
    let body = run::questionnaire_spec(&q);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let spec_path = root.join("questionnaire.ncl");
    std::fs::write(&spec_path, &body).unwrap();

    let dir = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
    let parsed = ResolveArgs {
        spec: spec_path.display().to_string(),
        run_id: q.run_id.clone(),
        output: Some("q.tfvars.json".to_string()),
    };
    assert_eq!(
        resolve::run_resolve_with_dir(&parsed, &dir).unwrap(),
        ExitCode::SUCCESS
    );
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("q.tfvars.json")).unwrap())
            .unwrap();
    assert_eq!(written["prefix"], "lrd-mr123-p456-");
    assert_eq!(written["machine_type"], "n2-standard-2");
    assert_eq!(written["rhel_image_family"], "rhel-10");
    assert_eq!(written["project"], "REPLACE_ME_PROJECT");
}

#[test]
fn questionnaire_spec_carries_the_answers() {
    let mut q = answers();
    q.machine_type = "e2-small".to_string();
    q.image_family = "rhel-9".to_string();
    let body = run::questionnaire_spec(&q);
    // The answers land verbatim in the generated document; the
    // resolve test above proves the document itself is valid Nickel.
    assert!(body.contains("machine_type = \"e2-small\""), "{body}");
    assert!(body.contains("family = \"rhel-9\""), "{body}");
    assert!(body.contains("name = \"mr123-p456\""), "{body}");
    // The schema is the closed-world one: schema_version 0 and the
    // ssh-poc field set.
    assert!(body.contains("schema_version = 0"), "{body}");
    assert!(body.contains("dns = \"appliance-only\""), "{body}");
}

// --- readiness check construction (data, not execution) ---

#[test]
fn readiness_command_is_the_dev_recipe_check() {
    // Ported verbatim in meaning from the reference stack's dev flow:
    // bootstrap marker AND a real inference round-trip. The whole
    // remote command is bounded by `timeout` so a hung probe cannot
    // outlive the overall readiness deadline.
    let cmd = run::readiness_command();
    // The marker check now doubles as a diagnostic: the remote
    // command echoes WHICH half failed (marker vs inference) so CI
    // logs show the reason, not just "not ready".
    assert!(cmd.contains("/var/lib/lrd/bootstrap.json"), "{cmd}");
    assert!(cmd.contains("bootstrap marker missing"), "{cmd}");
    assert!(cmd.contains("inference probe failed"), "{cmd}");
    // Round 4's fail-fast check comes FIRST: dev-init's death marker
    // is terminal (the startup script runs once), so it must be
    // probed before anything that would classify as boot-in-progress,
    // and its content is echoed so the final error names the failing
    // step.
    let marker_pos = cmd.find("/var/lib/lrd/dev-init-failed");
    let bootstrap_pos = cmd.find("/var/lib/lrd/bootstrap.json");
    assert!(marker_pos.is_some(), "{cmd}");
    assert!(bootstrap_pos.is_some(), "{cmd}");
    assert!(
        marker_pos < bootstrap_pos,
        "the dev-init-failed check must precede the bootstrap-marker check: {cmd}"
    );
    assert!(cmd.contains("readiness: dev-init gave up"), "{cmd}");
    assert!(cmd.contains("cat /var/lib/lrd/dev-init-failed"), "{cmd}");
    assert!(
        cmd.contains("http://lrd-appliance:4000/v1/chat/completions"),
        "{cmd}"
    );
    assert!(cmd.contains("curl -fsS --max-time 30"), "{cmd}");
    assert!(cmd.contains(r#"grep -q "\"choices\"""#), "{cmd}");
    assert!(cmd.starts_with("timeout 90 sh -c '"), "{cmd}");
}

#[test]
fn readiness_probe_targets_the_run_id_vm() {
    // Project/zone are the RESOLVED spec's values, threaded through
    // from resolve_spec — not the CLI defaults (the infra may live
    // in another zone).
    let args = run::readiness_iap_args("other-project", "europe-west4-b", "mr123-p456");
    assert_eq!(args.name, "lrd-mr123-p456-vm");
    assert_eq!(args.project, "other-project");
    assert_eq!(args.zone, "europe-west4-b");
    assert_eq!(
        args.remote.as_deref(),
        Some(run::readiness_command().as_str())
    );

    // The gcloud argv is the quiet probe the runner executes; `beta`
    // is required for workload-identity-federation credentials (CI).
    let gcloud_argv = cli::build_gcloud_argv(&args);
    assert_eq!(gcloud_argv[0], "gcloud");
    assert_eq!(gcloud_argv[1], "beta");
    assert!(
        gcloud_argv.contains(&"--tunnel-through-iap".to_string()),
        "{gcloud_argv:?}"
    );
    assert!(
        gcloud_argv.contains(&"lrd-mr123-p456-vm".to_string()),
        "{gcloud_argv:?}"
    );
    assert!(
        gcloud_argv.contains(&"--command".to_string()),
        "{gcloud_argv:?}"
    );
    assert!(
        gcloud_argv.contains(&"other-project".to_string()),
        "{gcloud_argv:?}"
    );
    assert!(
        gcloud_argv.contains(&"europe-west4-b".to_string()),
        "{gcloud_argv:?}"
    );
}

#[test]
fn interactive_seat_has_no_remote_command() {
    let args = run::interactive_iap_args("other-project", "europe-west4-b", "ssh-poc");
    assert_eq!(args.name, "lrd-ssh-poc-vm");
    assert_eq!(args.project, "other-project");
    assert_eq!(args.zone, "europe-west4-b");
    assert!(args.remote.is_none());
    let gcloud_argv = cli::build_gcloud_argv(&args);
    assert!(
        !gcloud_argv.contains(&"--command".to_string()),
        "{gcloud_argv:?}"
    );
}

// --- prompt answer interpretation (pure; the prompt I/O itself is
// verified by real runs) ---

#[test]
fn prompt_answers_preserve_nonempty_input() {
    // Regression: an earlier version shadowed the answer with the
    // `is_empty()` boolean and returned the literal "true" for every
    // nonempty answer.
    assert_eq!(
        run::answer_from_line(Some("e2-medium\n"), Some("n2-standard-2")).unwrap(),
        "e2-medium"
    );
    assert_eq!(
        run::answer_from_line(Some("e2-medium\n"), None).unwrap(),
        "e2-medium"
    );
    // Surrounding whitespace is trimmed.
    assert_eq!(
        run::answer_from_line(Some("  e2-medium \r\n"), None).unwrap(),
        "e2-medium"
    );
}

#[test]
fn prompt_empty_line_accepts_the_default() {
    assert_eq!(
        run::answer_from_line(Some("\n"), Some("n2-standard-2")).unwrap(),
        "n2-standard-2"
    );
    assert_eq!(
        run::answer_from_line(Some("   \n"), Some("get-proxy")).unwrap(),
        "get-proxy"
    );
    // Empty without a default is the empty string; the callers'
    // validation loops re-prompt on it.
    assert_eq!(run::answer_from_line(Some("\n"), None).unwrap(), "");
}

#[test]
fn prompt_eof_is_cancellation() {
    // EOF (read_line == 0) must be an error, never a silent default
    // acceptance.
    assert_eq!(
        run::answer_from_line(None, Some("n2-standard-2")),
        Err(run::PromptEof)
    );
    assert_eq!(run::answer_from_line(None, None), Err(run::PromptEof));
}

// --- tofu argv construction (data, not execution) ---

#[test]
fn tofu_argv_is_exact() {
    assert_eq!(
        run::tofu_init_argv(),
        owned(&["tofu", "init", "-input=false"])
    );
    assert_eq!(
        run::tofu_apply_argv("ssh-poc.tfvars.json"),
        owned(&[
            "tofu",
            "apply",
            "-auto-approve",
            "-var-file=ssh-poc.tfvars.json"
        ])
    );
    // The var file name comes from the validated spec's name; a
    // hostile name cannot reach it (resolve validates `name` as a
    // safe path component), but the argv is still plain data.
    assert_eq!(
        run::tofu_apply_argv("a b.tfvars.json"),
        owned(&[
            "tofu",
            "apply",
            "-auto-approve",
            "-var-file=a b.tfvars.json"
        ])
    );
}

// --- dev VM SSH key injection (pure; env values passed in) ---

/// A minimal validated spec for the injection tests.
fn injectable_spec() -> resolve::ValidatedSpec {
    resolve::ValidatedSpec {
        name: "ssh-poc".to_string(),
        project: "REPLACE_ME_PROJECT".to_string(),
        run_id: "ssh-poc".to_string(),
        resource_prefix: "lrd-ssh-poc-".to_string(),
        region: "us-east1".to_string(),
        zone: "us-east1-b".to_string(),
        egress_mode: "get-proxy".to_string(),
        egress_allowlist: Vec::new(),
        dev_machine_type: "n2-standard-2".to_string(),
        dev_image_family: "rhel-10".to_string(),
        target_machine_type: "n2-standard-2".to_string(),
        target_image_family: "rhel-10".to_string(),
        target_disk_gb: 50,
        forge_token_enabled: false,
        vm_launch: false,
        no_staging_reader: false,
        agent_user: "agent".to_string(),
        agent_sudo: false,
        dev_ssh_public_key: None,
        dev_ssh_user: "root".to_string(),
        dev_extra_ssh_public_keys: Vec::new(),
        output_targets: Vec::new(),
    }
}

/// A well-formed (shape-checked) ed25519 public key line.
const GOOD_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lrd-ci";

/// A second well-formed public key, standing in for the
/// coordinator's (`AGENT_COORDINATOR_SSH_KEY`).
const COORDINATOR_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb lrd-coord";

/// A temp file standing in for the owner's private key. Returns the
/// key path plus the `TempDir` holding it alive (removed on drop).
fn key_file() -> (std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("key");
    std::fs::write(&path, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
    (path, tmp)
}

#[test]
fn inject_dev_ssh_key_passes_through_when_unset() {
    let spec = run::inject_dev_ssh_key(injectable_spec(), None, None, None, None).unwrap();
    assert_eq!(spec.dev_ssh_public_key, None);
    assert_eq!(spec.dev_ssh_user, "root");
    assert!(spec.dev_extra_ssh_public_keys.is_empty(), "empty");
}

#[test]
fn inject_dev_ssh_key_injects_when_both_are_set() {
    let (private, _tmp) = key_file();
    let spec = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(private.display().to_string()),
        Some("ciagent".to_string()),
        None,
    )
    .unwrap();
    assert_eq!(spec.dev_ssh_public_key.as_deref(), Some(GOOD_PUBLIC_KEY));
    assert_eq!(spec.dev_ssh_user, "ciagent");
    // The user defaults to root when only the pair is given.
    let spec = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(private.display().to_string()),
        None,
        None,
    )
    .unwrap();
    assert_eq!(spec.dev_ssh_user, "root");
}

#[test]
fn inject_dev_ssh_key_is_all_or_nothing() {
    // Only the public key: the VM would get a key nobody can use.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        None,
        None,
        None,
    )
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("LRD_SSH_PRIVATE_KEY"), "{msg}");
    assert!(msg.contains("all-or-nothing"), "{msg}");
    // Only the private key: iap-ssh would hold a key the VM does
    // not accept.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        None,
        Some("/keys/lrd".to_string()),
        None,
        None,
    )
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("LRD_SSH_PUBLIC_KEY"), "{msg}");
    assert!(msg.contains("all-or-nothing"), "{msg}");
}

#[test]
fn inject_dev_ssh_key_coordinator_key() {
    // The dispatch-time coordinator key (AGENT_COORDINATOR_SSH_KEY)
    // rides the ssh-keys metadata path as an extra line — but only
    // alongside the owner pair, which is what turns OS Login off.
    let (private, _tmp) = key_file();
    let spec = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(private.display().to_string()),
        None,
        Some(COORDINATOR_PUBLIC_KEY.to_string()),
    )
    .unwrap();
    assert_eq!(
        spec.dev_extra_ssh_public_keys,
        vec![COORDINATOR_PUBLIC_KEY.to_string()]
    );
    // Without the owner pair the coordinator key is useless (OS
    // Login stays on and the guest agent ignores metadata keys),
    // so it is refused naming the variables.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        None,
        None,
        None,
        Some(COORDINATOR_PUBLIC_KEY.to_string()),
    )
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("AGENT_COORDINATOR_SSH_KEY"), "{msg}");
    assert!(msg.contains("LRD_SSH_PUBLIC_KEY"), "{msg}");
    // A malformed coordinator key is refused with the same shape
    // rules as the owner key.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(private.display().to_string()),
        None,
        Some("ssh-ed25519 not base64!!".to_string()),
    )
    .unwrap_err();
    assert!(
        e.to_string().contains("AGENT_COORDINATOR_SSH_KEY"),
        "{}",
        e.to_string()
    );
}

#[test]
fn inject_dev_ssh_key_rejects_bad_input() {
    // A malformed public key is refused before it can reach
    // instance metadata.
    let (private, _tmp) = key_file();
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some("ssh-ed25519 not base64!!".to_string()),
        Some(private.display().to_string()),
        None,
        None,
    )
    .unwrap_err();
    assert!(e.to_string().contains("dev_ssh_public_key"), "{e}");
    // An unreadable private key is refused by OPENING it (not by a
    // metadata().is_file() claim): a nonexistent path fails.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some("/no/such/key".to_string()),
        None,
        None,
    )
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("not readable"), "{msg}");
    assert!(msg.contains("/no/such/key"), "{msg}");
    // A directory is refused by the type check (File::open on a
    // directory SUCCEEDS on Unix; only reading it fails, inside
    // ssh, much later).
    let not_a_file = tempfile::tempdir().unwrap();
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(not_a_file.path().display().to_string()),
        None,
        None,
    )
    .unwrap_err();
    assert!(e.to_string().contains("not a regular file"), "{e}");
    // A bad login user is refused.
    let e = run::inject_dev_ssh_key(
        injectable_spec(),
        Some(GOOD_PUBLIC_KEY.to_string()),
        Some(private.display().to_string()),
        Some("bad user".to_string()),
        None,
    )
    .unwrap_err();
    assert!(e.to_string().contains("dev_ssh_user"), "{e}");
}

// --- pipe-watcher cleanup subprocess (data, not execution) ---

#[test]
fn cleanup_watch_argv_targets_this_binary_and_the_run_scratch() {
    // The cleanup child re-execs the CURRENT binary with the hidden
    // subcommand, the run's scratch dir, and the run's var file —
    // the exact argv spawn_cleanup_child uses (minus the stdio
    // wiring, which is a real effect).
    let argv = run::cleanup_watch_argv(".lrd-runs/mr123-p456", "mr123-p456.tfvars.json");
    assert_eq!(argv.len(), 4, "{argv:?}");
    assert_eq!(
        argv[0],
        std::env::current_exe().unwrap().display().to_string()
    );
    assert_eq!(argv[1], run::CLEANUP_WATCH_SUBCOMMAND);
    assert_eq!(argv[2], ".lrd-runs/mr123-p456");
    assert_eq!(argv[3], "mr123-p456.tfvars.json");
    assert_eq!(run::CLEANUP_WATCH_SUBCOMMAND, "__cleanup-watch");
}

#[test]
fn cleanup_watch_argv_is_plain_data_for_arbitrary_dirs() {
    let argv = run::cleanup_watch_argv("some/dir", "a.tfvars.json");
    assert_eq!(
        argv,
        vec![
            std::env::current_exe().unwrap().display().to_string(),
            "__cleanup-watch".to_string(),
            "some/dir".to_string(),
            "a.tfvars.json".to_string()
        ]
    );
    // The destroy the child runs after EOF targets the run's var
    // file (it carries the per-run network allocation the state's
    // subnets were created with).
    assert_eq!(
        run::tofu_destroy_argv("a.tfvars.json"),
        owned(&[
            "tofu",
            "destroy",
            "-auto-approve",
            "-var-file=a.tfvars.json"
        ])
    );
}

// --- per-run scratch directory (roadmap 1a) ---

#[test]
fn tfvars_filename_is_per_run_id() {
    // The var file is named for the trusted RUN ID, not the spec's
    // self-declared name: concurrent runs never collide on the
    // file, and CI derives it from the run id alone.
    assert_eq!(
        run::run_tfvars_filename("mr123-p456"),
        "mr123-p456.tfvars.json"
    );
    assert_eq!(run::run_tfvars_filename("a"), "a.tfvars.json");
}

#[test]
fn scratch_dir_defaults_under_lrd_runs_and_honors_the_override() {
    // Default: <cwd>/.lrd-runs/<run-id> (the run id is a validated
    // safe path component, so it cannot escape).
    assert_eq!(
        run::run_scratch_dir_from(None, "mr123-p456"),
        std::path::PathBuf::from(".lrd-runs/mr123-p456")
    );
    // $LRD_TF_DIR wins: CI points both the run and its teardown at
    // a known path.
    assert_eq!(
        run::run_scratch_dir_from(Some("/known/path"), "mr123-p456"),
        std::path::PathBuf::from("/known/path")
    );
    // The env var name is part of the CI contract; keep it stable.
    assert_eq!(run::LRD_TF_DIR_ENV, "LRD_TF_DIR");
    assert_eq!(run::RUNS_DIR, ".lrd-runs");
    assert_eq!(run::RUN_LOCK_NAME, "run.lock");
}

#[test]
fn run_lock_refuses_a_second_holder_of_the_same_run_id() {
    // The O_EXCL lockfile is the same-run-id collision refusal: the
    // first acquisition succeeds, the second is refused naming the
    // lockfile and its contents (pid + timestamp). Local filesystem
    // only — no subprocesses, per the testing contract.
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().to_path_buf();
    let lock = scratch.join(run::RUN_LOCK_NAME);

    run::acquire_run_lock(&scratch, &run::new_generation_token()).unwrap();
    assert!(lock.is_file());
    let body = std::fs::read_to_string(&lock).unwrap();
    assert!(body.starts_with("pid="), "{body}");
    assert!(body.contains("started="), "{body}");

    let err = run::acquire_run_lock(&scratch, &run::new_generation_token()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("already in use"), "{msg}");
    assert!(msg.contains(lock.display().to_string().as_str()), "{msg}");
    assert!(msg.contains("pid="), "{msg}");

    // After removal (what every teardown path does on a successful
    // destroy), the run id is reusable.
    std::fs::remove_file(&lock).unwrap();
    run::acquire_run_lock(&scratch, &run::new_generation_token()).unwrap();
}

#[test]
fn run_lock_release_unblocks_a_retry_after_an_early_exit() {
    // Early-exit paths (cleanup-child spawn failure, tfvars write
    // failure, tofu init failure) release the lock themselves because
    // nothing was applied under it; a retry must go through clean.
    // The apply-failure path deliberately KEEPS the lock (the
    // environment may be partially up) — that behavior is covered by
    // the refusal test above plus the error-message contract in
    // run_run.
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().to_path_buf();
    let lock = scratch.join(run::RUN_LOCK_NAME);

    run::acquire_run_lock(&scratch, &run::new_generation_token()).unwrap();
    assert!(lock.is_file());
    run::release_run_lock(&scratch);
    assert!(!lock.exists(), "release must remove the lockfile");

    // Idempotent on an already-released lock (best-effort semantics).
    run::release_run_lock(&scratch);

    run::acquire_run_lock(&scratch, &run::new_generation_token()).unwrap();
}

// --- run generation identity + teardown fences (roadmap 1h) ---

#[test]
fn acquire_run_lock_records_the_pre_minted_generation_in_lock_and_scratch() {
    // The generation token is the run's identity for every teardown
    // actor: it lives in the lockfile body AND in a `generation`
    // file in the scratch (the copy that survives the run process —
    // and, in CI, the after_script container). The token is PASSED
    // IN (minted before the registry lease, which precedes the lock
    // — the lease body and the lockfile must name the one token of
    // the acquisition), so the lock RECORDS it rather than minting.
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().to_path_buf();
    let lock = scratch.join(run::RUN_LOCK_NAME);
    let generation_file = scratch.join(run::GENERATION_NAME);

    let token = run::new_generation_token();
    run::acquire_run_lock(&scratch, &token).unwrap();
    let body = std::fs::read_to_string(&lock).unwrap();
    assert!(
        body.contains(&format!("generation={token}")),
        "lock body must name the generation: {body}"
    );
    assert!(
        body.starts_with("pid=") && body.contains("started="),
        "{body}"
    );
    // The scratch copy is the same token (trimmed).
    assert_eq!(
        std::fs::read_to_string(&generation_file).unwrap().trim(),
        token
    );

    // A re-acquisition of the freed scratch with a FRESH token
    // overwrites both: that difference is the ABA fence — an old
    // teardown actor holding the old token must refuse to act.
    std::fs::remove_file(&lock).unwrap();
    let token2 = run::new_generation_token();
    run::acquire_run_lock(&scratch, &token2).unwrap();
    assert_ne!(token, token2, "generations must be unique per acquisition");
    assert_eq!(
        std::fs::read_to_string(&generation_file).unwrap().trim(),
        token2
    );

    // Tokens from the generator itself are unique too.
    assert_ne!(run::new_generation_token(), run::new_generation_token());
}

#[test]
fn generation_fence_refuses_a_mismatched_or_missing_generation() {
    // Match: proceed.
    assert!(run::generation_fence_decision("g1", Some("g1")).is_ok());
    // Mismatch: the scratch belongs to a different run now.
    let refusal = run::generation_fence_decision("g1", Some("g2")).unwrap_err();
    assert!(refusal.contains("DIFFERENT run"), "{refusal}");
    assert!(refusal.contains("refusing"), "{refusal}");
    // Missing generation file (or unreadable): refuse — never a pass.
    let refusal = run::generation_fence_decision("g1", None).unwrap_err();
    assert!(refusal.contains("no generation"), "{refusal}");
    assert!(refusal.contains("refusing"), "{refusal}");
}

#[test]
fn lock_release_allowed_enforces_both_fences() {
    let body = "pid=1 started=x generation=g1\n";
    // Generation fence (the cleanup child): allowed only when the
    // lock body still names the child's generation.
    let generation_fence = run::LockReleaseFence::Generation("g1".to_string());
    assert!(run::lock_release_allowed(&generation_fence, Some(body)));
    assert!(!run::lock_release_allowed(
        &generation_fence,
        Some("pid=2 started=y generation=g2\n")
    ));
    // A lock body with NO generation key never satisfies the fence.
    assert!(!run::lock_release_allowed(
        &generation_fence,
        Some("pid=2 started=y\n")
    ));
    // No lockfile at all: nothing to verify, refuse.
    assert!(!run::lock_release_allowed(&generation_fence, None));

    // Unchanged-lock fence (`lrd destroy`): byte-identical snapshot
    // or nothing.
    let snapshot = Some(body.to_string());
    let unchanged = run::LockReleaseFence::UnchangedLock(snapshot.clone());
    assert!(run::lock_release_allowed(&unchanged, Some(body)));
    assert!(!run::lock_release_allowed(
        &unchanged,
        Some("pid=9 started=z generation=g9\n")
    ));
    // The lock vanished mid-destroy: not unchanged, refuse (the
    // releaser must not remove a file it cannot identify).
    assert!(!run::lock_release_allowed(&unchanged, None));
    // No lock existed when the destroy started and none exists now:
    // nothing to remove, allowed.
    let absent = run::LockReleaseFence::UnchangedLock(None);
    assert!(run::lock_release_allowed(&absent, None));
    assert!(!run::lock_release_allowed(&absent, Some(body)));
}

#[test]
fn destroy_contention_classification_and_retry_decision() {
    // The real tofu wording for a held state lock (heuristic match,
    // deliberately conservative).
    let contention = "Error: Error acquiring the state lock\n\
                      Lock Info ID: 1234";
    assert!(run::is_state_lock_contention(contention));
    // Anything else — a plan failure, a provider error — is NOT
    // contention and must not be retried.
    assert!(!run::is_state_lock_contention(
        "Error: Invalid resource name"
    ));
    assert!(!run::is_state_lock_contention(""));

    // Retry only on contention, only while attempts remain
    // (attempt is 1-based: 1..=ATTEMPTS-1 retry, ATTEMPTS is last).
    assert!(run::destroy_retry_decision(1, true));
    assert!(run::destroy_retry_decision(29, true));
    assert!(!run::destroy_retry_decision(30, true));
    assert!(!run::destroy_retry_decision(1, false));
    // The retry budget and backoff are part of the contract: the
    // budget must cover a full apply duration (minutes), since the
    // motivating scenario is an orphaned apply holding the state
    // lock for the length of a VM creation.
    assert_eq!(run::DESTROY_CONTENTION_ATTEMPTS, 30);
    assert_eq!(
        run::DESTROY_CONTENTION_BACKOFF,
        std::time::Duration::from_mins(1)
    );
    assert_eq!(
        run::STATE_LOCK_CONTENTION_MARKER,
        "Error acquiring the state lock"
    );
    assert_eq!(run::FENCE_REFUSED_EXIT, 3);
}

#[test]
fn probe_failure_classification() {
    use run::ProbeFailureKind::{Authorization, BootInProgress, DevInitGaveUp, Unknown};
    // The exact boot-6 wording: 52 identical stderr lines over the
    // full job hour.
    let auth = "ERROR: [0] Error during local connection to [stdin]: \
                Error while connecting [4033: 'not authorized']";
    assert_eq!(run::classify_probe_failure(auth), Authorization);
    // The remote probe's own reasons: the probe EXECUTED on the VM,
    // the appliance is simply still booting.
    assert_eq!(
        run::classify_probe_failure("readiness: bootstrap marker missing"),
        BootInProgress
    );
    assert_eq!(
        run::classify_probe_failure("readiness: inference probe failed"),
        BootInProgress
    );
    // Round 4's terminal shape: dev-init's fail-fast marker. The
    // remote output carries the reason plus the marker's content
    // (the cat of the failing command) — the reason string is the
    // classifier's anchor, and it must win even with transport noise
    // on the other stream.
    let gave_up = "readiness: dev-init gave up\ndev-init exited 1 \
                   (failing command: dnf install -y podman)";
    assert_eq!(run::classify_probe_failure(gave_up), DevInitGaveUp);
    assert_eq!(
        run::classify_probe_streams(
            gave_up,
            "Warning: Permanently added 'compute.1' (ED25519) to the list of known hosts."
        ),
        DevInitGaveUp
    );
    // Unknown: spawn failures, network errors, no-route-via-IAP —
    // anything without a recognized shape.
    assert_eq!(
        run::classify_probe_failure("gcloud: network unreachable"),
        Unknown
    );
    assert_eq!(run::classify_probe_failure(""), Unknown);
    // Conservative halves: the code without the phrase (an unrelated
    // number in free-form output) and the phrase without the code
    // (an unrelated permission denial) are NOT authorization — a
    // misclassification here would abort a healthy boot.
    assert_eq!(
        run::classify_probe_failure("error 4033: quota exceeded"),
        Unknown
    );
    assert_eq!(
        run::classify_probe_failure("you are not authorized to run this command"),
        Unknown
    );
}

#[test]
fn probe_retry_decision_fails_fast_on_authorization() {
    use run::ProbeFailureKind::{Authorization, BootInProgress, DevInitGaveUp, Unknown};
    // An authorization failure is configuration, not boot-in-progress:
    // never retried, at ANY attempt count (boot-6 retried it 52 times).
    assert!(!run::probe_retry_decision(Authorization, 1));
    assert!(!run::probe_retry_decision(Authorization, 29));
    // A dev-init give-up is terminal the same way: the startup script
    // runs once per boot, so no amount of retrying can produce the
    // bootstrap marker (round 4: ~15 min of proxy-wait bound, then
    // 30 min of readiness burn for a marker that could never appear
    // — the fail-fast marker cuts the burn to ~16 min).
    assert!(!run::probe_retry_decision(DevInitGaveUp, 1));
    assert!(!run::probe_retry_decision(DevInitGaveUp, 29));
    // Transient and unknown failures retry while attempts remain
    // (attempt is 1-based: 1..=MAX-1 retry, MAX is last).
    for kind in [BootInProgress, Unknown] {
        assert!(run::probe_retry_decision(kind, 1), "{kind:?}");
        assert!(run::probe_retry_decision(kind, 29), "{kind:?}");
        assert!(!run::probe_retry_decision(kind, 30), "{kind:?}");
    }
}

#[test]
fn probe_bound_and_error_messages() {
    use run::ProbeCheck::{BootstrapMarker, InferenceRoundTrip};
    use run::ProbeFailureKind::{Authorization, BootInProgress, Unknown};
    // The bound is part of the contract: 30 attempts at the 1-minute
    // poll interval (~30 min) must cover the appliance's measured
    // ~9-min bring-up with >3x margin (speed2 boot serial).
    assert_eq!(run::MAX_PROBE_ATTEMPTS, 30);
    assert_eq!(run::POLL_INTERVAL, std::time::Duration::from_mins(1));
    // The authorization message names the likely cause (the role to
    // grant) and carries the transport error verbatim (gcloud's
    // refusal is transport-side, not remote output).
    let auth_msg = run::probe_failure_error(
        Authorization,
        7,
        None,
        None,
        Some("[4033: 'not authorized']"),
    );
    assert!(
        auth_msg.contains("iap.tunnelResourceAccessor"),
        "{auth_msg}"
    );
    assert!(auth_msg.contains("4033"), "{auth_msg}");
    assert!(auth_msg.contains("attempt(s)"), "{auth_msg}");
    // The bound message NAMES THE FAILED CHECK — round 2's final
    // error carried only ssh's host-key warning, so "dead appliance
    // vs dead inference" was unanswerable from the log. Marker shape:
    let marker_msg = run::probe_failure_error(
        BootInProgress,
        run::MAX_PROBE_ATTEMPTS,
        Some(BootstrapMarker),
        Some("readiness: bootstrap marker missing"),
        Some("Warning: Permanently added 'compute.1' (ED25519) to the list of known hosts."),
    );
    assert!(marker_msg.contains("30 attempt(s)"), "{marker_msg}");
    assert!(
        marker_msg.contains("bootstrap marker MISSING"),
        "{marker_msg}"
    );
    // Both streams are carried, distinctly labeled, so the transport
    // noise is visible but no longer shadows the reason.
    assert!(
        marker_msg.contains("readiness: bootstrap marker missing"),
        "{marker_msg}"
    );
    assert!(
        marker_msg.contains("Warning: Permanently added"),
        "{marker_msg}"
    );
    // Inference shape names the OTHER half of the discriminator.
    let inference_msg = run::probe_failure_error(
        BootInProgress,
        run::MAX_PROBE_ATTEMPTS,
        Some(InferenceRoundTrip),
        Some("readiness: inference probe failed"),
        None,
    );
    assert!(
        inference_msg.contains("INFERENCE round-trip failing"),
        "{inference_msg}"
    );
    assert!(
        inference_msg.contains("readiness: inference probe failed"),
        "{inference_msg}"
    );
    // Round 4's fail-fast shape: the dev-init give-up message says the
    // environment is terminal, carries the marker content (the remote
    // output), and points at the appliance serial console — where the
    // services container's log is mirrored now.
    let gave_up_msg = run::probe_failure_error(
        run::ProbeFailureKind::DevInitGaveUp,
        17,
        None,
        Some(
            "readiness: dev-init gave up\ndev-init exited 1 (failing command: dnf install -y podman)",
        ),
        Some("Warning: Permanently added 'compute.1' (ED25519) to the list of known hosts."),
    );
    assert!(gave_up_msg.contains("17 attempt(s)"), "{gave_up_msg}");
    assert!(gave_up_msg.contains("never become ready"), "{gave_up_msg}");
    assert!(
        gave_up_msg.contains("failing command: dnf install -y podman"),
        "{gave_up_msg}"
    );
    assert!(
        gave_up_msg.contains("appliance-serial.log"),
        "{gave_up_msg}"
    );
    // No check named: both outputs still carried, degrading
    // gracefully with none captured.
    let bound_msg = run::probe_failure_error(
        Unknown,
        run::MAX_PROBE_ATTEMPTS,
        None,
        Some("still down"),
        None,
    );
    assert!(bound_msg.contains("30 attempt(s)"), "{bound_msg}");
    assert!(bound_msg.contains("still down"), "{bound_msg}");
    let no_output = run::probe_failure_error(Unknown, run::MAX_PROBE_ATTEMPTS, None, None, None);
    assert!(no_output.contains("no output captured"), "{no_output}");
}

#[test]
fn probe_stream_classification_prefers_the_remote_reason() {
    use run::ProbeCheck::{BootstrapMarker, InferenceRoundTrip};
    use run::ProbeFailureKind::{Authorization, BootInProgress, Unknown};
    // Round 2's evidence loss, pinned: ssh's host-key warning ALWAYS
    // occupies stderr on a first connect, and the old code preferred
    // stderr whenever non-empty — so the remote reason (stdout) never
    // reached the classification, the progress lines, or the error.
    let host_key =
        "Warning: Permanently added 'compute.12345' (ED25519) to the list of known hosts.";
    // The two-stream classification sees the remote reason THROUGH
    // the transport noise...
    assert_eq!(
        run::classify_probe_streams("readiness: bootstrap marker missing", host_key),
        BootInProgress
    );
    assert_eq!(
        run::classify_probe_streams("readiness: inference probe failed", host_key),
        BootInProgress
    );
    // ...and the reason-to-check extraction names which half failed
    // (the dead-appliance vs dead-inference discriminator).
    assert_eq!(
        run::probe_check_named("readiness: bootstrap marker missing"),
        Some(BootstrapMarker)
    );
    assert_eq!(
        run::probe_check_named("readiness: inference probe failed"),
        Some(InferenceRoundTrip)
    );
    assert_eq!(run::probe_check_named(host_key), None);
    assert_eq!(run::probe_check_named(""), None);
    // Transport-side authorization still fails fast even when a
    // remote reason is present (configuration beats boot-in-progress).
    assert_eq!(
        run::classify_probe_streams(
            "readiness: bootstrap marker missing",
            "Error while connecting [4033: 'not authorized']"
        ),
        Authorization
    );
    // Both-streams-empty and noise-only stay Unknown (retry within
    // the bound — the conservative direction).
    assert_eq!(run::classify_probe_streams("", ""), Unknown);
    assert_eq!(run::classify_probe_streams("", host_key), Unknown);
    // A remote reason on the transport stream only (ssh forwarding
    // the remote stderr) still classifies as boot-in-progress — the
    // marker is looked for in both streams.
    assert_eq!(
        run::classify_probe_streams("", "readiness: bootstrap marker missing"),
        BootInProgress
    );
}

#[test]
fn ssh_poc_run_id_is_reserved_for_the_legacy_stack() {
    // The checked-in reference stack owns the ssh-poc run id: its tfstate
    // lives in infra/ssh-poc itself, so the scratch-based runner
    // must refuse it (a second state authority over the same GCP
    // names is the roadmap 1h collision).
    let refusal = run::run_id_reservation_refusal("ssh-poc").unwrap();
    assert!(refusal.contains("reserved"), "{refusal}");
    assert!(
        refusal.contains("reserved for the checked-in reference stack"),
        "{refusal}"
    );
    assert!(refusal.contains(".lrd-runs"), "{refusal}");
    // Every other valid run id is unaffected.
    assert!(run::run_id_reservation_refusal("mr123-p456").is_none());
    assert!(run::run_id_reservation_refusal("ssh-poc2").is_none());
    assert_eq!(run::RESERVED_RUN_ID, "ssh-poc");
}

// --- safe-outputs collection (argv as data; the gcloud run itself
// is a real effect verified by real runs, per the testing contract) ---

#[test]
fn safe_outputs_iap_args_cats_the_well_known_path() {
    let args = run::safe_outputs_iap_args("proj", "zone1-a", "mr123-p456");
    assert_eq!(
        args,
        lrd::cli::IapSshArgs {
            project: "proj".to_string(),
            zone: "zone1-a".to_string(),
            name: "lrd-mr123-p456-vm".to_string(),
            remote: Some("cat /outputs/safe-outputs.jsonl".to_string()),
            // No LRD_GCLOUD_ACCOUNT or LRD_SSH_* in the test
            // environment: the legacy OS Login path.
            account: None,
            ssh_private_key: None,
            ssh_user: None,
        }
    );
    // The full gcloud argv is plain data: non-interactive --command
    // form against the run's VM, through IAP, carrying the same
    // keepalive layer as the metadata-key path (the legacy path's
    // --ssh-flag passthrough form).
    assert_eq!(
        cli::build_gcloud_argv(&args),
        owned(&[
            "gcloud",
            "beta",
            "compute",
            "ssh",
            "lrd-mr123-p456-vm",
            "--project",
            "proj",
            "--zone",
            "zone1-a",
            "--tunnel-through-iap",
            "--ssh-flag=-oServerAliveInterval=30",
            "--ssh-flag=-oServerAliveCountMax=8",
            "--ssh-flag=-oTCPKeepAlive=yes",
            "--command",
            "cat /outputs/safe-outputs.jsonl",
        ])
    );
}

#[test]
fn safe_outputs_filename_is_run_id_scoped() {
    // The run id is a validated safe name component, so the filename
    // cannot escape the current directory.
    assert_eq!(
        run::safe_outputs_filename("mr123-p456"),
        "mr123-p456-safe-outputs.jsonl"
    );
    assert_eq!(run::safe_outputs_filename("a"), "a-safe-outputs.jsonl");
}

#[test]
fn collected_content_caps_guest_output() {
    // Under the cap: verbatim (lossy-decoded), not truncated.
    let (content, truncated) = run::collected_content(b"{\"type\":\"noop\"}\n");
    assert!(!truncated);
    assert_eq!(content, "{\"type\":\"noop\"}\n");

    // Exactly at the cap: not truncated (the cap is inclusive).
    let at = vec![b'x'; run::MAX_COLLECTED_BYTES];
    let (_, truncated) = run::collected_content(&at);
    assert!(!truncated);

    // One byte over: truncated to the cap with the explicit note
    // (which honestly fails JSONL validation rather than silently
    // dropping proposals).
    let mut over = vec![b'x'; run::MAX_COLLECTED_BYTES + 1];
    over[0] = b'"';
    let (content, truncated) = run::collected_content(&over);
    assert!(truncated);
    assert_eq!(
        content.len(),
        run::MAX_COLLECTED_BYTES + "\n# output truncated at 1 MiB\n".len()
    );
    assert!(
        content.ends_with("\n# output truncated at 1 MiB\n"),
        "{content}"
    );

    // The cut lands on a UTF-8 character boundary: a multibyte
    // sequence straddling the cap must not panic lossy decoding.
    let mut multibyte = vec![0xf0u8; run::MAX_COLLECTED_BYTES + 16];
    multibyte[0] = b'"';
    let (content, truncated) = run::collected_content(&multibyte);
    assert!(truncated);
    assert!(content.ends_with("\n# output truncated at 1 MiB\n"));
}

#[test]
fn combined_fence_uses_the_lock_body_over_a_stale_generation_file() {
    // The acquire-order micro-window: the lock body already names
    // the NEW generation while the generation file still names the
    // old one. An old teardown actor must be refused by the lock
    // body (the atomic claim) even though the stale generation file
    // alone would pass its fence.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let scratch = dir.join("mr9-p9");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(
        scratch.join(run::RUN_LOCK_NAME),
        "pid=1 started=x generation=NEWGEN\n",
    )
    .unwrap();
    std::fs::write(scratch.join(run::GENERATION_NAME), "OLDGEN\n").unwrap();

    let err = run::generation_fence_scratch_decision("OLDGEN", &scratch).unwrap_err();
    assert!(err.contains("NEWGEN"), "{err}");
    assert!(err.contains("refusing"), "{err}");

    // Matching lock body defers to the generation file, which here
    // mismatches: still refused (fail-closed on both sources).
    std::fs::write(
        scratch.join(run::RUN_LOCK_NAME),
        "pid=1 started=x generation=OLDGEN\n",
    )
    .unwrap();
    std::fs::write(scratch.join(run::GENERATION_NAME), "OTHERGEN\n").unwrap();
    let err = run::generation_fence_scratch_decision("OLDGEN", &scratch).unwrap_err();
    assert!(err.contains("generation is"), "{err}");

    // Both name the actor's generation: allowed.
    std::fs::write(scratch.join(run::GENERATION_NAME), "OLDGEN\n").unwrap();
    run::generation_fence_scratch_decision("OLDGEN", &scratch).unwrap();
}
