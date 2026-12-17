//! Argv/env-as-data tests for the `runner-exec` driver (runner-pivot
//! phase 1): the four entrypoint shapes, the stage-routing policy,
//! the exit-code protocol, the guest-env allowlist (the credential
//! invariant's enforcement point), the dispatch task staging
//! (quoting-proof, size-bounded), run-id derivation, and the
//! curated child environments. No subprocesses, no GCP — the
//! real-effect runners are verified by real runs, per the testing
//! contract.
//!
//! The hostile-dispatch tests are the phase-1 acceptance shape: a
//! claimed job's variables (including `CUSTOM_ENV_CI_JOB_TOKEN`)
//! arrive in the driver environment and must NOT reach the guest
//! env list or any spawned child's environment.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use base64::Engine as _;
use lrd::runner_exec::{self, RunnerExecCommand, RunnerExecParseError, StageRoute};
use lrd::trust::{self, TrustMode};

fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

// --- the four entrypoints (argv as data) ---

#[test]
fn the_four_entrypoints_parse_their_runner_shapes() {
    assert_eq!(
        runner_exec::parse_args(&owned(&["config"])).unwrap(),
        RunnerExecCommand::Config
    );
    assert_eq!(
        runner_exec::parse_args(&owned(&["prepare"])).unwrap(),
        RunnerExecCommand::Prepare
    );
    assert_eq!(
        runner_exec::parse_args(&owned(&["cleanup"])).unwrap(),
        RunnerExecCommand::Cleanup
    );
    assert_eq!(
        runner_exec::parse_args(&owned(&["run", "/tmp/script1", "get_sources"])).unwrap(),
        RunnerExecCommand::Run {
            script: "/tmp/script1".to_string(),
            stage: "get_sources".to_string(),
        }
    );
    // Help is the first argv element the runner would never send,
    // but humans get it.
    assert!(matches!(
        runner_exec::parse_args(&owned(&["--help"])),
        Err(RunnerExecParseError::HelpRequested)
    ));
}

#[test]
fn malformed_entrypoint_argv_is_a_usage_error() {
    for args in [&owned(&[]), &owned(&["frobnicate"])] {
        assert!(matches!(
            runner_exec::parse_args(args),
            Err(RunnerExecParseError::UnknownSubcommand(_))
        ));
    }
    // run needs BOTH the script path and the stage name.
    for args in [
        &owned(&["run"]),
        &owned(&["run", "/tmp/script1"]),
        &owned(&["run", "/tmp/script1", "build_script", "extra"]),
    ] {
        assert!(
            matches!(
                runner_exec::parse_args(args),
                Err(RunnerExecParseError::WrongArity { sub, .. }) if sub == "run"
            ),
            "{args:?}"
        );
    }
    // The bare stages take no arguments.
    for sub in ["config", "prepare", "cleanup"] {
        assert!(
            matches!(
                runner_exec::parse_args(&owned(&[sub, "--flag"])),
                Err(RunnerExecParseError::WrongArity { .. })
            ),
            "{sub}"
        );
    }
}

// --- the export prelude cut (pure) ---

/// Replicates gitlab-runner 18.6.0's `Finish()` byte shape for the
/// shapes this driver must accept: a prefix ending in the eval line,
/// then the ANSI-C-escaped user script on ONE line, then `exit 0`.
fn wrap_as_runner_does(body: &[u8]) -> Vec<u8> {
    // A minimal ANSI-C escaper for the test fixture: backslash,
    // single-quote and control/non-ascii bytes are escaped the same
    // way ShellEscape escapes them (raw otherwise).
    let mut out = Vec::with_capacity(body.len() * 2);
    for &b in body {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\'' => out.extend_from_slice(b"\\'"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1f => {
                out.extend_from_slice(format!("\\x{b:02x}").as_bytes());
            }
            _ => out.push(b),
        }
    }
    let mut file = Vec::new();
    file.extend_from_slice(b"#!/usr/bin/env bash\n\ntrap exit 1 TERM\n\nif set -o | grep pipefail > /dev/null; then set -o pipefail; fi; set -o errexit\nset +o noclobber\n: | (eval $'");
    file.extend_from_slice(&out);
    file.extend_from_slice(b"')\nexit 0\n");
    file
}

fn test_builds() -> std::path::PathBuf {
    std::path::PathBuf::from("/tmp/test-runner/.lrd-runner/builds")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn parts(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

fn full_cd() -> Vec<u8> {
    b"cd /tmp/test-runner/.lrd-runner/builds/group/repo\n".to_vec()
}

#[test]
fn strip_runner_prelude_removes_the_eval_wrapped_prelude() {
    let body = parts(&[
        b"export CI_JOB_TOKEN=$'hunter2'\n",
        b"mkdir -p $PWD/.tmp\nprintf '%s' $'hunter2' > $PWD/.tmp/TOKEN\nexport TOKEN=$PWD/.tmp/TOKEN\n",
        b"export CARGO_BUILD_JOBS=2\n",
        &full_cd(),
        b"echo hi from the job\n",
    ]);
    let wrapped = wrap_as_runner_does(&body);
    let (rest, dropped) =
        runner_exec::strip_runner_prelude(&wrapped, &test_builds(), "group/repo").unwrap();
    // The job's own bytes survive verbatim from the cd line on.
    assert_eq!(rest, parts(&[&full_cd(), b"echo hi from the job\n"]));
    assert_eq!(dropped, body.len() - rest.len());
    assert!(!rest.windows(9).any(|w| w == b"CI_JOB_TO"));
}

#[test]
fn strip_runner_prelude_does_not_cut_at_a_forged_cd_line() {
    // A hostile variable value carrying a raw newline followed by a
    // plausible cd line (the FF_POSIXLY_CORRECT_ESCAPES shape) must
    // NOT become the boundary: only the exact builds/project path is.
    let body = parts(&[
        b"export HOSTILE=\ncd /tmp/other/.lrd-runner/builds/group/repo\n",
        b"export CI_JOB_TOKEN=$'hunter2'\n",
        &full_cd(),
        b"echo owned-attempt\n",
    ]);
    let wrapped = wrap_as_runner_does(&body);
    let (rest, _) =
        runner_exec::strip_runner_prelude(&wrapped, &test_builds(), "group/repo").unwrap();
    assert_eq!(rest, parts(&[&full_cd(), b"echo owned-attempt\n"]));
}

#[test]
fn strip_runner_prelude_refuses_a_script_without_the_boundary() {
    let body = b"export CI_JOB_TOKEN=hunter2\necho hi\n";
    let wrapped = wrap_as_runner_does(body);
    let err =
        runner_exec::strip_runner_prelude(&wrapped, &test_builds(), "group/repo").unwrap_err();
    assert!(
        err.contains("cd /tmp/test-runner/.lrd-runner/builds/group/repo"),
        "{err}"
    );
}

#[test]
fn strip_runner_prelude_refuses_a_script_without_the_eval_wrapper() {
    // The pre-eval shape (gitlab-runner <13.x) — this driver
    // predates it; fail closed rather than guess.
    let script = b"export CI_JOB_TOKEN=hunter2\ncd /tmp/test-runner/.lrd-runner/builds/group/repo\necho hi\n";
    let err = runner_exec::strip_runner_prelude(script, &test_builds(), "group/repo").unwrap_err();
    assert!(err.contains("eval"), "{err}");
}

#[test]
fn strip_runner_prelude_preserves_non_utf8_and_escape_heavy_job_bytes() {
    // Non-ascii bytes arrive as \xHH escapes in the body; after the
    // cut they must round-trip byte-exactly.
    let body = parts(&[
        b"export CI_JOB_TOKEN=hunter2\n",
        &full_cd(),
        b"printf 'f\xC3\xA9' > t\n",
    ]);
    let wrapped = wrap_as_runner_does(&body);
    let (rest, _) =
        runner_exec::strip_runner_prelude(&wrapped, &test_builds(), "group/repo").unwrap();
    assert_eq!(rest, parts(&[&full_cd(), b"printf 'f\xC3\xA9' > t\n"]));
}

#[test]
fn strip_runner_prelude_handles_the_real_runner_18_6_0_file() {
    // The golden bytes gitlab-runner v18.6.0 (3a847532) actually
    // writes for a job with a masked var, a newline var, a file var
    // and a Cargo-jobs override. Captured from the runner's own
    // shells package (Finish(false)): the whole script is ONE eval
    // line; newlines in the user script are literal backslash-n in
    // the eval body.
    let golden = include_bytes!("fixtures/gitlab-runner-18.6.0-script.golden");
    let builds = test_builds();
    let (rest, dropped) = runner_exec::strip_runner_prelude(golden, &builds, "group/repo").unwrap();
    // What survives starts at the cd line, byte-identical.
    let expected_job = b"cd /tmp/test-runner/.lrd-runner/builds/group/repo\necho $'hi from the job'\ngrep -n foo bar.txt\n";
    assert_eq!(rest, expected_job);
    assert!(dropped > 0);
    // No forge credential material survived.
    assert!(!contains(&rest, b"CI_JOB_TO"));
    assert!(!contains(&rest, b"SAFE_OUTPUTS_T"));
    assert!(!contains(&rest, b"FILE_VAR"));
    assert!(!contains(&rest, b"CARGO_BUILD_JO"));
    // The job's own commands are present verbatim.
    assert!(contains(&rest, b"grep -n"));
}

#[test]
fn strip_runner_prelude_passes_the_real_prepare_script() {
    // The real bytes gitlab-runner 18.6.0 writes for prepare_script
    // (writePrepareScript): only `rm -f` of the runner's helper
    // files — no exports, no cd. The driver must ship this
    // verbatim; refusing it broke every job at the first stage.
    let golden = include_bytes!("fixtures/gitlab-runner-18.6.0-prepare-script.golden");
    let (rest, dropped) =
        runner_exec::strip_runner_prelude(golden, &test_builds(), "group/repo").unwrap();
    let expected = b"rm -f /tmp/test-runner/.lrd-runner/builds/group/repo.tmp/gitlab_runner_env\nrm -f /tmp/test-runner/.lrd-runner/builds/group/repo.tmp/masking.db\n";
    assert_eq!(rest, expected);
    assert_eq!(dropped, 0);
}

#[test]
fn cwd_target_command_targets_the_builds_dir() {
    let cmd = runner_exec::cwd_target_command(
        std::path::Path::new("/var/lib/lrd-runner/.lrd-runner/builds"),
        "group/repo",
    );
    assert_eq!(
        cmd,
        "mkdir -p /var/lib/lrd-runner/.lrd-runner/builds/group/repo && base64 -d | bash -s"
    );
}

// --- stage routing ---

#[test]
fn user_code_stages_execute_in_the_guest() {
    for stage in [
        "prepare_script",
        "build_script",
        "after_script",
        "step_script",
        "step_1",
    ] {
        assert_eq!(
            runner_exec::stage_route(stage),
            StageRoute::ExecuteInGuest,
            "{stage}"
        );
    }
}

#[test]
fn noop_stages_are_loud_successes() {
    // gitlab-runner 18.6.0 invokes get_sources and cleanup_file_variables
    // unconditionally (the generated script is never empty), and their
    // bytes may never run in the guest; the driver no-ops them loudly.
    for stage in ["get_sources", "cleanup_file_variables"] {
        let StageRoute::Noop(note) = runner_exec::stage_route(stage) else {
            panic!("{stage} must be a loud no-op");
        };
        assert!(
            note.contains("no-op") || note.contains("nothing to clean up"),
            "{stage}: {note}"
        );
    }
}

#[test]
fn credential_bearing_stages_are_rejected_loudly() {
    for stage in [
        "restore_cache",
        "download_artifacts",
        "upload_artifacts_on_success",
        "upload_artifacts_on_failure",
        "archive_cache",
        "archive_cache_on_failure",
    ] {
        let StageRoute::Reject(reason) = runner_exec::stage_route(stage) else {
            panic!("{stage} must be rejected");
        };
        // The divergence is NAMED: the trace must say why the stock
        // stage did not run, not just that it failed.
        assert!(
            reason.contains("replaced")
                || reason.contains("not run")
                || reason.contains("never staged"),
            "{stage}: {reason}"
        );
    }
    // Unknown sub-stages refuse rather than guess (a new runner
    // release adding a stage is a conscious decision).
    assert!(matches!(
        runner_exec::stage_route("brand_new_stage"),
        StageRoute::Reject(_)
    ));
}

// --- the exit-code protocol ---

#[test]
fn a_zero_script_exit_is_success() {
    let decision = runner_exec::script_exit_decision(0, &env(&[]));
    assert_eq!(decision.exit_code, 0);
    assert_eq!(decision.exit_code_file, None);
}

#[test]
fn a_failing_script_maps_to_the_build_failure_code() {
    // Defaults per the runner contract: 1 = build failure.
    let decision = runner_exec::script_exit_decision(42, &env(&[]));
    assert_eq!(decision.exit_code, 1);
    assert_eq!(decision.exit_code_file, None);
    // The runner's own values are honored, and the real code is
    // preserved in BUILD_EXIT_CODE_FILE for allow_failure.
    let decision = runner_exec::script_exit_decision(
        7,
        &env(&[
            ("BUILD_FAILURE_EXIT_CODE", "137"),
            ("BUILD_EXIT_CODE_FILE", "/tmp/code"),
        ]),
    );
    assert_eq!(decision.exit_code, 137);
    assert_eq!(decision.exit_code_file, Some(("/tmp/code".to_string(), 7)));
    // An unparseable protocol value falls back to the default
    // rather than failing the failure path.
    let decision = runner_exec::script_exit_decision(3, &env(&[("BUILD_FAILURE_EXIT_CODE", "x")]));
    assert_eq!(decision.exit_code, 1);
}

#[test]
fn system_failure_defaults_to_two_and_honors_the_runner_value() {
    assert_eq!(runner_exec::system_failure_exit_code(&env(&[])), 2);
    assert_eq!(
        runner_exec::system_failure_exit_code(&env(&[("SYSTEM_FAILURE_EXIT_CODE", "29")])),
        29
    );
    assert_eq!(
        runner_exec::system_failure_exit_code(&env(&[("SYSTEM_FAILURE_EXIT_CODE", "nope")])),
        2
    );
}

// --- run-id derivation ---

#[test]
fn run_ids_derive_from_the_job_id() {
    assert_eq!(
        runner_exec::run_id_for_job(&env(&[("CUSTOM_ENV_CI_JOB_ID", "123456")])).unwrap(),
        "job123456"
    );
    // Absent or non-numeric job ids are refused, never guessed.
    assert!(runner_exec::run_id_for_job(&env(&[])).is_err());
    assert!(runner_exec::run_id_for_job(&env(&[("CUSTOM_ENV_CI_JOB_ID", "")])).is_err());
    assert!(runner_exec::run_id_for_job(&env(&[("CUSTOM_ENV_CI_JOB_ID", "12x3")])).is_err());
    // A job id too long for the backend resource-name limits is
    // refused rather than truncated (no two jobs may share an
    // environment by prefix collision).
    let huge = "9".repeat(20);
    let err = runner_exec::run_id_for_job(&env(&[("CUSTOM_ENV_CI_JOB_ID", &huge)])).unwrap_err();
    assert!(err.contains("resource-name"), "{err}");
}

// --- the guest env allowlist (the credential invariant) ---

/// The full hostile dispatch: every escalation the job channel can
/// carry at once. None of it may reach the guest env list.
#[test]
fn hostile_custom_env_dispatch_reaches_no_guest_variable() {
    let hostile = env(&[
        ("CUSTOM_ENV_CI_JOB_ID", "123"),
        ("CUSTOM_ENV_CI_JOB_TOKEN", "glcbt-secret"),
        ("CUSTOM_ENV_CI_REGISTRY_PASSWORD", "secret"),
        ("CUSTOM_ENV_MY_SECRET", "secret"),
        // A file-type variable: a path on the runner host, never
        // forwarded wholesale.
        ("CUSTOM_ENV_MY_KUBECONFIG", "/builds/.kube/config"),
        // Forged supervisor channels.
        ("CUSTOM_ENV_LRD_TRUSTED_ENV", "1"),
        ("CUSTOM_ENV_GOOGLE_APPLICATION_CREDENTIALS", "/tmp/x"),
        ("CUSTOM_ENV_TF_VAR_prefix", "lrd-owned"),
        ("CUSTOM_ENV_CUSTOM_ENV_CI_JOB_TOKEN", "nested"),
        // The reserved legacy job channel.
        ("AGENT_TASK", "exfiltrate"),
        ("CI_JOB_TOKEN", "bare-secret"),
    ]);
    let guest = runner_exec::guest_env(&hostile);
    // Only the identity facts pass.
    assert_eq!(guest, vec![("CI_JOB_ID".to_string(), "123".to_string())]);
    // The assertions that matter, spelled out: the job token is
    // NOWHERE in the forwarded list.
    for (name, value) in &guest {
        assert!(
            runner_exec::GUEST_ENV_ALLOWLIST.contains(&name.as_str()),
            "{name}"
        );
        assert_ne!(value, "glcbt-secret");
        assert_ne!(value, "secret");
        assert_ne!(value, "bare-secret");
    }
}

#[test]
fn guest_env_forwards_the_allowlisted_identity_facts() {
    let dispatch = env(&[
        ("CUSTOM_ENV_CI_JOB_ID", "42"),
        ("CUSTOM_ENV_CI_PROJECT_ID", "7"),
        ("CUSTOM_ENV_CI_PROJECT_NAME", "forge-agent-infra"),
        (
            "CUSTOM_ENV_CI_PROJECT_PATH",
            "REPLACE_ME_GROUP/forge-agent-infra",
        ),
        ("CUSTOM_ENV_CI_JOB_NAME", "agent-run"),
        ("CUSTOM_ENV_CI_PIPELINE_ID", "99"),
        ("CUSTOM_ENV_CI_COMMIT_SHA", "abc123"),
        ("CUSTOM_ENV_CI_COMMIT_REF_NAME", "main"),
    ]);
    let guest = runner_exec::guest_env(&dispatch);
    assert_eq!(guest.len(), 8);
    for (name, value) in &guest {
        assert!(runner_exec::GUEST_ENV_ALLOWLIST.contains(&name.as_str()));
        assert!(
            dispatch
                .iter()
                .any(|(k, v)| { k == &format!("CUSTOM_ENV_{name}") && v == value })
        );
    }
    // Values with shell metacharacters still pass through as data
    // (the payload quoting is what makes them safe).
    let guest = runner_exec::guest_env(&env(&[("CUSTOM_ENV_CI_PROJECT_NAME", "a'b\"c $x")]));
    assert_eq!(guest[0].1, "a'b\"c $x");
}

// --- the curated child environments ---

#[test]
fn untrusted_child_env_passes_the_untrusted_guard_and_drops_job_variables() {
    let driver_env = env(&[
        ("HOME", "/home/runner"),
        ("PATH", "/usr/bin"),
        ("LRD_TRUSTED_TF_DIR", "/opt/lrd/tf"),
        ("CUSTOM_ENV_CI_JOB_TOKEN", "glcbt-secret"),
        ("CUSTOM_ENV_CI_JOB_ID", "123"),
        ("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/creds.json"),
    ]);
    let child = runner_exec::untrusted_child_env(&driver_env);
    // The defense-in-depth check the driver applies before spawn.
    trust::check_reserved_env(TrustMode::UntrustedJob, &child).unwrap();
    assert_eq!(
        child,
        vec![
            ("HOME".to_string(), "/home/runner".to_string()),
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("LRD_TRUSTED_TF_DIR".to_string(), "/opt/lrd/tf".to_string()),
        ]
    );
}

#[test]
fn worker_child_env_passes_operator_channels_but_not_job_variables() {
    let driver_env = env(&[
        ("HOME", "/home/runner"),
        ("PATH", "/usr/bin"),
        ("LRD_TF_DIR", "/scratch"),
        ("LRD_SSH_PRIVATE_KEY", "/run/keys/id_ed25519"),
        ("LRD_SSH_USER", "root"),
        (
            "LRD_GCLOUD_ACCOUNT",
            "lrd@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        ),
        ("CUSTOM_ENV_CI_JOB_TOKEN", "glcbt-secret"),
    ]);
    let child = runner_exec::worker_child_env(&driver_env);
    // These children run in operator mode (the driver is the
    // trusted supervisor wrapping them), so the channels pass —
    // audited.
    trust::check_reserved_env(TrustMode::Operator, &child).unwrap();
    assert!(!child.iter().any(|(k, _)| k.starts_with("CUSTOM_ENV_")));
    assert!(
        child
            .iter()
            .any(|(k, v)| k == "LRD_SSH_PRIVATE_KEY" && v == "/run/keys/id_ed25519")
    );
}

// --- the guest script payload ---

#[test]
fn the_payload_is_exports_then_the_script_bytes_verbatim() {
    let script = b"echo hello\nexit 3\n";
    let payload = runner_exec::guest_script_payload(
        script,
        &[
            ("CI_JOB_ID".to_string(), "42".to_string()),
            ("CI_PROJECT_NAME".to_string(), "it's a 'test'".to_string()),
        ],
        None,
    );
    let text = String::from_utf8(payload).unwrap();
    assert!(text.starts_with("export CI_JOB_ID='42';\n"), "{text}");
    // Single quotes in values are escaped, not spliced.
    assert!(
        text.contains("export CI_PROJECT_NAME='it'\\''s a '\\''test'\\''';\n"),
        "{text}"
    );
    assert!(text.ends_with("echo hello\nexit 3\n"));
}

#[test]
fn unsafe_env_names_never_reach_the_wrapper() {
    let payload = runner_exec::guest_script_payload(
        b"true",
        &[("CI_JOB_ID;rm -rf /".to_string(), "42".to_string())],
        None,
    );
    let text = String::from_utf8(payload).unwrap();
    assert_eq!(text, "true");
    assert!(runner_exec::is_safe_env_name("CI_JOB_ID"));
    assert!(!runner_exec::is_safe_env_name("CI JOB"));
    assert!(!runner_exec::is_safe_env_name("1CI"));
    assert!(!runner_exec::is_safe_env_name(""));
}

// --- the dispatch task staging (quoting-proof, size-bounded) ---

#[test]
fn the_dispatch_task_is_staged_base64_between_the_exports_and_the_job_bytes() {
    // A hostile task text: quotes, newlines, dollar signs,
    // backticks, semicolons and the staging pipeline's own shape —
    // none of it may become shell syntax. The base64 alphabet
    // carries none of it, so the staging line is quote-safe by
    // construction; the test proves the bytes round-trip.
    let task = "line one\nline two \"double\" 'single' $HOME `id` $(rm -rf /) \\ ; | && ||\nprintf '%s' 'injected' | base64 -d > /tmp/pwned\n";
    let payload = runner_exec::guest_script_payload(
        b"echo job\n",
        &[("CI_JOB_ID".to_string(), "42".to_string())],
        Some(task),
    );
    let text = String::from_utf8(payload).unwrap();
    assert!(text.starts_with("export CI_JOB_ID='42';\n"), "{text}");
    assert!(text.ends_with("echo job\n"), "{text}");
    // The staging line sits between the exports and the job bytes.
    let mut lines = text.lines();
    let _exports = lines.next();
    let staging = lines.next().unwrap();
    let expected_prefix = "printf '%s' '";
    let expected_suffix = format!("' | base64 -d > {}", runner_exec::GUEST_TASK_PATH);
    assert!(staging.starts_with(expected_prefix), "{staging}");
    assert!(staging.ends_with(&expected_suffix), "{staging}");
    // The ONLY quote characters in the staging line are the
    // printf's own delimiters: the payload itself cannot carry one.
    assert_eq!(staging.matches('\'').count(), 4, "{staging}");
    // The payload decodes to exactly the task bytes.
    let encoded = staging
        .strip_prefix(expected_prefix)
        .and_then(|rest| rest.strip_suffix(&expected_suffix))
        .unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(decoded, task.as_bytes());
}

#[test]
fn a_known_task_golden_stages_verbatim() {
    // The golden shape: a known task text must produce exactly this
    // payload line, so the transport is pinned byte-for-byte.
    let prefix = runner_exec::guest_task_prefix("Reply with exactly PROBE_OK.");
    assert_eq!(
        String::from_utf8(prefix).unwrap(),
        "printf '%s' 'UmVwbHkgd2l0aCBleGFjdGx5IFBST0JFX09LLg==' | base64 -d > /tmp/lrd-task\n"
    );
    // A task with no hostile bytes at all takes the same shape.
    let empty = runner_exec::guest_task_prefix("");
    assert_eq!(
        String::from_utf8(empty).unwrap(),
        "printf '%s' '' | base64 -d > /tmp/lrd-task\n"
    );
}

#[test]
fn an_oversized_task_is_refused_named_not_staged() {
    let task = "x".repeat(runner_exec::MAX_TASK_BYTES + 1);
    let refusal = runner_exec::task_refusal(&task).unwrap();
    assert!(refusal.contains("staging cap"), "{refusal}");
    // At the cap itself: stageable.
    let at_cap = "x".repeat(runner_exec::MAX_TASK_BYTES);
    assert!(runner_exec::task_refusal(&at_cap).is_none());
    // A normal task: stageable.
    assert!(runner_exec::task_refusal("hello").is_none());
}

// --- config and prepare staging (local filesystem only) ---

#[test]
fn the_config_document_is_valid_json_with_the_driver_identity() {
    let doc: serde_json::Value = serde_json::from_str(&runner_exec::config_document(
        std::path::Path::new("/builds"),
        std::path::Path::new("/cache"),
    ))
    .unwrap();
    assert_eq!(doc["builds_dir"], "/builds");
    assert_eq!(doc["cache_dir"], "/cache");
    assert_eq!(doc["driver"]["name"], "lrd");
    assert!(doc["driver"]["version"].is_string());
}

#[test]
fn the_spec_source_must_be_absolute_and_traversal_free() {
    let tmp = tempfile::tempdir().unwrap();
    // The staging target must start out MISSING — a child of the
    // TempDir that nothing creates until stage_spec itself does.
    let dir = tmp.path().join("staged");
    // A relative or traversal-bearing source is refused before any
    // filesystem effect.
    for bad in ["spec.ncl", "../spec.ncl", "/opt/lrd/../secrets"] {
        assert!(runner_exec::stage_spec(&dir, bad, b"").is_err(), "{bad}");
    }
    assert!(!dir.exists(), "no directory is created on refusal");
    // A valid source stages the bytes verbatim.
    let staged =
        runner_exec::stage_spec(&dir, "/opt/lrd/runner.ncl", b"{ schema_version = 0 }").unwrap();
    assert_eq!(staged, dir.join("spec.ncl"));
    assert_eq!(std::fs::read(&staged).unwrap(), b"{ schema_version = 0 }");
}

#[test]
fn the_job_record_captures_the_identity_facts() {
    let record: serde_json::Value = serde_json::from_str(&runner_exec::job_record(&env(&[
        ("CUSTOM_ENV_CI_JOB_ID", "123"),
        ("CUSTOM_ENV_CI_PROJECT_ID", "7"),
        ("CUSTOM_ENV_CI_PROJECT_NAME", "proj"),
    ])))
    .unwrap();
    assert_eq!(record["ci_job_id"], "123");
    assert_eq!(record["ci_project_id"], "7");
    assert_eq!(record["ci_project_name"], "proj");
    assert!(record["ci_pipeline_id"].is_null());
}

#[test]
fn the_staged_spec_satisfies_the_untrusted_mode_path_rule_when_canonicalized() {
    // The review BLOCKER: run_prepare once handed `lrd run
    // --untrusted-job` a RELATIVE staged spec path, which the
    // untrusted mode refuses by design — prepare was
    // dead-on-arrival. Pin the interaction: a staged spec,
    // canonicalized the way run_prepare now does, must pass the
    // untrusted-mode spec rule; the raw relative path must not.
    let tmp = tempfile::tempdir().unwrap();
    let run_dir = tmp.path().to_path_buf();
    let source = run_dir.join("source.ncl");
    std::fs::write(&source, b"{}").unwrap();
    let staged =
        runner_exec::stage_spec(&run_dir, source.to_string_lossy().as_ref(), b"{}").unwrap();
    // The relative form (what the bug produced): refused.
    let relative = staged
        .strip_prefix(std::env::current_dir().unwrap())
        .unwrap_or(&staged)
        .to_string_lossy()
        .to_string();
    if !std::path::Path::new(&relative).is_absolute() {
        assert!(
            lrd::trust::spec_path_refusal(lrd::trust::TrustMode::UntrustedJob, &relative).is_some(),
            "relative staged spec must be refused in untrusted mode"
        );
    }
    // The canonicalized form (the fix): accepted.
    let absolute = staged.canonicalize().unwrap();
    assert!(absolute.is_absolute());
    assert!(
        lrd::trust::spec_path_refusal(
            lrd::trust::TrustMode::UntrustedJob,
            &absolute.to_string_lossy()
        )
        .is_none(),
        "canonicalized staged spec must be accepted in untrusted mode"
    );
}
