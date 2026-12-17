//! Hostile-branch acceptance tests for the supervisor trust
//! boundary (runner-pivot phase 0.5, design §2): a hostile MR on
//! the project attempts each escalation the design names —
//! reserved-variable injection into the supervisor environment,
//! spec-path escape (traversal, checkout-relative resolution), and
//! tf-dir substitution (the claimed checkout supplying its own
//! executor code). Each attempt must FAIL CLOSED with an error
//! naming the trust boundary.
//!
//! Pure argv/env-as-data tests per the testing contract: the guard
//! functions take the environment as a slice, so no subprocesses
//! and no process-global env mutation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use lrd::run::{self, RunArgs};
use lrd::trust::{self, TrustMode};

fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

// --- reserved-name classification ---

#[test]
fn reserved_names_cover_the_supervisor_namespaces() {
    for name in [
        "LRD_TF_DIR",
        "LRD_SSH_PRIVATE_KEY",
        "LRD_RUN_GENERATION",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CLOUD_PROJECT",
        "CLOUDSDK_CORE_PROJECT",
        "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
        "TF_VAR_foo",
        "TF_PLUGIN_CACHE_DIR",
    ] {
        assert!(trust::is_reserved_name(name), "{name}");
    }
    // Job-shaped variables are DATA, not reserved: they ride the
    // job channel and must be refused for other reasons (phase 1),
    // not by this guard.
    for name in [
        "AGENT_TASK",
        "AGENT_RUN_ID",
        "AGENT_COORDINATOR_SSH_KEY",
        "AGENT_HOMEGIT_URL",
        "CI_JOB_ID",
        "PATH",
        "HOME",
    ] {
        assert!(!trust::is_reserved_name(name), "{name}");
    }
    // The job channel itself is reserved now (runner pivot phase 1):
    // a gitlab-runner custom-executor driver receives every CI
    // variable — including secret values — as CUSTOM_ENV_*, so the
    // prefix must be refused by the supervisor guard and stripped +
    // re-checked by any forwarding decision (runner_exec.rs does).
    for name in [
        "CUSTOM_ENV_CI_JOB_TOKEN",
        "CUSTOM_ENV_CI_JOB_ID",
        "CUSTOM_ENV_LRD_TRUSTED_ENV",
        "CUSTOM_ENV_GOOGLE_APPLICATION_CREDENTIALS",
        "CUSTOM_ENV_CUSTOM_ENV_CI_JOB_TOKEN",
    ] {
        assert!(trust::is_reserved_name(name), "{name}");
    }
    // The contract constants are part of the CI surface: keep them
    // stable.
    assert_eq!(trust::TRUSTED_ENV_OPT_IN, "LRD_TRUSTED_ENV");
    assert_eq!(trust::UNTRUSTED_JOB_ENV, "LRD_UNTRUSTED_JOB");
    assert_eq!(trust::TRUSTED_TF_DIR_ENV, "LRD_TRUSTED_TF_DIR");
}

// --- mode resolution ---

#[test]
fn mode_resolution_from_env_and_flag() {
    use TrustMode::{Operator, TrustedOptIn, UntrustedJob};
    assert_eq!(TrustMode::from_env(&env(&[]), false), Operator);
    assert_eq!(
        TrustMode::from_env(&env(&[("LRD_SSH_USER", "root")]), false),
        Operator
    );
    // The argv flag and the env selector are equivalent.
    assert_eq!(TrustMode::from_env(&env(&[]), true), UntrustedJob);
    assert_eq!(
        TrustMode::from_env(&env(&[(trust::UNTRUSTED_JOB_ENV, "1")]), false),
        UntrustedJob
    );
    // The explicit operator opt-in wins over the untrusted
    // selectors: it is the supervisor's own assertion.
    assert_eq!(
        TrustMode::from_env(&env(&[(trust::TRUSTED_ENV_OPT_IN, "1")]), true),
        TrustedOptIn
    );
    assert_eq!(
        TrustMode::from_env(
            &env(&[
                (trust::TRUSTED_ENV_OPT_IN, "1"),
                (trust::UNTRUSTED_JOB_ENV, "1"),
            ]),
            false
        ),
        TrustedOptIn
    );
    // Only the exact value "1" opts in — anything else is data.
    assert_eq!(
        TrustMode::from_env(&env(&[(trust::TRUSTED_ENV_OPT_IN, "0")]), false),
        Operator
    );
    assert_eq!(
        TrustMode::from_env(&env(&[(trust::UNTRUSTED_JOB_ENV, "yes")]), true),
        UntrustedJob
    );
}

// --- escalation 1: reserved-variable injection ---

#[test]
fn operator_mode_refuses_non_channel_reserved_variables() {
    // A hostile branch cannot set job variables on a branch-push
    // pipeline, but ANY merge of job-shaped data into the
    // supervisor env is the escalation; the guard makes the
    // boundary visible. Operator mode refuses everything reserved
    // outside the designed per-invocation channels.
    let err = trust::check_reserved_env(
        TrustMode::Operator,
        &env(&[
            ("AGENT_TASK", "harmless job text"),
            ("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/attacker-creds.json"),
            ("CLOUDSDK_CORE_PROJECT", "attacker-project"),
            ("TF_VAR_prefix", "lrd-evil-"),
            ("TF_PLUGIN_CACHE_DIR", "/tmp/evil-cache"),
        ]),
    )
    .unwrap_err();
    let msg = err.to_string();
    for offender in [
        "GOOGLE_APPLICATION_CREDENTIALS",
        "CLOUDSDK_CORE_PROJECT",
        "TF_VAR_prefix",
        "TF_PLUGIN_CACHE_DIR",
    ] {
        assert!(msg.contains(offender), "{msg}");
    }
    // The refusal explains WHY and names the escape hatch.
    assert!(msg.contains("trusted state"), "{msg}");
    assert!(msg.contains("LRD_TRUSTED_ENV=1"), "{msg}");
    // Values are NEVER echoed — a reserved variable is presumed to
    // hold credentials.
    assert!(!msg.contains("attacker"), "{msg}");
}

#[test]
fn operator_mode_passes_the_designed_channels_audited() {
    // The operator channels (CI's per-run keypair, gcloud account,
    // scratch override, the cleanup child's fence) pass, and the
    // return value is the audit list: names only.
    let audit = trust::check_reserved_env(
        TrustMode::Operator,
        &env(&[
            ("LRD_SSH_PUBLIC_KEY", "ssh-ed25519 AAAA... lrd-ci"),
            ("LRD_SSH_PRIVATE_KEY", "/tmp/lrd_ci_ssh_key"),
            ("LRD_SSH_USER", "root"),
            ("LRD_GCLOUD_ACCOUNT", "sa@project"),
            ("LRD_TF_DIR", "/scratch"),
            ("LRD_RUN_GENERATION", "g1"),
            ("AGENT_TASK", "job text"),
        ]),
    )
    .unwrap();
    assert_eq!(
        audit,
        vec![
            "LRD_GCLOUD_ACCOUNT".to_string(),
            "LRD_RUN_GENERATION".to_string(),
            "LRD_SSH_PRIVATE_KEY".to_string(),
            "LRD_SSH_PUBLIC_KEY".to_string(),
            "LRD_SSH_USER".to_string(),
            "LRD_TF_DIR".to_string(),
        ]
    );
}

#[test]
fn trusted_opt_in_allows_everything_but_audits_it() {
    // The CI job (today's trusted supervisor) mints WIF credentials
    // into GOOGLE_APPLICATION_CREDENTIALS: with the explicit opt-in
    // that is allowed — and the audit list names every reserved
    // variable that crossed, so the merge is never silent.
    let audit = trust::check_reserved_env(
        TrustMode::TrustedOptIn,
        &env(&[
            (
                "GOOGLE_APPLICATION_CREDENTIALS",
                "/tmp/provisioner_adc.json",
            ),
            (
                "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
                "/tmp/provisioner_adc.json",
            ),
            ("CLOUDSDK_CORE_PROJECT", "REPLACE_ME_PROJECT"),
            ("LRD_SSH_USER", "root"),
        ]),
    )
    .unwrap();
    assert_eq!(audit.len(), 4, "{audit:?}");
    assert!(audit.contains(&"GOOGLE_APPLICATION_CREDENTIALS".to_string()));
}

#[test]
fn untrusted_mode_refuses_even_the_operator_channels() {
    // The full inversion: in untrusted-job mode a claimed job has NO
    // legitimate env channel at all — the runner passes per-run
    // facts as structured inputs, not inherited variables. Even
    // LRD_SSH_PRIVATE_KEY is refused (a job supplying its own key
    // path is exactly the injection).
    let err = trust::check_reserved_env(
        TrustMode::UntrustedJob,
        &env(&[
            ("LRD_SSH_PRIVATE_KEY", "/tmp/job_key"),
            ("LRD_TF_DIR", "/job/scratch"),
            ("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/creds.json"),
        ]),
    )
    .unwrap_err();
    let msg = err.to_string();
    for offender in [
        "LRD_SSH_PRIVATE_KEY",
        "LRD_TF_DIR",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ] {
        assert!(msg.contains(offender), "{msg}");
    }
    // The operator-designated tf location and the mode selectors
    // themselves stay allowed — they are the supervisor's channels,
    // set at job-variable precedence a pipeline cannot reach.
    let audit = trust::check_reserved_env(
        TrustMode::UntrustedJob,
        &env(&[
            (trust::TRUSTED_TF_DIR_ENV, "/opt/lrd/tf"),
            (trust::UNTRUSTED_JOB_ENV, "1"),
            (trust::TRUSTED_ENV_OPT_IN, "0"),
        ]),
    )
    .unwrap();
    assert_eq!(
        audit,
        vec![
            "LRD_TRUSTED_ENV".to_string(),
            "LRD_TRUSTED_TF_DIR".to_string(),
            "LRD_UNTRUSTED_JOB".to_string(),
        ]
    );
}

#[test]
fn a_clean_environment_passes_in_every_mode() {
    for mode in [
        TrustMode::Operator,
        TrustMode::TrustedOptIn,
        TrustMode::UntrustedJob,
    ] {
        let rejected =
            trust::check_reserved_env(mode, &env(&[("AGENT_TASK", "x"), ("PATH", "/bin")]))
                .unwrap();
        assert!(rejected.is_empty(), "nothing rejected: {rejected:?}");
    }
}

// --- escalation 2: spec-path escape ---

#[test]
fn spec_path_traversal_is_refused_in_every_mode() {
    for mode in [
        TrustMode::Operator,
        TrustMode::TrustedOptIn,
        TrustMode::UntrustedJob,
    ] {
        for hostile in [
            "../staged-spec.ncl",
            "environments/../../../etc/passwd",
            "/tmp/../../escape.ncl",
            "a/..",
        ] {
            let refusal = trust::spec_path_refusal(mode, hostile)
                .unwrap_or_else(|| panic!("{mode:?} accepted spec path {hostile:?}"));
            assert!(refusal.contains(".."), "{refusal}");
        }
    }
}

#[test]
fn untrusted_mode_requires_an_absolute_staged_spec() {
    // A relative spec resolves against the caller's cwd — the
    // claimed checkout. In untrusted mode the runner stages the
    // spec itself and passes an absolute path; the checkout
    // relative default (`environments/ssh-poc.ncl`) must be
    // refused.
    let refusal = trust::spec_path_refusal(TrustMode::UntrustedJob, "environments/ssh-poc.ncl")
        .expect("checkout-relative spec must be refused");
    assert!(refusal.contains("absolute"), "{refusal}");
    assert!(refusal.contains("claimed checkout"), "{refusal}");
    // The operator modes keep today's behavior: relative is fine.
    for mode in [TrustMode::Operator, TrustMode::TrustedOptIn] {
        assert!(trust::spec_path_refusal(mode, "environments/ssh-poc.ncl").is_none());
    }
    // An absolute, traversal-free path passes everywhere.
    for mode in [
        TrustMode::Operator,
        TrustMode::TrustedOptIn,
        TrustMode::UntrustedJob,
    ] {
        assert!(trust::spec_path_refusal(mode, "/run/lrd/job-42/spec.ncl").is_none());
    }
}

// --- escalation 3: tf-dir substitution ---

#[test]
fn untrusted_mode_refuses_a_caller_named_tf_dir() {
    // The tf module is the executor implementation: a claimed
    // checkout supplying its own (via --tf-dir, however innocent it
    // looks) is the privilege-escalation path the design names.
    for hostile in ["infra/ssh-poc", "/tmp/evil-tf"] {
        let refusal = trust::tf_dir_refusal(TrustMode::UntrustedJob, Some(hostile))
            .unwrap_or_else(|| panic!("untrusted mode accepted --tf-dir {hostile:?}"));
        assert!(refusal.contains("executor implementation"), "{refusal}");
        assert!(refusal.contains("LRD_TRUSTED_TF_DIR"), "{refusal}");
    }
    // Traversal is refused even for the trusted caller: a tf dir
    // must be named directly (and in untrusted mode the traversal
    // refusal fires first — either way it fails closed).
    for mode in [
        TrustMode::Operator,
        TrustMode::TrustedOptIn,
        TrustMode::UntrustedJob,
    ] {
        let refusal =
            trust::tf_dir_refusal(mode, Some("infra/../evil-tf")).expect("traversal refused");
        assert!(refusal.contains(".."), "{refusal}");
    }
    // Ordinary operator use is unchanged: the named dir and the
    // default both pass.
    for mode in [TrustMode::Operator, TrustMode::TrustedOptIn] {
        assert!(trust::tf_dir_refusal(mode, Some("infra/ssh-poc")).is_none());
        assert!(trust::tf_dir_refusal(mode, None).is_none());
    }
}

#[test]
fn trusted_tf_dir_resolution_prefers_the_operator_designation() {
    // The env designation wins, and must be unambiguous.
    assert_eq!(
        trust::resolve_trusted_tf_dir(Some("/opt/lrd/tf"), Path::new("/usr/bin/lrd")).unwrap(),
        Path::new("/opt/lrd/tf")
    );
    for hostile in ["relative/tf", "/opt/lrd/../evil", ""] {
        let err =
            trust::resolve_trusted_tf_dir(Some(hostile), Path::new("/usr/bin/lrd")).unwrap_err();
        assert!(err.to_string().contains("absolute"), "{err}");
    }
    // Without the env: the built-in location next to the binary —
    // operator-installed, never checkout-relative.
    assert_eq!(
        trust::resolve_trusted_tf_dir(None, Path::new("/usr/bin/lrd")).unwrap(),
        Path::new("/usr/bin/lrd-tf")
    );
    assert_eq!(
        trust::resolve_trusted_tf_dir(None, Path::new("/opt/lrd/bin/lrd")).unwrap(),
        Path::new("/opt/lrd/bin/lrd-tf")
    );
}

use std::path::Path;

// --- escalation 4: the argv surface (parse) ---

#[test]
fn run_argv_accepts_the_untrusted_job_flag() {
    let parsed = run::parse_args(&owned(&["--untrusted-job"])).unwrap();
    assert!(parsed.untrusted_job);
    let parsed = run::parse_args(&owned(&["a.ncl", "--untrusted-job", "--detach"])).unwrap();
    assert!(parsed.untrusted_job && parsed.detach);
    assert!(!run::parse_args(&owned(&["a.ncl"])).unwrap().untrusted_job);
    // The tf dir stays optional at parse time; the mode check
    // happens in run_run.
    assert_eq!(
        run::parse_args(&owned(&["--untrusted-job"])).unwrap(),
        RunArgs {
            spec: None,
            run_id: None,
            tf_dir: None,
            detach: false,
            untrusted_job: true,
            lease_ttl: None,
        }
    );
}

/// A full simulated hostile-branch dispatch: the job tries every
/// codeable escalation at once. Each must fail closed — the guard
/// reports the FIRST refusal, and no combination of the hostile
/// inputs produces a pass.
#[test]
fn the_full_hostile_dispatch_fails_closed() {
    let hostile_env = env(&[
        ("AGENT_TASK", "exfiltrate"),
        ("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/attacker.json"),
        ("LRD_SSH_PRIVATE_KEY", "/tmp/attacker_key"),
        ("TF_VAR_prefix", "lrd-owned-"),
    ]);
    let mode = TrustMode::from_env(&hostile_env, true);
    assert_eq!(mode, TrustMode::UntrustedJob);
    // The environment injection is refused outright.
    let msg = trust::check_reserved_env(mode, &hostile_env)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("GOOGLE_APPLICATION_CREDENTIALS"), "{msg}");
    assert!(msg.contains("LRD_SSH_PRIVATE_KEY"), "{msg}");
    // The spec escape is refused: checkout-relative AND traversal.
    assert!(trust::spec_path_refusal(mode, "environments/ssh-poc.ncl").is_some());
    assert!(trust::spec_path_refusal(mode, "../runner-pivot.ncl").is_some());
    // The tf substitution is refused, and the trusted source is the
    // operator designation — never the checkout.
    assert!(trust::tf_dir_refusal(mode, Some("infra/ssh-poc")).is_some());
    assert_eq!(
        trust::resolve_trusted_tf_dir(Some("/opt/lrd/tf"), Path::new("/usr/bin/lrd")).unwrap(),
        Path::new("/opt/lrd/tf")
    );
}

/// A hostile gitlab-runner custom-executor dispatch: the job's
/// variables arrive as `CUSTOM_ENV_*` — including a forged
/// trusted-opt-in — and must be refused by the supervisor guard in
/// untrusted mode (the runner-exec driver strips and re-checks each
/// one before forwarding anything; see `tests/runner_exec.rs`).
#[test]
fn hostile_custom_env_dispatch_fails_closed() {
    let hostile_env = env(&[
        ("CUSTOM_ENV_CI_JOB_ID", "1234"),
        ("CUSTOM_ENV_CI_JOB_TOKEN", "glcbt-attacker"),
        ("CUSTOM_ENV_LRD_TRUSTED_ENV", "1"),
    ]);
    let mode = TrustMode::from_env(&hostile_env, true);
    assert_eq!(mode, TrustMode::UntrustedJob);
    let msg = trust::check_reserved_env(mode, &hostile_env)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("CUSTOM_ENV_CI_JOB_TOKEN"), "{msg}");
    assert!(msg.contains("CUSTOM_ENV_LRD_TRUSTED_ENV"), "{msg}");
    // The forged opt-in never resolves to trusted mode: only the
    // unprefixed LRD_TRUSTED_ENV does.
    assert_ne!(
        TrustMode::from_env(&hostile_env, false),
        TrustMode::TrustedOptIn
    );
}

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}
