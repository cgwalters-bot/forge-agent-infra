//! The `runner-exec` subcommand: the gitlab-runner custom-executor
//! driver (runner-pivot phase 1).
//!
//! One binary, four argv-distinguished entrypoints, wired into a
//! project-locked custom-executor runner's `[runners.custom]` section
//! (`config_exec`/`prepare_exec`/`run_exec`/`cleanup_exec` all point
//! at the same installed `lrd`; see docs/runner-setup.md and
//! docs/research/executor-integration-check.md for the verified
//! contract). The runner daemon owns the coordinator conversation —
//! job claim, heartbeats, trace upload, cancellation via SIGTERM to
//! the driver's process group — and this driver owns the environment
//! lifecycle: provision per job, ship each generated sub-stage
//! script's BYTES into the dev VM and execute them there, tear down.
//!
//! # The credential invariant (LAW)
//!
//! No forge credential reaches the guest. Every CI variable —
//! including secret values like `CI_JOB_TOKEN` — arrives in this
//! process's environment as `CUSTOM_ENV_*` (the prefix is RESERVED,
//! see [`crate::trust::RESERVED_PREFIXES`]), and the job token also
//! sits in `JOB_RESPONSE_FILE`. All of that stays trusted-side: the
//! guest script runs with a MINIMAL env — the sshd login defaults
//! (PATH, HOME) plus exactly the variables on
//! [`GUEST_ENV_ALLOWLIST`], each re-checked against the reserved
//! namespaces after the `CUSTOM_ENV_` prefix is stripped. The
//! sub-stages that would need the token IN the guest (checkout,
//! cache, artifact helpers) are not run at all — they are REJECTED
//! with a named divergence (see [`stage_route`]).
//!
//! Job-derived content reaches the trusted host as DATA only: the
//! generated sub-stage scripts are read as bytes and shipped
//! base64-wrapped over the iap-ssh stdin channel (the proven
//! quoting-proof transport from the agent-run flow), never sourced
//! or evaluated host-side.
//!
//! # The dispatch lane additions (same law)
//!
//! A runner-lane dispatch (the `dispatch` job) carries its task
//! text as the `CUSTOM_ENV_AGENT_TASK` job variable — trusted-side
//! DATA, staged into the guest as a FILE ([`GUEST_TASK_PATH`])
//! over the same SSH channel that ships the script bytes, never as
//! a guest environment variable (the allowlist is unchanged: eight
//! identity facts). Publication is the mirror image: cleanup
//! collects the guest's safe-outputs, destroys the VM, and then —
//! host-side only, in [`crate::runner_publish`] — gates and
//! publishes them with the scoped token that never left the
//! driver's environment.
//!
//! # Testing contract
//!
//! Everything decision-shaped is pure data in, decision out (argv
//! parsing, stage routing, the env allowlist, the exit-code
//! protocol, run-id derivation, the curated child environments);
//! the tests drive those as data. The real-effect runners
//! (subprocess spawns, iap-ssh sessions, filesystem staging) are
//! verified by real runs, never faked — same rule as `run.rs`.

use base64::Engine as _;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::cli::{self, IapSshArgs};
use crate::run;
use crate::trust::{self, TrustMode};
use crate::worker;

/// The prefix gitlab-runner puts on every CI variable it passes to
/// a custom-executor driver stage. Reserved in
/// [`crate::trust::RESERVED_PREFIXES`]: the driver reads specific
/// values as identity DATA, but the channel itself never transits
/// into a child process or the guest.
pub const CUSTOM_ENV_PREFIX: &str = "CUSTOM_ENV_";

/// The driver's run-root, relative to the daemon's working
/// directory: holds the per-job staged spec, the job identity
/// record, and the config-stage `builds_dir`/`cache_dir` (which the
/// runner requires to be statable but this driver never executes
/// anything in — job code runs in the dev VM).
pub const RUNNER_RUNS_DIR: &str = ".lrd-runner";

/// Environment variable naming the operator-designated environment
/// spec for runner jobs (an absolute path). This is DRIVER
/// configuration, read from the gitlab-runner daemon's own
/// environment — job variables can only arrive as `CUSTOM_ENV_*`
/// (reserved), so a claimed job cannot substitute the spec. The
/// staged copy the driver makes for `lrd run --untrusted-job` is
/// what actually gets resolved.
pub const RUNNER_SPEC_ENV: &str = "LRD_RUNNER_SPEC";

/// The exit-code protocol variables gitlab-runner sets for every
/// stage (executor docs, "Error handling"): `BUILD_FAILURE_EXIT_CODE`
/// marks the job failed (`allow_failure` applies),
/// `SYSTEM_FAILURE_EXIT_CODE` marks the INFRASTRUCTURE failed (the
/// runner retries prepare 3x), and `BUILD_EXIT_CODE_FILE` names a
/// file the driver writes the script's real exit code to so
/// `allow_failure` can see it.
pub const BUILD_FAILURE_EXIT_CODE_ENV: &str = "BUILD_FAILURE_EXIT_CODE";
/// See [`BUILD_FAILURE_EXIT_CODE_ENV`].
pub const SYSTEM_FAILURE_EXIT_CODE_ENV: &str = "SYSTEM_FAILURE_EXIT_CODE";
/// See [`BUILD_FAILURE_EXIT_CODE_ENV`].
pub const BUILD_EXIT_CODE_FILE_ENV: &str = "BUILD_EXIT_CODE_FILE";

/// gitlab-runner's documented default for
/// [`BUILD_FAILURE_EXIT_CODE_ENV`] when unset.
pub const DEFAULT_BUILD_FAILURE_EXIT_CODE: u8 = 1;
/// gitlab-runner's documented default for
/// [`SYSTEM_FAILURE_EXIT_CODE_ENV`] when unset (2 = system failure).
pub const DEFAULT_SYSTEM_FAILURE_EXIT_CODE: u8 = 2;

/// The `CUSTOM_ENV_CI_JOB_ID` variable: the job identity the run id
/// is derived from. Runner-provided on the trusted side (the
/// daemon's coordinator conversation is authenticated), so it is
/// trusted identity input — unlike `CI_*`-shaped STRINGS inside the
/// job's own variable set, which are claimed content.
pub const JOB_ID_ENV: &str = "CUSTOM_ENV_CI_JOB_ID";

/// The single allowlist of `CUSTOM_ENV_` variables forwarded into
/// the guest, as the job's user-facing environment. The rule (the
/// runner-pivot credential invariant): identity FACTS are safe
/// data — job id, project, commit — and everything else stays
/// trusted-side, because any other `CI_*` name can be a secret
/// (`CI_JOB_TOKEN`, `CI_REGISTRY_PASSWORD`, masked and unmasked job
/// variables) and a job variable must never be able to name itself
/// onto this list. File-type variables are paths on the runner host
/// and are never forwarded. Additions require a trust review, not
/// just a user need.
pub const GUEST_ENV_ALLOWLIST: [&str; 8] = [
    "CI_JOB_ID",
    "CI_JOB_NAME",
    "CI_PIPELINE_ID",
    "CI_PROJECT_ID",
    "CI_PROJECT_NAME",
    "CI_PROJECT_PATH",
    "CI_COMMIT_SHA",
    "CI_COMMIT_REF_NAME",
];

/// Variables passed through to the `lrd run --detach
/// --untrusted-job` child (prepare). Deliberately tiny: untrusted
/// mode refuses every reserved variable except the trusted-tf-dir
/// designation, and credentials ride the runner host's ambient ADC
/// well-known path, not the environment.
const UNTRUSTED_CHILD_PASSTHROUGH: [&str; 3] = ["HOME", "PATH", "LRD_TRUSTED_TF_DIR"];

/// Variables passed through to the worker-subcommand children
/// (`lrd outputs`, `lrd destroy`) in cleanup. These run in operator
/// mode (the driver is the trusted supervisor wrapping them), so
/// the operator-owned channels — the scratch override and the iap-ssh
/// SSH key/account contract — pass, audited. Nothing `CUSTOM_ENV_*`
/// ever does: the passthrough is by exact name only.
const WORKER_CHILD_PASSTHROUGH: [&str; 7] = [
    "HOME",
    "PATH",
    "LRD_TF_DIR",
    "LRD_SSH_PUBLIC_KEY",
    "LRD_SSH_PRIVATE_KEY",
    "LRD_SSH_USER",
    "LRD_GCLOUD_ACCOUNT",
];

/// The job variable carrying a runner-lane dispatch's task text
/// (trusted-side DATA; the token-bearing variables that ride a
/// dispatch stay just as trusted-side). The driver stages the TEXT
/// into the guest as a file — never as a guest env var — because
/// the guest env allowlist is closed by law.
pub const TASK_ENV: &str = "CUSTOM_ENV_AGENT_TASK";

/// Where the driver stages the dispatch task text inside the
/// guest, over the same SSH channel that ships the script bytes
/// (see [`guest_task_prefix`]). The committed guest script
/// (scripts/dispatch-agent.sh) reads it here; the two must move
/// together.
pub const GUEST_TASK_PATH: &str = "/tmp/lrd-task";

/// The dispatch task size bound. The task text rides EVERY executed
/// sub-stage's payload (idempotently), so an unbounded task would
/// bloat them all; the narrow bridge already caps its tasks at 4000
/// characters — this is the coarse backstop for the other dispatch
/// paths, not a semantic limit.
pub const MAX_TASK_BYTES: usize = 64 * 1024;

// --- argument parsing (pure) ---

/// The parsed `lrd runner-exec` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerExecCommand {
    /// `config`: emit the `config_exec` JSON.
    Config,
    /// `prepare`: provision the job's environment.
    Prepare,
    /// `run <script-path> <stage-name>`: execute one sub-stage.
    Run {
        /// Path of the runner-generated script (read as bytes).
        script: String,
        /// The sub-stage name (see [`stage_route`]).
        stage: String,
    },
    /// `cleanup`: collect safe-outputs and tear down.
    Cleanup,
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerExecParseError {
    /// The user asked for help.
    HelpRequested,
    /// An unknown subcommand (or no subcommand at all).
    UnknownSubcommand(String),
    /// A known subcommand with the wrong argument count.
    WrongArity {
        /// The subcommand.
        sub: &'static str,
        /// The correct shape, for the usage message.
        usage: &'static str,
    },
}

impl std::fmt::Display for RunnerExecParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownSubcommand(sub) => write!(f, "unknown subcommand {sub:?}"),
            Self::WrongArity { sub, usage } => {
                write!(f, "{sub:?} takes the form: lrd runner-exec {usage}")
            }
        }
    }
}

/// Parse the argument list following `runner-exec`. The shapes are
/// exactly the gitlab-runner invocations: `config`/`prepare`/
/// `cleanup` take no arguments, `run` takes the script path and the
/// sub-stage name the runner appends.
///
/// # Errors
///
/// [`RunnerExecParseError::HelpRequested`] asks the caller to print
/// usage; the others are argv errors (exit 2 territory for a human,
/// but the runner only ever invokes the documented shapes).
pub fn parse_args(args: &[String]) -> Result<RunnerExecCommand, RunnerExecParseError> {
    let Some(sub) = args.first() else {
        return Err(RunnerExecParseError::UnknownSubcommand(String::new()));
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => Err(RunnerExecParseError::HelpRequested),
        "config" => subcommand_no_args("config", args, RunnerExecCommand::Config),
        "prepare" => subcommand_no_args("prepare", args, RunnerExecCommand::Prepare),
        "cleanup" => subcommand_no_args("cleanup", args, RunnerExecCommand::Cleanup),
        "run" => {
            if args.len() == 3 {
                Ok(RunnerExecCommand::Run {
                    script: args[1].clone(),
                    stage: args[2].clone(),
                })
            } else {
                Err(RunnerExecParseError::WrongArity {
                    sub: "run",
                    usage: "run <script-path> <stage-name>",
                })
            }
        }
        other => Err(RunnerExecParseError::UnknownSubcommand(other.to_string())),
    }
}

/// The no-argument subcommands (`config`/`prepare`/`cleanup`): the
/// runner invokes them bare; anything else is a wrong-arity error.
fn subcommand_no_args(
    sub: &'static str,
    args: &[String],
    command: RunnerExecCommand,
) -> Result<RunnerExecCommand, RunnerExecParseError> {
    if args.len() == 1 {
        Ok(command)
    } else {
        Err(RunnerExecParseError::WrongArity { sub, usage: sub })
    }
}

// --- identity (pure) ---

/// The environment's value for `name`, when present.
#[must_use]
pub fn env_value(env: &[(String, String)], name: &str) -> Option<String> {
    env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

/// Derive the run id from the job id: `job<CI_JOB_ID>`. The job id
/// is runner-provided identity (trusted side); the derived run id
/// must still pass the resolver's resource-name rule (it becomes
/// GCP resource names), which also bounds it to
/// [`crate::resolve::MAX_RUN_ID_LEN`] — a job id longer than 13
/// digits (or non-numeric) is refused rather than truncated, so two
/// jobs can never share an environment by prefix collision.
///
/// # Errors
///
/// A message naming the rule when the job id is absent from the
/// env, non-numeric, or yields a run id outside the resolver's
/// rule.
pub fn run_id_for_job(env: &[(String, String)]) -> Result<String, String> {
    let Some(job_id) = env_value(env, JOB_ID_ENV).filter(|v| !v.is_empty()) else {
        return Err(format!(
            "{JOB_ID_ENV} is not set: gitlab-runner passes the job id to every \
             stage; without it the driver cannot derive the run id"
        ));
    };
    if !job_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{JOB_ID_ENV}={job_id:?} is not a positive integer job id"
        ));
    }
    let run_id = format!("job{job_id}");
    if !crate::resolve::is_valid_run_id(&run_id) {
        return Err(format!(
            "the run id derived from {JOB_ID_ENV}={job_id:?} ({run_id:?}) is \
             outside the resolver's rule (1-{} lowercase RFC-1035 label): the \
             job id is too long for the backend resource-name limits",
            crate::resolve::MAX_RUN_ID_LEN
        ));
    }
    Ok(run_id)
}

// --- the guest environment (pure) ---

/// The job's user-facing environment for guest scripts: the
/// `CUSTOM_ENV_` variables whose STRIPPED name is on
/// [`GUEST_ENV_ALLOWLIST`] and is not reserved-prefixed after the
/// strip (a hostile `CUSTOM_ENV_LRD_TRUSTED_ENV` or
/// `CUSTOM_ENV_CUSTOM_ENV_X` is dropped by that re-check). This is
/// the credential invariant's enforcement point: anything not on the
/// allowlist — `CI_JOB_TOKEN`, registry passwords, file-variable
/// paths, every user-defined secret — stays trusted-side.
#[must_use]
pub fn guest_env(env: &[(String, String)]) -> Vec<(String, String)> {
    env.iter()
        .filter_map(|(k, v)| k.strip_prefix(CUSTOM_ENV_PREFIX).map(|name| (name, v)))
        .filter(|(name, _)| GUEST_ENV_ALLOWLIST.contains(name) && !trust::is_reserved_name(name))
        .map(|(name, v)| ((*name).to_string(), v.clone()))
        .collect()
}

/// The curated environment for the `lrd run --detach
/// --untrusted-job` child: exact-name passthrough only. The pure
/// trust check ([`trust::check_reserved_env`] in untrusted mode) is
/// re-applied by the caller as defense in depth.
#[must_use]
pub fn untrusted_child_env(env: &[(String, String)]) -> Vec<(String, String)> {
    passthrough_env(env, &UNTRUSTED_CHILD_PASSTHROUGH)
}

/// The curated environment for the worker-subcommand children
/// (`lrd outputs`, `lrd destroy`).
#[must_use]
pub fn worker_child_env(env: &[(String, String)]) -> Vec<(String, String)> {
    passthrough_env(env, &WORKER_CHILD_PASSTHROUGH)
}

/// Exact-name passthrough of `names` from `env`.
fn passthrough_env(env: &[(String, String)], names: &[&str]) -> Vec<(String, String)> {
    env.iter()
        .filter(|(k, _)| names.contains(&k.as_str()))
        .cloned()
        .collect()
}

// --- stage routing (pure) ---

/// What `run_exec` does with one sub-stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageRoute {
    /// Ship the script bytes into the dev VM and execute them
    /// there (`prepare_script`, `step_*`, `build_script`, `after_script`).
    ExecuteInGuest,
    /// Refuse the sub-stage with a system failure naming the
    /// divergence: the stock script expects the gitlab-runner
    /// helper binary — and `CI_JOB_TOKEN` — INSIDE the environment,
    /// which the credential invariant forbids.
    Reject(String),
    /// Loud no-op success: the stage is invoked unconditionally by
    /// gitlab-runner (its generated script is never empty, even with
    /// `GIT_STRATEGY: none`) and must never execute — the driver
    /// exits 0 with a named trace note instead. The script bytes
    /// are never read.
    Noop(String),
}

/// The sub-stage policy table. The cache/artifact helper stages
/// are replaced by trusted-side mechanisms (staged OCI
/// input-container, the OCI cache store, trusted-side artifact
/// upload — the last is the known design gap, see the
/// executor-integration check §3.5); running their generated
/// scripts in the guest would put the job token in the guest, so
/// they are rejected loudly instead of silently skipped.
/// `get_sources` and `cleanup_file_variables` are different in kind:
/// gitlab-runner invokes both unconditionally (the generated
/// script is never empty), so they are loud no-op *successes* —
/// the trace says why the stage did nothing, and the job proceeds.
/// Unknown sub-stage names are rejected too — a new runner release
/// adding a stage must be a conscious decision.
#[must_use]
pub fn stage_route(stage: &str) -> StageRoute {
    match stage {
        "prepare_script" | "build_script" | "after_script" => StageRoute::ExecuteInGuest,
        s if s.starts_with("step_") => StageRoute::ExecuteInGuest,
        "get_sources" => StageRoute::Noop(
            "gitlab-runner always generates a get_sources script (stock \
             build stages are unconditional, and GIT_STRATEGY: none only \
             empties the clone, never the stage). Its bytes export \
             CI_JOB_TOKEN and must never run in the guest; sources arrive \
             as digest-pinned OCI input containers, so this stage is a \
             loud no-op success by design"
                .to_string(),
        ),
        "restore_cache" => StageRoute::Reject(
            "cache restore is replaced by the trusted-side OCI cache store; the \
             runner's restore_cache expects the gitlab-runner helper binary and \
             CI_JOB_TOKEN inside the environment"
                .to_string(),
        ),
        "download_artifacts" => StageRoute::Reject(
            "artifact download is not run in the guest: it expects the \
             gitlab-runner helper binary and CI_JOB_TOKEN inside the \
             environment; passed-through artifacts must be staged trusted-side"
                .to_string(),
        ),
        "upload_artifacts_on_success" | "upload_artifacts_on_failure" => StageRoute::Reject(
            "artifact upload is replaced by the trusted-side uploader (the \
             design gap the executor-integration check named): the runner's \
             upload script expects the gitlab-runner helper binary and \
             CI_JOB_TOKEN inside the environment"
                .to_string(),
        ),
        "archive_cache" | "archive_cache_on_failure" => StageRoute::Reject(
            "cache archival is replaced by the trusted-side OCI cache store; \
             the runner's archive script expects the gitlab-runner helper \
             binary and CI_JOB_TOKEN inside the environment"
                .to_string(),
        ),
        "cleanup_file_variables" => StageRoute::Noop(
            "file-type CI variables never reach the guest: the runner \
             materializes them inside its export prelude, which the driver \
             strips wholesale before shipping (CI_JOB_TOKEN included); there \
             is nothing to clean up there; no-op success by design"
                .to_string(),
        ),
        other => StageRoute::Reject(format!(
            "unknown sub-stage {other:?}: this driver predates it; refusing \
             rather than guessing what it should do in the guest"
        )),
    }
}

// --- the exit-code protocol (pure) ---

/// The parsed `SYSTEM_FAILURE_EXIT_CODE` (default
/// [`DEFAULT_SYSTEM_FAILURE_EXIT_CODE`]); an unparseable value
/// falls back to the default rather than failing the failure path.
#[must_use]
pub fn system_failure_exit_code(env: &[(String, String)]) -> u8 {
    exit_code_var(
        env,
        SYSTEM_FAILURE_EXIT_CODE_ENV,
        DEFAULT_SYSTEM_FAILURE_EXIT_CODE,
    )
}

/// The parsed `BUILD_FAILURE_EXIT_CODE` (default
/// [`DEFAULT_BUILD_FAILURE_EXIT_CODE`]).
#[must_use]
pub fn build_failure_exit_code(env: &[(String, String)]) -> u8 {
    exit_code_var(
        env,
        BUILD_FAILURE_EXIT_CODE_ENV,
        DEFAULT_BUILD_FAILURE_EXIT_CODE,
    )
}

fn exit_code_var(env: &[(String, String)], name: &str, default: u8) -> u8 {
    env_value(env, name)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The decision for one executed sub-stage's exit: the process exit
/// code to return, and the `BUILD_EXIT_CODE_FILE` write (path +
/// the script's real exit code) that preserves the code for
/// `allow_failure`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageExitDecision {
    /// The exit code this process returns.
    pub exit_code: u8,
    /// `(path, code)` to write to `BUILD_EXIT_CODE_FILE`, when the
    /// runner set it and the script failed.
    pub exit_code_file: Option<(String, i32)>,
}

/// Map a guest script's exit code through the runner's protocol:
/// zero passes through as success; a nonzero code becomes
/// `BUILD_FAILURE_EXIT_CODE` with the real code written to
/// `BUILD_EXIT_CODE_FILE` when that is set.
#[must_use]
pub fn script_exit_decision(script_exit: i32, env: &[(String, String)]) -> StageExitDecision {
    if script_exit == 0 {
        return StageExitDecision {
            exit_code: 0,
            exit_code_file: None,
        };
    }
    StageExitDecision {
        exit_code: build_failure_exit_code(env),
        exit_code_file: env_value(env, BUILD_EXIT_CODE_FILE_ENV).map(|path| (path, script_exit)),
    }
}

// --- the guest script payload (pure) ---

/// Single-quote `value` for a POSIX shell: safe for any byte
/// sequence a variable value can carry.
#[must_use]
pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Whether `name` is a safe environment-variable name to emit into
/// the guest wrapper (`[A-Za-z_][A-Za-z0-9_]*`): the allowlist
/// already guarantees this, the check is defense in depth.
#[must_use]
pub fn is_safe_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The bytes piped into `base64 -d | bash -s` on the dev VM: export
/// lines for the allowlisted guest env, then (for a dispatch) the
/// task-staging lines, then the runner-generated script verbatim.
/// The script is never interpreted, spliced, or quoted host-side —
/// its bytes are payload; the task text is base64-wrapped, so no
/// shell layer between here and [`GUEST_TASK_PATH`] can
/// re-interpret a single task byte.
#[must_use]
pub fn guest_script_payload(
    script: &[u8],
    guest_env: &[(String, String)],
    task: Option<&str>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    for (name, value) in guest_env {
        if is_safe_env_name(name) {
            let _ = writeln!(payload, "export {}={};", name, shell_single_quote(value));
        }
    }
    if let Some(task) = task {
        payload.extend_from_slice(&guest_task_prefix(task));
    }
    payload.extend_from_slice(script);
    payload
}

/// The payload lines that stage `task` at [`GUEST_TASK_PATH`] in
/// the guest: base64-wrapped (the alphabet carries no quote,
/// backslash or dollar sign, so the task bytes survive every shell
/// layer between the driver and the file un-re-interpreted — the
/// same quoting-proof transport discipline as the script itself),
/// written to a fixed path BEFORE the job's own bytes run, so the
/// committed guest script can read it there.
#[must_use]
pub fn guest_task_prefix(task: &str) -> Vec<u8> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(task);
    format!("printf '%s' '{encoded}' | base64 -d > {GUEST_TASK_PATH}\n").into_bytes()
}

/// The refusal for a dispatch task the driver will not stage, with
/// the rule named; `None` means the task is stageable.
#[must_use]
pub fn task_refusal(task: &str) -> Option<String> {
    if task.len() > MAX_TASK_BYTES {
        return Some(format!(
            "{TASK_ENV} is {} bytes; the staging cap is {MAX_TASK_BYTES} (the task rides \
             every executed sub-stage's payload — the narrow bridge caps its tasks at 4000 \
             characters, and this is the coarse backstop for the other dispatch paths)",
            task.len()
        ));
    }
    None
}

/// The dispatch task for this job, with the size bound enforced:
/// `Ok(None)` means no task (a non-dispatch job — the payload is
/// byte-identical to the pre-dispatch-lane driver), `Ok(Some)` is
/// the task text to stage, `Err` is the named refusal (a system
/// failure: the dispatch itself is malformed).
fn dispatch_task(env: &[(String, String)]) -> Result<Option<String>, String> {
    let Some(task) = env_value(env, TASK_ENV).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if let Some(refusal) = task_refusal(&task) {
        return Err(refusal);
    }
    Ok(Some(task))
}

// --- config_exec (real effects; local filesystem only) ---

/// The `config_exec` JSON document: per-job `builds_dir`/`cache_dir`
/// (which the driver creates and the runner stats but job code
/// never executes in — execution is in the dev VM) and the driver
/// identity. `job_env` is deliberately absent: every stage derives
/// the run id from `CUSTOM_ENV_CI_JOB_ID` identically, so no
/// per-stage handle needs passing.
#[must_use]
pub fn config_document(builds_dir: &Path, cache_dir: &Path) -> String {
    serde_json::json!({
        "builds_dir": builds_dir.display().to_string(),
        "cache_dir": cache_dir.display().to_string(),
        "driver": {
            "name": "lrd",
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
    .to_string()
}

/// Run the `config` stage: create the run-root's builds/cache
/// directories (the runner requires them statable) and print the
/// config JSON on stdout. A config failure exits nonzero — the
/// runner retries config twice before failing the job.
#[allow(
    clippy::must_use_candidate,
    reason = "a stage entry point is called for its process-wide effects"
)]
pub fn run_config() -> ExitCode {
    let run_root = Path::new(RUNNER_RUNS_DIR);
    let builds = run_root.join("builds");
    let cache = run_root.join("cache");
    for dir in [&builds, &cache] {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!(
                "lrd runner-exec config: cannot create {}: {e}",
                dir.display()
            );
            return ExitCode::from(1);
        }
    }
    // Absolute paths for the runner (relative would resolve against
    // the daemon's cwd anyway, but the docs' shape is absolute).
    // Canonicalize or FAIL this entrypoint — never silently re-emit
    // a relative path (untrusted mode refuses those downstream, and
    // a silent fallback hides the failure mode — review NIT fixed).
    let (builds, cache) = match (builds.canonicalize(), cache.canonicalize()) {
        (Ok(b), Ok(c)) => (b, c),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("lrd runner-exec config: canonicalize failed: {e}");
            return ExitCode::from(1);
        }
    };
    println!("{}", config_document(&builds, &cache));
    ExitCode::SUCCESS
}

// --- prepare_exec (real effects) ---

/// The per-job record written into the run-root next to the staged
/// spec: the job's identity facts, so a scratch directory found
/// later can be tied back to the job that made it (the tfvars and
/// scratch layout already carry the run id; this adds the forge
/// side of the mapping).
#[must_use]
pub fn job_record(env: &[(String, String)]) -> String {
    serde_json::json!({
        "ci_job_id": env_value(env, "CUSTOM_ENV_CI_JOB_ID"),
        "ci_project_id": env_value(env, "CUSTOM_ENV_CI_PROJECT_ID"),
        "ci_project_name": env_value(env, "CUSTOM_ENV_CI_PROJECT_NAME"),
        "ci_pipeline_id": env_value(env, "CUSTOM_ENV_CI_PIPELINE_ID"),
    })
    .to_string()
}

/// Stage the operator-designated spec for one job: write its bytes
/// to `<run-root>/<run-id>/spec.ncl` (0700 dir, 0600 file) — the
/// absolute staged path `lrd run --untrusted-job` requires. The
/// source must be an absolute, traversal-free path (it is operator
/// configuration, not job input; a job cannot name it).
///
/// # Errors
///
/// A message naming the refusal or the filesystem failure.
pub fn stage_spec(run_dir: &Path, spec_source: &str, spec_bytes: &[u8]) -> Result<PathBuf, String> {
    let source = Path::new(spec_source);
    if !source.is_absolute()
        || source
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "{RUNNER_SPEC_ENV}={spec_source:?} must be an absolute path without \
             '..' components: it is the operator's designation of the environment \
             spec for runner jobs"
        ));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(run_dir)
        .map_err(|e| format!("cannot create {}: {e}", run_dir.display()))?;
    let staged = run_dir.join("spec.ncl");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staged)
        .and_then(|mut f| f.write_all(spec_bytes))
        .map_err(|e| format!("cannot write {}: {e}", staged.display()))?;
    Ok(staged)
}

/// The argv (including argv[0]) for a driver-spawned `lrd`
/// subprocess: re-exec this very binary, like the cleanup-watch
/// child does. Pure data; the spawn is the real effect.
#[must_use]
pub fn lrd_subprocess_argv(args: &[&str]) -> Vec<String> {
    let exe =
        std::env::current_exe().map_or_else(|_| "lrd".to_string(), |p| p.display().to_string());
    std::iter::once(exe)
        .chain(args.iter().map(|s| (*s).to_string()))
        .collect()
}

/// Run a driver-spawned `lrd` subprocess with a curated
/// environment (never the inherited one — the driver's env carries
/// `CUSTOM_ENV_*` job variables) and inherited stdio (progress
/// lands in the job trace). Returns the exit status.
fn spawn_lrd(
    argv_args: &[&str],
    child_env: &[(String, String)],
) -> std::io::Result<std::process::ExitStatus> {
    let argv = lrd_subprocess_argv(argv_args);
    Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .envs(child_env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
}

/// Run the `prepare` stage: derive the run id from the job identity,
/// stage the operator-designated spec, and provision via the
/// EXISTING `lrd run --detach --untrusted-job` machinery (the full
/// trust inversion: no env channels, operator-designated tf module,
/// staged absolute spec). Progress prints to stdout — it lands in
/// the job trace. A provisioning failure exits
/// `SYSTEM_FAILURE_EXIT_CODE` so the runner retries prepare (3x).
#[allow(
    clippy::must_use_candidate,
    reason = "a stage entry point is called for its process-wide effects"
)]
pub fn run_prepare() -> ExitCode {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let sys = system_failure_exit_code(&env);
    let run_id = match run_id_for_job(&env) {
        Ok(run_id) => run_id,
        Err(e) => {
            eprintln!("lrd runner-exec prepare: {e}");
            return ExitCode::from(sys);
        }
    };
    println!(
        "runner-exec: preparing environment for {} (run id {run_id})",
        env_value(&env, JOB_ID_ENV).unwrap_or_default()
    );
    let Some(spec_source) = env_value(&env, RUNNER_SPEC_ENV).filter(|v| !v.is_empty()) else {
        eprintln!(
            "lrd runner-exec prepare: {RUNNER_SPEC_ENV} is not set: the operator \
             must designate the environment spec for runner jobs (gitlab-runner \
             daemon environment, not a job variable)"
        );
        return ExitCode::from(sys);
    };
    let spec_bytes = match std::fs::read(&spec_source) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("lrd runner-exec prepare: {RUNNER_SPEC_ENV}={spec_source:?}: {e}");
            return ExitCode::from(sys);
        }
    };
    let run_dir = Path::new(RUNNER_RUNS_DIR).join(&run_id);
    let staged = match stage_spec(&run_dir, &spec_source, &spec_bytes) {
        Ok(staged) => staged,
        Err(e) => {
            eprintln!("lrd runner-exec prepare: {e}");
            return ExitCode::from(sys);
        }
    };
    // ABSOLUTE, always: `lrd run --untrusted-job` refuses relative
    // spec paths by design, so a relative staged path here would
    // make prepare dead-on-arrival (found by review — the fallback
    // must fail loudly, never silently re-emit the relative path).
    let staged = match staged.canonicalize() {
        Ok(abs) => abs,
        Err(e) => {
            eprintln!(
                "lrd runner-exec prepare: staged spec {} failed to canonicalize: {e}",
                staged.display()
            );
            return ExitCode::from(sys);
        }
    };
    if !staged.is_absolute() {
        // Loud refusal, not a panic: a canonicalize result that is
        // not absolute would be refused by the untrusted-mode path
        // rule downstream anyway — fail here with the reason.
        eprintln!(
            "lrd runner-exec prepare: canonicalize returned a relative path ({}) — refusing",
            staged.display()
        );
        return ExitCode::from(sys);
    }
    // The job identity record (best-effort: it is observability,
    // not a gate — a write failure must not fail provisioning).
    if let Err(e) = std::fs::write(run_dir.join("job.json"), job_record(&env)) {
        eprintln!("lrd runner-exec prepare: WARNING: cannot write job record: {e}");
    }
    println!(
        "runner-exec: staged spec {} -> {}",
        spec_source,
        staged.display()
    );
    let child_env = untrusted_child_env(&env);
    // Defense in depth: the curated env must pass the untrusted-mode
    // guard before it is handed to the child.
    if let Err(e) = trust::check_reserved_env(TrustMode::UntrustedJob, &child_env) {
        eprintln!("lrd runner-exec prepare: curated child environment refused: {e}");
        return ExitCode::from(sys);
    }
    let staged_str = staged.display().to_string();
    let status = spawn_lrd(
        &[
            "run",
            &staged_str,
            "--run-id",
            &run_id,
            "--detach",
            "--untrusted-job",
        ],
        &child_env,
    );
    match status {
        Ok(status) if status.success() => {
            println!("runner-exec: environment ready (run id {run_id}, detached)");
            ExitCode::SUCCESS
        }
        Ok(status) => {
            eprintln!(
                "lrd runner-exec prepare: provisioning exited {status} (system \
                 failure; the runner retries prepare)"
            );
            ExitCode::from(sys)
        }
        Err(e) => {
            eprintln!("lrd runner-exec prepare: failed to spawn lrd run: {e}");
            ExitCode::from(sys)
        }
    }
}

// --- run_exec (real effects) ---

/// The run's project/zone from its own tfvars in the scratch (the
/// same single source of truth the worker subcommands use).
///
/// # Errors
///
/// A message naming the missing/corrupt tfvars (prepare did not
/// complete) or the absent project/zone.
fn project_zone_for_run(run_id: &str) -> Result<(String, String), String> {
    let scratch = run::run_scratch_dir(run_id);
    let tfvars_path = scratch.join(run::run_tfvars_filename(run_id));
    let tfvars: serde_json::Value = std::fs::read_to_string(&tfvars_path)
        .map_err(|e| format!("{}: {e}", tfvars_path.display()))
        .and_then(|text| {
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", tfvars_path.display()))
        })?;
    worker::project_zone_from_tfvars(&tfvars).ok_or_else(|| {
        format!(
            "the tfvars for run id {run_id} carry no project/zone; cannot \
             address the dev VM"
        )
    })
}

/// Cut the runner-emitted export prelude from the script file.
///
/// gitlab-runner 18.6.0's `Run()` writes the user script as an
/// ANSI-C escaped single line — `: | (eval $'...')` (or the
/// unparenthesized variant) — with the body escaped per bash's
/// ANSI-C quoting. That `$'...'` body is the true user script:
/// `writeExports` (EVERY job variable — `CI_JOB_TOKEN`, registry
/// credentials, masked project variables, file-type variables
/// materialized as `printf`-to-tmpfile lines) followed by
/// `writeCdBuildDir` (the `cd <builds>/<CI_PROJECT_PATH>` line) and
/// then the job's own bytes.
///
/// This function unwraps that encoding, cuts everything strictly
/// before the exact `cd <builds>/<project_path>` line, and returns
/// the job bytes plus the number of prelude bytes dropped. The
/// boundary is the builds path the driver itself canonicalized — a
/// job cannot forge it (the per-job `tempDir` is unguessable), so
/// hostile variable content cannot smuggle a fake boundary even
/// with raw newlines in values. Missing wrapper or boundary fails
/// closed rather than strips blindly.
///
/// # Errors
///
/// Returns the named refusal when the `$'...'` body or the exact
/// `cd <builds>/<project_path>` line is absent — this driver
/// predates the runner's script shape or the job is malconfigured.
pub fn strip_runner_prelude(
    script: &[u8],
    builds: &Path,
    project_path: &str,
) -> Result<(Vec<u8>, usize), String> {
    let start = find_subslice(script, b"eval $'").ok_or_else(|| {
        "no `eval $'…'` wrapper in the script — this driver predates the runner's script shape; \
         refusing rather than shipping unreviewed bytes"
            .to_string()
    })? + b"eval $'".len();
    // The escaped body runs until the first UNESCAPED single quote.
    let mut end = start;
    while end < script.len() {
        match script[end] {
            b'\\' => end += 2,
            b'\'' => break,
            _ => end += 1,
        }
    }
    if end >= script.len() {
        return Err("unterminated $'…' body in the script".to_string());
    }
    let body = unescape_ansi_c(&script[start..end])?;
    // Cut at the exact boundary line. The runner emits `cd <path>`
    // bare for our path class (the per-job MkdirTemp path and the
    // gitlab slug are entirely lit-class bytes), so the boundary is a
    // single exact line; any other shape fails closed.
    let boundary = format!("cd {}/{}\n", builds.display(), project_path);
    let mut off = 0usize;
    for line in body.split_inclusive(|b| *b == b'\n') {
        if line == boundary.as_bytes() {
            return Ok((body[off..].to_vec(), off));
        }
        off += line.len();
    }
    // No cd boundary: gitlab-runner's prepare_script shape (the
    // writePrepareScript path, which emits only `rm -f` helper-file
    // removals — no exports, nothing to strip). Ship it verbatim
    // rather than refuse it; but refuse any body that DOES carry
    // export lines we can't attribute — the job's own section
    // always follows its cd, so an export outside the boundary is
    // either runner-emitted (must never ship) or a shape we don't
    // understand.
    if !body.windows(b"export ".len()).any(|w| w == b"export ") {
        return Ok((body, 0));
    }
    Err(format!(
        "no `cd {}/{}` boundary and the script carries export lines — refusing to guess what to strip",
        builds.display(),
        project_path
    ))
}

/// Find the first index of `needle` in `haystack`, byte-exact.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode bash ANSI-C quoting (`$'…'` body bytes) to the raw bytes
/// bash would pass to the eval'd script. Fails closed on anything
/// the runner's escaper never emits.
fn unescape_ansi_c(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(src.len());
    let mut idx = 0usize;
    while idx < src.len() {
        match src[idx] {
            b'\\' => {
                let esc = *src.get(idx + 1).ok_or("dangling backslash in $'…'")?;
                match esc {
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'e' | b'E' => out.push(0x1b),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    b'\'' => out.push(b'\''),
                    b'"' => out.push(b'"'),
                    b'x' => {
                        let h = src
                            .get(idx + 2..idx + 4)
                            .ok_or("truncated \\x escape in $'…'")?;
                        let hi = (h[0] as char).to_digit(16).ok_or("bad hex in \\x escape")?;
                        let lo = (h[1] as char).to_digit(16).ok_or("bad hex in \\x escape")?;
                        out.push(
                            u8::try_from((hi << 4) | lo).map_err(|_| "hex byte out of range")?,
                        );
                        idx += 2;
                    }
                    b'0'..=b'7' => {
                        let mut value: u8 = 0;
                        let mut digits = 0usize;
                        while digits < 3 {
                            match src.get(idx + 1 + digits) {
                                Some(d @ b'0'..=b'7') => {
                                    value = value * 8 + (d - b'0');
                                    digits += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(value);
                        idx += digits.saturating_sub(1);
                    }
                    other => {
                        return Err(format!("unknown escape \\{} in $'…'", other as char));
                    }
                }
                idx += 2;
            }
            b => {
                out.push(b);
                idx += 1;
            }
        }
    }
    Ok(out)
}

/// Build the guest-side remote command from already-resolved
/// inputs (pure: the filesystem canonicalization stays in the
/// caller so the target shape is unit-testable).
/// Resolve the canonical builds dir (create on demand) and the job's
/// `CI_PROJECT_PATH` from the driver's environment.
///
/// # Errors
///
/// Returns the named refusal when `CUSTOM_ENV_CI_PROJECT_PATH` is
/// unset/empty, or the builds dir cannot be canonicalized (prepare
/// did not create it — loud, not a silent fallback).
pub fn resolve_builds_and_project(env: &[(String, String)]) -> Result<(PathBuf, String), String> {
    let project_path = env_value(env, "CUSTOM_ENV_CI_PROJECT_PATH")
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            "CUSTOM_ENV_CI_PROJECT_PATH is unset; cannot address the job's project dir".to_string()
        })?;
    let builds = std::fs::canonicalize(Path::new(RUNNER_RUNS_DIR).join("builds"))
        .map_err(|e| format!("cannot resolve {RUNNER_RUNS_DIR}/builds: {e}"))?;
    Ok((builds, project_path))
}

/// Build the guest-side remote command from an already-resolved
/// canonical builds dir and project path (pure so the target shape
/// is unit-testable). Emits a bare `mkdir -p` joined with
/// `base64 -d | bash -s` for the SSH channel's `--command`.
#[must_use]
pub fn cwd_target_command(builds: &Path, project_path: &str) -> String {
    format!(
        "mkdir -p {} && base64 -d | bash -s",
        cli::shell_quote(&builds.join(project_path).to_string_lossy())
    )
}

/// The `cd` target the runner emits for this job's script on the
/// guest: `<builds>/<CI_PROJECT_PATH>` (gitlab-runner 18.6.0's
/// `FullProjectDir` for the default and `none` strategies; `empty`
/// appends `-empty` runner-side and its cd fails loudly by
/// design). Computed the same way `run_config` computes the
/// builds dir — relative `.lrd-runner` canonicalized against this
/// process's cwd (which for `*_exec` is the job's per-job working
/// directory, shared by config and run) — so the guest and the
/// host agree on the absolute path. `CUSTOM_ENV_CI_PROJECT_PATH`
/// for gitlab.com equals the URL-path slug the runner joins onto
/// the builds dir; a mismatch fails loudly at the guest `cd`, as
/// before, but with a directory that now exists.
fn guest_cwd_command(env: &[(String, String)]) -> Result<String, String> {
    let (builds, project_path) = resolve_builds_and_project(env)?;
    Ok(cwd_target_command(&builds, &project_path))
}

/// Compute and strip the guest-bound script: read the runner's
/// export prelude out of the bytes, keep the job's own section,
/// and re-emit with the pipefail/errexit preamble. Returns the
/// prefixed bytes and the number of prelude bytes dropped.
///
/// # Errors
///
/// Returns the named refusal when the wrapper or boundary is absent,
/// or the builds dir cannot be resolved (prepare did not create it).
fn prepare_guest_script(
    script_bytes: &[u8],
    env: &[(String, String)],
) -> Result<(Vec<u8>, usize), String> {
    let (builds, project_path) = resolve_builds_and_project(env)?;
    let (stripped, prelude_len) = strip_runner_prelude(script_bytes, &builds, &project_path)?;
    let mut prefixed = b"set -o pipefail; set -o errexit; set +o noclobber\n".to_vec();
    prefixed.extend_from_slice(&stripped);
    Ok((prefixed, prelude_len))
}

/// The Noop/Reject arms of the `run` stage, factored so the
/// entrypoint stays a readable pipeline: returns `Some(ExitCode)`
/// for the arms that terminate the stage without shipping bytes,
/// or `None` to continue into the guest path.
fn stage_precheck(stage: &str, sys: u8) -> Option<ExitCode> {
    match stage_route(stage) {
        StageRoute::Noop(note) => {
            // The script bytes are NEVER read here: not even parsed.
            // The trace must say why the stage did nothing.
            eprintln!("lrd runner-exec run: sub-stage {stage:?} does nothing: {note}.");
            Some(ExitCode::SUCCESS)
        }
        StageRoute::Reject(reason) => {
            eprintln!(
                "lrd runner-exec run: refusing sub-stage {stage:?}: {reason}. This \
                 is a system failure by design (the credential invariant: no forge \
                 credential reaches the guest)."
            );
            Some(ExitCode::from(sys))
        }
        StageRoute::ExecuteInGuest => None,
    }
}

/// Run the `run` stage for one sub-stage: route it, and for the
/// executed stages ship the script's bytes into the dev VM over the
/// iap-ssh stdin channel and execute them there under bash with the
/// allowlisted guest env. stdout/stderr of the guest script are
/// INHERITED, so they stream straight into this process's stdout —
/// which the runner streams to the job trace. The guest exit code
/// maps through `BUILD_FAILURE_EXIT_CODE`/`BUILD_EXIT_CODE_FILE`;
/// driver-side failures (missing script, unreachable VM) exit
/// `SYSTEM_FAILURE_EXIT_CODE`.
#[allow(
    clippy::must_use_candidate,
    reason = "a stage entry point is called for its process-wide effects"
)]
pub fn run_stage(script_path: &str, stage: &str) -> ExitCode {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let sys = system_failure_exit_code(&env);
    if let Some(code) = stage_precheck(stage, sys) {
        return code;
    }
    let run_id = match run_id_for_job(&env) {
        Ok(run_id) => run_id,
        Err(e) => {
            eprintln!("lrd runner-exec run: {e}");
            return ExitCode::from(sys);
        }
    };
    // The script is DATA: read the bytes, never execute or source
    // them here. Job code runs in the dev VM only.
    let script_bytes = match std::fs::read(script_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("lrd runner-exec run: cannot read script {script_path:?}: {e}");
            return ExitCode::from(sys);
        }
    };
    // The credential invariant is enforced HERE: the runner's export
    // prelude (every job variable, forge credential included) is cut
    // before a byte crosses into the guest; the job's own bytes ship
    // verbatim.
    let (script_bytes, prelude_len) = match prepare_guest_script(&script_bytes, &env) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("lrd runner-exec run: {e}");
            return ExitCode::from(sys);
        }
    };
    eprintln!("lrd runner-exec run: stripped the runner's export prelude ({prelude_len} bytes)");
    // The dispatch lane's task payload: when the job carries
    // CUSTOM_ENV_AGENT_TASK, its TEXT is staged into the guest as a
    // file (base64 over this same channel) before the job's own
    // bytes run — the committed guest script reads it. Never a
    // guest env var; never trusted past a size bound.
    let task = match dispatch_task(&env) {
        Ok(task) => task,
        Err(refusal) => {
            eprintln!("lrd runner-exec run: {refusal}");
            return ExitCode::from(sys);
        }
    };
    if let Some(task) = &task {
        println!(
            "runner-exec run: staged the dispatch task ({} bytes) for the guest at \
             {GUEST_TASK_PATH}",
            task.len()
        );
    }
    // The environment's coordinates come from the run's own tfvars
    // in the scratch (never a second hardcoded copy): no tfvars
    // means prepare did not complete.
    let (project, zone) = match project_zone_for_run(&run_id) {
        Ok(coords) => coords,
        Err(e) => {
            eprintln!("lrd runner-exec run: {e}");
            return ExitCode::from(sys);
        }
    };
    // The payload: allowlisted env exports + the task-staging lines
    // + the script bytes, base64-wrapped to survive the shell
    // layers (the same quoting-proof transport the agent-run
    // materializer uses).
    let payload = guest_script_payload(&script_bytes, &guest_env(&env), task.as_deref());
    let encoded = base64::engine::general_purpose::STANDARD.encode(&payload);
    // The runner's user script cd's into <builds>/<CI_PROJECT_PATH>
    // (gitlab-runner 18.6.0 FullProjectDir for the default/`none`
    // strategy — no `-empty` suffix, which only `empty` adds); the
    // guest has no checkout, so the driver makes the directory here,
    // inside the same SSH channel that ships the bytes.
    let remote = match guest_cwd_command(&env) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!("lrd runner-exec run: {e}");
            return ExitCode::from(sys);
        }
    };
    let iap_args = IapSshArgs {
        project,
        zone,
        name: run::vm_name(&run_id),
        remote: Some(remote),
        account: cli::env_account(),
        ssh_private_key: cli::env_ssh_private_key(),
        ssh_user: cli::env_ssh_user(),
    };
    ship_payload(&iap_args, &encoded, stage, sys, &env)
}

/// Ship the encoded payload over the iap-ssh stdin channel and map
/// the session's exit through the runner's protocol: the session's
/// stdio is inherited (the guest script's output streams to this
/// process's stdout, which the runner streams to the job trace),
/// and the guest's exit code maps through
/// [`BUILD_FAILURE_EXIT_CODE_ENV`]/[`BUILD_EXIT_CODE_FILE_ENV`].
/// Driver-side session failures exit `SYSTEM_FAILURE_EXIT_CODE`.
fn ship_payload(
    iap_args: &IapSshArgs,
    encoded: &str,
    stage: &str,
    sys: u8,
    env: &[(String, String)],
) -> ExitCode {
    let path = std::env::var("PATH").unwrap_or_default();
    let session = match cli::spawn_iap_ssh(
        iap_args,
        &path,
        Stdio::piped(),
        Stdio::inherit(),
        Stdio::inherit(),
    ) {
        Ok(session) => session,
        Err(e) => {
            eprintln!(
                "lrd runner-exec run: failed to start the SSH session for \
                 sub-stage {stage:?}: {e}"
            );
            return ExitCode::from(sys);
        }
    };
    let mut child = session.child;
    if let Some(mut stdin) = child.stdin.take() {
        // Write failures surface as the remote command seeing EOF:
        // the script fails, the exit code maps below.
        let _ = stdin.write_all(encoded.as_bytes());
    }
    let status = match child.wait() {
        Ok(status) => status,
        Err(e) => {
            eprintln!("lrd runner-exec run: failed waiting for the SSH session: {e}");
            return ExitCode::from(sys);
        }
    };
    // NOTE: ssh returns the remote command's exit status, but uses
    // 255 for its OWN errors — a connection failure and a script
    // that legitimately exits 255 are indistinguishable here (the
    // documented residual of the passthrough shape; the guest's
    // stderr is in the trace either way).
    let Some(code) = status.code() else {
        eprintln!("lrd runner-exec run: the SSH session died to a signal (system failure)");
        return ExitCode::from(sys);
    };
    let decision = script_exit_decision(code, env);
    if let Some((file, script_code)) = &decision.exit_code_file
        && let Err(e) = std::fs::write(file, format!("{script_code}\n"))
    {
        eprintln!(
            "lrd runner-exec run: WARNING: cannot write {BUILD_EXIT_CODE_FILE_ENV} \
             {file:?}: {e} (allow_failure may not see the real code)"
        );
    }
    ExitCode::from(decision.exit_code)
}

// --- cleanup_exec (real effects) ---

/// Run the `cleanup` stage: collect the run's safe-outputs (the
/// existing bounded, validated collection path) and tear the
/// environment down (the existing generation-fenced destroy), both
/// via re-exec'd `lrd` worker subcommands with curated environments.
/// Idempotent by construction (outputs on a missing VM and destroy
/// of an absent scratch are warnings, not errors) and NEVER fails
/// the job on THOSE legs: every collection/destroy failure —
/// including a missing job id — is a WARN and exit 0, per the
/// contract (the dead-man's switch remains the reaper of last
/// resort for a cleanup that itself dies).
///
/// The publish leg (runner-dispatch D3,
/// [`crate::runner_publish::publish`]) runs LAST, host-side only,
/// after the destroy: a publish that was attempted and failed is
/// the dispatch's deliverable not landing, and a green job must
/// never silently drop it — so THIS lane exits nonzero for a failed
/// publish (the destroy above already ran, so nothing can be
/// orphaned by it). Non-dispatch jobs (no task, no collected
/// outputs, no scoped token) skip the leg with a trace note and are
/// byte-for-byte on the old contract.
#[allow(
    clippy::must_use_candidate,
    reason = "a stage entry point is called for its process-wide effects"
)]
pub fn run_cleanup() -> ExitCode {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let run_id = match run_id_for_job(&env) {
        Ok(run_id) => run_id,
        Err(e) => {
            eprintln!("lrd runner-exec cleanup: WARNING: {e} — nothing to clean up");
            return ExitCode::SUCCESS;
        }
    };
    println!("runner-exec: cleanup for run id {run_id}");
    let child_env = worker_child_env(&env);
    // Collect BEFORE destroying: the safe-outputs live on the VM.
    // Destroy SECOND: the publish works purely on the collected
    // host-side file, so running it after the destroy means a
    // publish-side defect can never orphan the VM.
    for args in [
        vec!["outputs", run_id.as_str()],
        vec!["destroy", run_id.as_str()],
    ] {
        let label = args[0];
        match spawn_lrd(&args, &child_env) {
            Ok(status) if status.success() => {}
            Ok(status) => eprintln!(
                "lrd runner-exec cleanup: WARNING: `lrd {label} {run_id}` exited \
                 {status} (cleanup never fails the job; destroy manually with \
                 `lrd destroy {run_id}` if this persists)"
            ),
            Err(e) => eprintln!(
                "lrd runner-exec cleanup: WARNING: failed to spawn `lrd {label} \
                 {run_id}`: {e}"
            ),
        }
    }
    // The host-side publish (dispatch jobs only; skips with a note
    // otherwise). Fail-loud: a failed publish of a collected,
    // token-bearing dispatch must not pass green.
    if let Err(e) = crate::runner_publish::publish(&env, &run_id) {
        eprintln!("lrd runner-exec cleanup: publish failed: {e}");
        return ExitCode::from(1);
    }
    println!("runner-exec: cleanup complete for run id {run_id}");
    ExitCode::SUCCESS
}
