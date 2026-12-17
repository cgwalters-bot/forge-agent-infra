//! The `run` subcommand: the single command from zero to an SSH seat.
//!
//! `lrd run [SPEC.ncl] [--run-id ID] [--tf-dir DIR]` resolves the spec
//! (or builds one from a short interactive questionnaire — through the
//! IDENTICAL resolve path, no questionnaire→tfvars shortcut), applies
//! the `OpenTofu` slice with the operator's own credentials, waits for
//! readiness (bootstrap marker AND a real inference round-trip), then
//! drops into the interactive SSH session. It is the front door from a
//! spec to an SSH-ready environment.
//!
//! # Testing contract
//!
//! Same rule as `bootstrap`: subprocess execution (`tofu`, `gcloud`)
//! is REAL and verified by real runs, never faked in tests. Everything
//! unit-tested here is pure data — the questionnaire→Nickel-spec
//! generation, the readiness-check command, the `tofu` argv vectors,
//! the cleanup-subcommand argv — and the argv builders return
//! `Vec<String>` data, not runners.
//!
//! The run id is REQUIRED trusted identity: it is taken from
//! `--run-id`, prompted interactively when stdin is a TTY, or refused
//! with the derivation rule otherwise. It is never picked by the spec.
//!
//! # Lifecycle
//!
//! By default the environment is bound to the launching process: a
//! pipe-watcher cleanup subprocess holds one end of a `UnixStream`
//! pair as its stdin, in its own process group, and runs `tofu
//! destroy` when it sees EOF — which happens for EVERY parent death
//! mode (clean exit, signal, SIGKILL, crash, `/bin/timeout`) without
//! the parent installing any signal handler. `--detach` skips the
//! child entirely: the environment then lives until an explicit
//! destroy (`lrd destroy <run-id>`). The environment-level
//! dead-man's switch is designed (roadmap 3) but NOT yet built —
//! nothing reclaims a detached run automatically, EXCEPT the run
//! registry lease's TTL once the reconcile sweep exists (work item
//! #20; see the lease section below and
//! docs/research/lifecycle-binding.md).
//!
//! The run registry LEASE (work item #20, build-list item 2), when
//! configured via [`LRD_REGISTRY_BUCKET_ENV`]: `lrd run` acquires
//! `runs/<run-id>/lease` as its FIRST cloud effect — before the
//! scratch directory, the local lockfile, and the tfvars — and
//! every teardown path that completes a destroy (or proves nothing
//! was applied) releases it in the registry's record-first order.
//! Unset, the lease is entirely absent: today's behavior, byte for
//! byte. See the lease section's docs for the protocol and the
//! opt-in's reasoning.
//!
//! RESIDUAL: `--tf-dir` defaults to `infra/ssh-poc` relative to the
//! cwd — the binary runs from a repo checkout for now. The tf module
//! there is the SOURCE: each run copies it into a per-run scratch
//! directory (`.lrd-runs/<run-id>/` under the cwd, or `$LRD_TF_DIR`)
//! holding its own `terraform.tfstate`, tfvars, and an `O_EXCL`
//! lockfile, so two runs with different run ids are fully
//! independent (roadmap 1a). The scratch state is still LOCAL and
//! single-machine: beyond the lockfile there is no cross-process
//! locking, and a remote state backend is future work — tearing down
//! from another machine means pointing `tofu destroy` at the same
//! scratch directory.
//!
//! # Trust boundary (runner-pivot phase 0.5)
//!
//! Every invocation starts with [`crate::trust::guard_entry`]: the
//! supervisor's environment is trusted state, and reserved variables
//! (`LRD_*`, `GOOGLE_*`, `CLOUDSDK_*`, `TF_VAR_*`,
//! `CUSTOM_ENV_*`, `TF_PLUGIN_CACHE_DIR`) are refused unless they are the designed
//! operator channels or the caller takes explicit ownership with
//! `LRD_TRUSTED_ENV=1` (see [`crate::trust`] for the model). With
//! `--untrusted-job` the caller is treated as untrusted job code:
//! every reserved variable is refused, the spec path must be
//! absolute and traversal-free, and the tf module must come from
//! the operator-designated location (`LRD_TRUSTED_TF_DIR` or the
//! `lrd-tf` directory installed next to the binary) — never from a
//! caller-named or checkout-relative path.

use std::io::{IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime};

use crate::cli::{self, IapSshArgs};
use crate::resolve;
use crate::safe_outputs::{self, SAFE_OUTPUTS_PATH};

/// Default `OpenTofu` directory, relative to the `cwd` (a repo checkout).
pub const DEFAULT_TF_DIR: &str = "infra/ssh-poc";

/// Per-run scratch directories live under this directory, relative
/// to the cwd: `<cwd>/.lrd-runs/<run-id>/` holds the run's copy of
/// the tf module, its `terraform.tfstate`, its tfvars, and its
/// lockfile. (`*.tfstate` and `*.tfvars.json` are already gitignored
/// repo-wide; `.lrd-runs/` is ignored wholesale.)
pub const RUNS_DIR: &str = ".lrd-runs";

/// The name of the `O_EXCL` lockfile inside a run's scratch directory:
/// created (never followed) at run start, removed by the teardown
/// paths after a successful destroy. Its presence means the run id
/// is in use.
pub const RUN_LOCK_NAME: &str = "run.lock";

/// The name of the run GENERATION file inside a run's scratch
/// directory: written by [`acquire_run_lock`] next to the lockfile,
/// it carries the same unique token as the lockfile's
/// `generation=` key. The teardown actors (the cleanup-watch child,
/// the CI `after_script`) re-read it before destroying and before
/// removing the lock: a mismatch means the scratch was freed and
/// re-acquired by a different run (the ABA the roadmap 1h audit
/// found), and the old actor must touch nothing.
pub const GENERATION_NAME: &str = "generation";

/// Environment variable carrying the run's generation token to the
/// cleanup-watch child (`lrd run` sets it when spawning the child).
/// The child's whole authority to destroy and to remove the lock is
/// fenced on this token matching the scratch's [`GENERATION_NAME`]
/// file — so an old watcher can never tear down a replacement run
/// that re-acquired the freed run-id scratch. An environment
/// variable (rather than a third argv element) keeps the hidden
/// subcommand's argv stable.
pub const LRD_RUN_GENERATION_ENV: &str = "LRD_RUN_GENERATION";

/// The exit code the teardown paths use when the generation fence
/// REFUSES to act: distinct from tofu's own failures so a CI log (or
/// the operator) can tell "the scratch belongs to someone else now"
/// from "the destroy failed".
pub const FENCE_REFUSED_EXIT: u8 = 3;

/// The run id reserved for the checked-in reference stack: its
/// tfstate lives in `infra/ssh-poc` itself (outside
/// [`RUNS_DIR`]), so the scratch-based runner would be a SECOND
/// state authority over the same GCP resource names — the collision
/// the roadmap 1h audit flagged. The legacy recipes keep it.
pub const RESERVED_RUN_ID: &str = "ssh-poc";

/// The `OpenTofu` state file name inside a run's scratch directory
/// (shared with the worker subcommands, which re-export it).
pub const TFSTATE_NAME: &str = "terraform.tfstate";

/// How many times the shared teardown body attempts `tofu destroy`
/// when the failure looks like backend state-lock contention. The
/// contention case is real: a parent `SIGKILL`ed mid-apply leaves the
/// apply subprocess running and holding the local state lock, and
/// the watcher's destroy arriving at that moment must WAIT for the
/// apply to finish (and release the lock) rather than give up and
/// orphan the infrastructure. Applies run for many minutes (VM
/// creation; a readiness budget of 20 minutes), so the
/// window must cover a full apply duration, not just a transient
/// blip: 30 attempts x 60s = up to 30 minutes of waiting, matching
/// the longest legitimate apply.
pub const DESTROY_CONTENTION_ATTEMPTS: u32 = 30;

/// How long the shared teardown body waits between contention
/// retries: long enough for an in-flight apply to finish and release
/// the state lock (they run for minutes), short enough that a
/// genuinely wedged lock is eventually reported.
pub const DESTROY_CONTENTION_BACKOFF: Duration = Duration::from_mins(1);

/// The substring `OpenTofu` prints when it cannot acquire the state
/// lock. The contention match in [`is_state_lock_contention`] is
/// HEURISTIC: tofu's message wording is not a stable contract, so a
/// wording change would stop retries (fail-safe: no retry, no
/// double-destroy risk) rather than cause a wrong retry.
pub const STATE_LOCK_CONTENTION_MARKER: &str = "Error acquiring the state lock";

/// Environment variable overriding where a run's scratch directory
/// lives (used instead of `.lrd-runs/<run-id>`). An operator-side
/// escape hatch for redirecting run scratch (e.g. onto a different
/// volume); CI relies on the default, which lands under the checkout
/// that survives a fresh-container `after_script`. The teardown side
/// must use the same value or the same default derivation.
pub const LRD_TF_DIR_ENV: &str = "LRD_TF_DIR";

/// How long to wait between readiness probes (matches the `up`
/// recipe's `sleep 60`). Public with [`MAX_PROBE_ATTEMPTS`]: their
/// product is the readiness budget, part of the tested contract.
pub const POLL_INTERVAL: Duration = Duration::from_mins(1);
/// Per-probe bound: `timeout` on the REMOTE side of the iap-ssh
/// `--command` probe, so a wedged remote command cannot hold a probe
/// open (the local gcloud invocation has its own timeouts).
const PROBE_TIMEOUT_SECS: u64 = 90;
/// Backstop bound on readiness probing, in attempts at
/// [`POLL_INTERVAL`] (1 min): the appliance's measured bring-up is
/// ~9 minutes to readiness (speed2 boot serial: 7m27s proxy wait +
/// ~73s post-wait, `bootstrap.json` at 9m01s from kernel), so 30
/// attempts (30 min) is >3x margin. The caller's `/bin/timeout`
/// remains the primary bound; this exists so an UNKNOWN failure mode
/// (boot-6: an IAP auth error retried for the full job hour) fails
/// in bounded time with the attempts count in the error, instead of
/// being killed by the job timeout with no diagnostic.
pub const MAX_PROBE_ATTEMPTS: u32 = 30;

/// The hidden cleanup-watch subcommand `lrd run` re-execs itself
/// with (dispatched in main.rs before help/version handling).
pub const CLEANUP_WATCH_SUBCOMMAND: &str = "__cleanup-watch";

/// Cap on the collected safe-outputs bytes: the file is
/// guest-controlled, so `cat` of a huge file (or a `/dev/zero`
/// symlink) must not be able to exhaust memory. A real safe-outputs
/// JSONL is well under this.
pub const MAX_COLLECTED_BYTES: usize = 1024 * 1024;
/// Deadline for the safe-outputs collection gcloud invocation:
/// teardown waits on collection, so a wedged collection is killed
/// rather than allowed to stall the teardown.
const COLLECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed arguments for the `run` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    /// Path to a Nickel spec, or `None` to answer the interactive
    /// questionnaire.
    pub spec: Option<String>,
    /// Trusted run id; `None` means prompt (TTY) or fail.
    pub run_id: Option<String>,
    /// Source `OpenTofu` module directory: `None` uses
    /// [`DEFAULT_TF_DIR`] (relative to the cwd — the binary runs
    /// from a repo checkout for now). Each run COPIES it into a
    /// per-run scratch dir (`.lrd-runs/<run-id>/` or `$LRD_TF_DIR`)
    /// holding the run's own state and tfvars. In
    /// [`crate::trust::TrustMode::UntrustedJob`] a caller-supplied
    /// value is REFUSED (the tf module is the executor
    /// implementation) and the operator-designated location is used
    /// instead — see [`crate::trust`].
    pub tf_dir: Option<String>,
    /// `--detach`: do not spawn the pipe-watcher cleanup child, and
    /// after readiness print the connection info instead of
    /// connecting. The environment then lives until an explicit
    /// destroy (`lrd destroy <run-id>`); the environment-level
    /// dead-man's switch is designed (roadmap 3) but not yet built.
    pub detach: bool,
    /// `--untrusted-job`: treat the caller as untrusted job code
    /// (the runner-pivot trust inversion). Selects
    /// [`crate::trust::TrustMode::UntrustedJob`] unless the
    /// explicit `LRD_TRUSTED_ENV=1` opt-in takes precedence. The
    /// phase-1 runner daemon passes this around everything a
    /// claimed job influenced.
    pub untrusted_job: bool,
    /// `--lease-ttl`: override the run registry lease's wall-clock
    /// bound (bare seconds or `Ns`/`Nm`/`Nh`/`Nd`). Without it the
    /// default applies: the dispatched phase-timeout derivation
    /// (12h) when a CI pipeline is behind the run, 7 days for an
    /// operator run. Only meaningful when the registry is
    /// configured ([`LRD_REGISTRY_BUCKET_ENV`]); the flag alone
    /// never turns the lease on.
    pub lease_ttl: Option<String>,
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// Two spec files were given.
    DuplicateSpec,
    /// `--run-id` was given more than once.
    DuplicateRunId,
    /// `--run-id` is not a safe name component.
    InvalidRunId(String),
    /// `--run-id` is longer than [`resolve::MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
    /// `--lease-ttl` was given more than once.
    DuplicateLeaseTtl,
    /// `--lease-ttl` is not a TTL (bare seconds or `Ns`/`Nm`/`Nh`/`Nd`,
    /// at least 1s); the payload is the parse's own refusal message.
    InvalidLeaseTtl(String),
}

impl std::fmt::Display for RunParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::DuplicateSpec => write!(f, "only one spec file may be given"),
            Self::DuplicateRunId => write!(f, "--run-id may only be given once"),
            Self::InvalidRunId(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "invalid run id {id:?}: must be 1-{} characters of lowercase \
                 letters, digits, or interior hyphens (an RFC1035-style label), \
                 so it is safe as a resource-name component",
                resolve::MAX_RUN_ID_LEN
            ),
            Self::RunIdTooLong(id) => write!(
                f,
                "run id {id:?} is {} characters but the maximum is {}: backend \
                 resource-name limits (GCP service-account IDs are capped at 30 \
                 characters, and the longest prefix-derived SA id is \
                 lrd-<run id>-appliance) constrain the run id until the tf \
                 naming scheme changes its suffixes",
                id.len(),
                resolve::MAX_RUN_ID_LEN
            ),
            Self::DuplicateLeaseTtl => write!(f, "--lease-ttl may only be given once"),
            Self::InvalidLeaseTtl(message) => write!(f, "{message}"),
        }
    }
}

/// Parse the argument list following `run`.
///
/// # Errors
///
/// [`RunParseError::HelpRequested`] asks the caller to print usage;
/// other variants are user input errors. The run id may be absent
/// here — it is prompted interactively (or refused) at run time.
pub fn parse_args(args: &[String]) -> Result<RunArgs, RunParseError> {
    let mut spec: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut tf_dir: Option<String> = None;
    let mut detach = false;
    let mut untrusted_job = false;
    let mut lease_ttl: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(RunParseError::HelpRequested),
            "--detach" => detach = true,
            "--untrusted-job" => untrusted_job = true,
            "--lease-ttl" => {
                let Some(v) = it.next() else {
                    return Err(RunParseError::MissingValue("--lease-ttl"));
                };
                if lease_ttl.is_some() {
                    return Err(RunParseError::DuplicateLeaseTtl);
                }
                // Shape-checked here, pre-environment: a bad TTL must
                // fail in the parser, in seconds, not at the lease
                // acquire (the container-auth pre-provision rule).
                if let Err(message) = parse_lease_ttl(v) {
                    return Err(RunParseError::InvalidLeaseTtl(message));
                }
                lease_ttl = Some(v.clone());
            }
            "--run-id" => {
                let Some(v) = it.next() else {
                    return Err(RunParseError::MissingValue("--run-id"));
                };
                if run_id.is_some() {
                    return Err(RunParseError::DuplicateRunId);
                }
                if v.len() > resolve::MAX_RUN_ID_LEN {
                    return Err(RunParseError::RunIdTooLong(v.clone()));
                }
                if !resolve::is_valid_run_id(v) {
                    return Err(RunParseError::InvalidRunId(v.clone()));
                }
                run_id = Some(v.clone());
            }
            "--tf-dir" => {
                let Some(v) = it.next() else {
                    return Err(RunParseError::MissingValue("--tf-dir"));
                };
                if v.is_empty() || v.starts_with('-') {
                    return Err(RunParseError::UnknownArgument(v.clone()));
                }
                tf_dir = Some(v.clone());
            }
            other => {
                if other.starts_with('-') {
                    return Err(RunParseError::UnknownArgument(other.to_string()));
                }
                if spec.is_some() {
                    return Err(RunParseError::DuplicateSpec);
                }
                spec = Some(other.to_string());
            }
        }
    }
    Ok(RunArgs {
        spec,
        run_id,
        tf_dir,
        detach,
        untrusted_job,
        lease_ttl,
    })
}

// --- questionnaire (pure) ---

/// Answers from the interactive questionnaire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Questionnaire {
    /// Trusted run id; also the environment name.
    pub run_id: String,
    /// Dev instance machine type.
    pub machine_type: String,
    /// RHEL image family for the dev instance.
    pub image_family: String,
    /// Egress mode.
    pub egress_mode: String,
}

/// Validation failures for [`validate_questionnaire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionnaireError {
    /// The run id is not a safe resource-name component.
    InvalidRunId(String),
    /// The run id exceeds [`resolve::MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
    /// The machine type is not a GCP-style token.
    InvalidMachineType(String),
    /// The image family is not a GCP-style token.
    InvalidImageFamily(String),
    /// The egress mode is outside [`resolve::EGRESS_MODES`].
    InvalidEgressMode(String),
}

impl std::fmt::Display for QuestionnaireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRunId(id) => write!(f, "invalid run id {id:?}"),
            Self::RunIdTooLong(id) => {
                write!(
                    f,
                    "run id {id:?} is longer than {}",
                    resolve::MAX_RUN_ID_LEN
                )
            }
            Self::InvalidMachineType(t) => write!(
                f,
                // Debug formatting: untrusted interactive input.
                "invalid machine type {t:?}: must be lowercase letters, digits, \
                 or interior hyphens (e.g. n2-standard-2)"
            ),
            Self::InvalidImageFamily(t) => write!(
                f,
                "invalid image family {t:?}: must be lowercase letters, digits, \
                 or interior hyphens (e.g. rhel-10)"
            ),
            Self::InvalidEgressMode(mode) => write!(
                f,
                "invalid egress mode {mode:?}: must be one of {}",
                resolve::EGRESS_MODES.join("/")
            ),
        }
    }
}

/// Whether `token` is a safe GCP name component: lowercase letters,
/// digits, and interior hyphens (covers machine types like
/// `n2-standard-2` and image families like `rhel-10`). These land in
/// the generated Nickel spec, so a free-form value must never reach
/// it.
#[must_use]
pub fn is_valid_gcp_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 30 {
        return false;
    }
    let ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    ok(bytes[0]) && ok(bytes[bytes.len() - 1]) && bytes.iter().all(|&c| ok(c) || c == b'-')
}

/// Validate questionnaire answers (defaults already applied). The
/// run id uses the resolver's exact rule; the egress mode uses the
/// resolver's exact enum — the generated spec then goes through the
/// identical resolve path, so the projection's own restrictions
/// (e.g. only `get-proxy` compiles today) still apply.
///
/// # Errors
///
/// A [`QuestionnaireError`] naming the offending answer.
pub fn validate_questionnaire(q: &Questionnaire) -> Result<(), QuestionnaireError> {
    if q.run_id.len() > resolve::MAX_RUN_ID_LEN {
        return Err(QuestionnaireError::RunIdTooLong(q.run_id.clone()));
    }
    if !resolve::is_valid_run_id(&q.run_id) {
        return Err(QuestionnaireError::InvalidRunId(q.run_id.clone()));
    }
    if !is_valid_gcp_token(&q.machine_type) {
        return Err(QuestionnaireError::InvalidMachineType(
            q.machine_type.clone(),
        ));
    }
    if !is_valid_gcp_token(&q.image_family) {
        return Err(QuestionnaireError::InvalidImageFamily(
            q.image_family.clone(),
        ));
    }
    if !resolve::EGRESS_MODES.contains(&q.egress_mode.as_str()) {
        return Err(QuestionnaireError::InvalidEgressMode(q.egress_mode.clone()));
    }
    Ok(())
}

/// Build the Nickel spec document from questionnaire answers: a
/// `format!` template matching `environments/ssh-poc.ncl`'s schema —
/// the SAME closed-world schema the resolver validates, so there is
/// one source of truth and no questionnaire→tfvars shortcut.
#[must_use]
pub fn questionnaire_spec(q: &Questionnaire) -> String {
    let Questionnaire {
        run_id,
        machine_type,
        image_family,
        egress_mode,
    } = q;
    format!(
        r#"{{
    schema_version = 0,
    name = "{run_id}",
    description = "Generated by `lrd run` from the interactive questionnaire.",
    forge_token_enabled = false,
    egress = {{
        mode = '{egress_mode},
        allowlist = [],
        dns = "appliance-only",
    }},
    gcp = {{
        project = "REPLACE_ME_PROJECT",
        region = "us-east1",
        zone = "us-east1-b",
        labels = {{ app = "lrd" }},
    }},
    instances = {{
        dev = {{
            machine_type = "{machine_type}",
            nested_virt = true,
            image = {{ project = "rhel-cloud", family = "{image_family}" }},
            service_account = "lrd-{run_id}-sr",
            tools = ["opencode"],
        }},
        "target-1" = {{
            machine_type = "n2-standard-2",
            image = {{ project = "rhel-cloud", family = "{image_family}" }},
            service_account = null,
            disk_gb = 50,
        }},
        appliance = {{
            machine_type = "e2-small",
            image = {{ project = "rhel-cloud", family = "rhel-10" }},
            service_account = "lrd-appliance",
            services = [
                {{ name = "l7-proxy", kind = "squid", port = 3128 }},
                {{
                    name = "inference",
                    kind = "agentgateway",
                    image = "ghcr.io/agentgateway/agentgateway",
                    port = 4000,
                    upstream = "https://inference.example.com/v1",
                    credential = "inference-key",
                    models = ["example/*"],
                }},
            ],
        }},
    }},
    capabilities = {{
        "inference.example" = {{
            models = ["zai-org/glm-5-3"],
            api = "chat-completions",
        }},
    }},
    access = {{
        transport = "iap-ssh-oslogin",
        administrators = ["user:REPLACE_ME_ADMIN@example.com"],
    }},
    lifecycle = {{ ttl_hours = null }},
}}
"#
    )
}

// --- argv / command construction (pure data) ---

/// The dev VM instance name for a run id: `lrd-<run id>-vm`.
#[must_use]
pub fn vm_name(run_id: &str) -> String {
    format!("lrd-{run_id}-vm")
}

/// The `tofu init` argv (including argv[0]); run inside the tf dir.
#[must_use]
pub fn tofu_init_argv() -> Vec<String> {
    ["tofu", "init", "-input=false"]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// The `tofu apply` argv (including argv[0]); run inside the tf dir
/// with `var_file` relative to it. `-auto-approve` because `lrd run`
/// is itself the operator's explicit instruction to provision (the
/// resolved tfvars were printed and validated first).
#[must_use]
pub fn tofu_apply_argv(var_file: &str) -> Vec<String> {
    vec![
        "tofu".to_string(),
        "apply".to_string(),
        "-auto-approve".to_string(),
        format!("-var-file={var_file}"),
    ]
}

/// The remote readiness command, ported from the reference stack
/// recipe: bootstrap marker AND a real inference round-trip through
/// the appliance (a 404/500 appliance is not ready). `timeout`
/// bounds the whole remote command so one hung probe cannot outlive
/// the overall readiness deadline. The string is interpreted by the
/// remote shell; it contains no untrusted input.
///
/// The FIRST check is dev-init's fail-fast marker (round 4): the dev
/// VM's startup script runs once per boot and nothing restarts it, so
/// when it has exited nonzero the environment can never become ready
/// — the marker's content (the failing command) is echoed after the
/// reason so the final error carries it.
#[must_use]
pub fn readiness_command() -> String {
    format!(
        r#"timeout {PROBE_TIMEOUT_SECS} sh -c 'if [ -f /var/lib/lrd/dev-init-failed ]; then echo "readiness: dev-init gave up"; cat /var/lib/lrd/dev-init-failed; exit 1; fi; if [ ! -f /var/lib/lrd/bootstrap.json ]; then echo "readiness: bootstrap marker missing"; exit 1; fi; curl -fsS --max-time 30 -X POST http://lrd-appliance:4000/v1/chat/completions -H "Content-Type: application/json" -d "{{\"model\":\"example/glm\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":1}}" | grep -q "\"choices\"" || {{ echo "readiness: inference probe failed"; exit 1; }}'"#
    )
}

/// The `iap-ssh` arguments for the non-interactive readiness probe
/// against `lrd-<run id>-vm` (the `--command` form). `project` and
/// `zone` come from the RESOLVED spec (the resolver validates them;
/// the infra may not live in the CLI default zone).
#[must_use]
pub fn readiness_iap_args(project: &str, zone: &str, run_id: &str) -> IapSshArgs {
    IapSshArgs {
        project: project.to_string(),
        zone: zone.to_string(),
        name: vm_name(run_id),
        remote: Some(readiness_command()),
        account: crate::cli::env_account(),
        ssh_private_key: crate::cli::env_ssh_private_key(),
        ssh_user: crate::cli::env_ssh_user(),
    }
}

/// The `iap-ssh` arguments for an interactive seat against a NAMED
/// instance — the general form [`interactive_iap_args`] derives from
/// the run id. The registry-resolved attach path uses it directly:
/// the lease's `vm` field is the routing fact the banner prints, so
/// the seat and the banner must agree on it.
#[must_use]
pub fn interactive_iap_args_for(project: &str, zone: &str, name: &str) -> IapSshArgs {
    IapSshArgs {
        project: project.to_string(),
        zone: zone.to_string(),
        name: name.to_string(),
        remote: None,
        account: crate::cli::env_account(),
        ssh_private_key: crate::cli::env_ssh_private_key(),
        ssh_user: crate::cli::env_ssh_user(),
    }
}

/// The `iap-ssh` arguments for the interactive seat (no remote
/// command: gcloud allocates a PTY and the session inherits stdio).
/// Like the readiness probe, `project`/`zone` are the resolved
/// spec's, not the CLI defaults.
#[must_use]
pub fn interactive_iap_args(project: &str, zone: &str, run_id: &str) -> IapSshArgs {
    interactive_iap_args_for(project, zone, &vm_name(run_id))
}

/// The `iap-ssh` arguments that fetch the safe-outputs file from
/// the dev VM (the non-interactive `--command` form): the
/// environment-side half of the safe-outputs contract. The remote
/// command contains no untrusted input — the path is the well-known
/// constant, the instance name is derived from the validated run id.
#[must_use]
pub fn safe_outputs_iap_args(project: &str, zone: &str, run_id: &str) -> IapSshArgs {
    IapSshArgs {
        project: project.to_string(),
        zone: zone.to_string(),
        name: vm_name(run_id),
        remote: Some(format!("cat {SAFE_OUTPUTS_PATH}")),
        account: crate::cli::env_account(),
        ssh_private_key: crate::cli::env_ssh_private_key(),
        ssh_user: crate::cli::env_ssh_user(),
    }
}

/// The local hand-back filename: `<run id>-safe-outputs.jsonl` in
/// the current directory (the run id is a validated safe name
/// component, so no path traversal).
#[must_use]
pub fn safe_outputs_filename(run_id: &str) -> String {
    format!("{run_id}-safe-outputs.jsonl")
}

/// Decode collected (guest-controlled) bytes for the local file,
/// capped at [`MAX_COLLECTED_BYTES`]: returns the content and whether
/// it was truncated. A truncated file gets an explicit note line, so
/// the truncation is visible in the hand-back (and honestly fails
/// JSONL validation rather than silently dropping proposals).
#[must_use]
pub fn collected_content(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= MAX_COLLECTED_BYTES {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    // Lossy decoding handles the cut itself (invalid or partial
    // multibyte sequences become U+FFFD); no boundary arithmetic.
    (
        format!(
            "{}\n# output truncated at 1 MiB\n",
            String::from_utf8_lossy(&bytes[..MAX_COLLECTED_BYTES])
        ),
        true,
    )
}

/// Collect the safe-outputs JSONL from the dev VM and write it to
/// [`safe_outputs_filename`] in the current directory, printing the
/// summary line. Returns the local path when a non-empty file was
/// collected, `None` when the VM had no proposals (or the remote
/// `cat` failed, which is the missing-file case).
///
/// The content is GUEST-CONTROLLED, so both dimensions are bounded:
/// at most [`MAX_COLLECTED_BYTES`] bytes are kept (the rest is
/// drained and discarded, so a huge file or a `/dev/zero` symlink can
/// neither exhaust memory nor wedge the child on a full pipe) and the
/// SSH session gets a [`COLLECT_TIMEOUT`] deadline (a wedged
/// collection must not stall teardown — it is killed and reported as
/// nothing-collected).
///
/// MUST run before the pipe-watcher teardown drops the environment:
/// collect first, then destroy. A non-clean death of `lrd run`
/// cannot collect anything — CI runs that need the hand-back use
/// `--detach` and collect explicitly.
///
/// # Errors
///
/// A [`RunError`] only for local failures (writing the file); a
/// remote `cat` failure (typically the absent file) is reported on
/// stderr and yields `Ok(None)`.
pub fn collect_safe_outputs(
    project: &str,
    zone: &str,
    run_id: &str,
) -> Result<Option<PathBuf>, RunError> {
    let path = std::env::var("PATH").unwrap_or_default();
    let session = cli::spawn_iap_ssh(
        &safe_outputs_iap_args(project, zone, run_id),
        &path,
        Stdio::null(),
        Stdio::piped(),
        Stdio::piped(),
    )
    .map_err(|e| {
        RunError::new(
            "collect safe-outputs",
            format!("failed to start the IAP SSH session: {e}"),
        )
    })?;
    let cli::IapSshChild {
        mut child,
        tunnel: _tunnel,
    } = session;
    // The tunnel (metadata-key path) is held by `tunnel` and killed
    // when it drops at the end of this function — after the child is
    // reaped below.
    // The stderr pipe is read only after the child is reaped, so it
    // cannot fill and block the child in the meantime (gcloud's
    // diagnostics are far below a pipe's capacity).
    let stderr_pipe = child.stderr.take();
    // Reader thread: keeps at most MAX_COLLECTED_BYTES + 1 bytes (the
    // +1 makes truncation detectable in [`collected_content`]) and
    // drains the rest, so the child is never blocked on a full pipe.
    let reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            use std::io::Read as _;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let room = (MAX_COLLECTED_BYTES + 1).saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
            }
            buf
        })
    });
    // Deadline poll: try_wait in a loop rather than a blocking wait,
    // so an expired deadline can kill the child. `None` after the
    // loop means the deadline expired (or wait failed) and the child
    // was killed and reaped.
    let deadline = std::time::Instant::now() + COLLECT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    // Kill, then reap (the reader thread's pipe closes
                    // with the process, so it terminates too).
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let bytes = reader.map_or_else(Vec::new, |handle| handle.join().unwrap_or_default());
    let Some(status) = status else {
        eprintln!(
            "safe-outputs: collection from {SAFE_OUTPUTS_PATH} timed out after {}s \
             (killed); nothing collected",
            COLLECT_TIMEOUT.as_secs()
        );
        return Ok(None);
    };
    if !status.success() {
        // `cat` on a missing file is the common no-proposals case,
        // not a run failure; the remote stderr says which it was.
        let stderr = stderr_pipe.map_or_else(String::new, |mut pipe| {
            use std::io::Read as _;
            let mut s = String::new();
            let _ = pipe.read_to_string(&mut s);
            s
        });
        eprintln!(
            "safe-outputs: nothing collected from {SAFE_OUTPUTS_PATH} (exit {status}): {}",
            stderr.trim()
        );
        return Ok(None);
    }
    let (content, truncated) = collected_content(&bytes);
    if truncated {
        eprintln!(
            "safe-outputs: output truncated at {MAX_COLLECTED_BYTES} bytes (guest file exceeded the cap)"
        );
    }
    if content.trim().is_empty() {
        println!("safe-outputs: 0 proposals (none on the VM)");
        return Ok(None);
    }
    let filename = safe_outputs_filename(run_id);
    std::fs::write(&filename, content.as_bytes())
        .map_err(|e| RunError::new("collect safe-outputs", format!("{filename}: {e}")))?;
    // The file is written regardless; validation failures are
    // reported (and re-checked by `lrd validate-outputs`) but do not
    // discard the data.
    match safe_outputs::validate_jsonl(&content) {
        Ok(report) => println!("safe-outputs: {} -> {filename}", report.summary()),
        Err(e) => eprintln!("safe-outputs: {filename} written but FAILED validation: {e}"),
    }
    Ok(Some(PathBuf::from(&filename)))
}

/// The `tofu destroy` argv (including argv[0]); run inside the
/// run's scratch dir by the cleanup-watch child after the parent
/// died. Inherited stdio so the teardown output is visible to
/// whoever is watching. The var file is the run's own (it carries
/// the per-run network allocation the state's subnets were created
/// with).
#[must_use]
pub fn tofu_destroy_argv(var_file: &str) -> Vec<String> {
    vec![
        "tofu".to_string(),
        "destroy".to_string(),
        "-auto-approve".to_string(),
        format!("-var-file={var_file}"),
    ]
}

/// The argv (including argv[0]) for the pipe-watcher cleanup
/// subprocess: re-exec this very binary with the hidden
/// [`CLEANUP_WATCH_SUBCOMMAND`], the run's scratch dir to tear
/// down, and the run's var file for the destroy. Pure data — the
/// spawn itself is a real effect verified by real runs.
#[must_use]
pub fn cleanup_watch_argv(scratch_dir: &str, var_file: &str) -> Vec<String> {
    let exe =
        std::env::current_exe().map_or_else(|_| "lrd".to_string(), |p| p.display().to_string());
    vec![
        exe,
        CLEANUP_WATCH_SUBCOMMAND.to_string(),
        scratch_dir.to_string(),
        var_file.to_string(),
    ]
}

// --- run generation identity and teardown fences (roadmap 1h) ---

/// Generate a unique run generation token: `SplitMix64` over time,
/// the pid, and the process-wide nonce counter. Not a cryptographic
/// secret —
/// it only needs to be unique per lock acquisition so a freed and
/// re-acquired run-id scratch is never confused with its previous
/// occupant.
#[must_use]
pub fn new_generation_token() -> String {
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() ^ (u64::from(d.subsec_nanos()) << 20));
    let calls = NONCE_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mix = splitmix(t ^ (u64::from(std::process::id()) << 32) ^ (calls << 48));
    format!("{mix:016x}-{:08x}", std::process::id())
}

/// Read a scratch directory's current generation token
/// ([`GENERATION_NAME`] file). `None` when absent or unreadable —
/// the fence treats that as a mismatch, never as a pass.
#[must_use]
pub fn read_scratch_generation(scratch: &Path) -> Option<String> {
    std::fs::read_to_string(scratch.join(GENERATION_NAME))
        .ok()
        .map(|body| body.trim().to_string())
}

/// The `generation=` key's value in a lockfile body, when present.
#[must_use]
pub fn lock_body_generation(body: &str) -> Option<&str> {
    body.split_whitespace()
        .find_map(|token| token.strip_prefix("generation="))
}

/// The pure core of the generation fence: may an actor that was
/// spawned with generation `expected` still act on a scratch whose
/// generation file now reads `actual`? `Ok(())` when they match;
/// `Err` carries the loud refusal message (which must never be
/// silenced — the scratch belongs to someone else).
///
/// # Errors
///
/// `Err(message)` when the actor must not act: the generation
/// differs, or the scratch has no readable generation file.
pub fn generation_fence_decision(expected: &str, actual: Option<&str>) -> Result<(), String> {
    match actual {
        Some(a) if a == expected => Ok(()),
        Some(a) => Err(format!(
            "the scratch's generation is {a:?} but this teardown belongs to generation \
             {expected:?} — the run id was freed and re-acquired by a DIFFERENT run; \
             refusing to touch it"
        )),
        None => Err(format!(
            "the scratch has no {GENERATION_NAME} file (or it is unreadable) but this \
             teardown belongs to generation {expected:?} — the run id may have been \
             freed and re-acquired by a different run; refusing to touch it"
        )),
    }
}

/// The combined fence for a teardown actor that knows its
/// generation: the lockfile body (when a lock exists) AND the
/// scratch's generation file must both still name it. The lock body
/// check comes first because it is the ATOMIC claim: there is a
/// window in [`acquire_run_lock`] between the lock's creation
/// (already naming the new generation) and the generation file's
/// overwrite (still naming the old one) during which a stale
/// generation file alone would wrongly pass an old actor's fence —
/// the lock body closes it. A missing or generation-less lock body
/// defers to the generation-file decision (fail-closed there).
///
/// # Errors
///
/// `Err(message)` when the actor must not act: the lockfile body or
/// the generation file names a DIFFERENT generation, or the
/// generation file is absent/unreadable.
pub fn generation_fence_scratch_decision(expected: &str, scratch: &Path) -> Result<(), String> {
    if let Ok(body) = std::fs::read_to_string(scratch.join(RUN_LOCK_NAME))
        && let Some(current) = lock_body_generation(&body)
        && current != expected
    {
        return Err(format!(
            "the lockfile names generation {current:?} but this teardown belongs \
             to generation {expected:?} — the run id was freed and re-acquired by \
             a DIFFERENT run; refusing to touch it"
        ));
    }
    generation_fence_decision(expected, read_scratch_generation(scratch).as_deref())
}

/// How a teardown path verifies it still owns the run before
/// removing the lockfile at the end of a successful destroy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockReleaseFence {
    /// The cleanup-watch child: the lockfile body must still name
    /// this run generation (the token [`acquire_run_lock`] wrote
    /// into it). A replacement run's lock names a different
    /// generation, so the old child cannot remove it.
    Generation(String),
    /// `lrd destroy` (and any operator-driven teardown that does
    /// not know a generation): the lockfile body must be
    /// byte-identical to this snapshot taken before the destroy
    /// started. Destroy does not know which generation it is
    /// destroying — the read-modify-check is its fence.
    UnchangedLock(Option<String>),
}

/// The pure decision: given the lockfile's CURRENT body (`None` =
/// no lockfile), may this teardown path remove it?
#[must_use]
pub fn lock_release_allowed(fence: &LockReleaseFence, current: Option<&str>) -> bool {
    match fence {
        LockReleaseFence::Generation(token) => {
            current.is_some_and(|body| lock_body_generation(body) == Some(token.as_str()))
        }
        LockReleaseFence::UnchangedLock(snapshot) => snapshot.as_deref() == current,
    }
}

/// Whether a failed `tofu destroy` output looks like backend
/// state-lock contention (the parent-SIGKILL-during-apply race, see
/// [`DESTROY_CONTENTION_ATTEMPTS`]). HEURISTIC on purpose: the
/// marker substring is matched conservatively so an unrelated
/// failure is never retried; see [`STATE_LOCK_CONTENTION_MARKER`].
#[must_use]
pub fn is_state_lock_contention(output: &str) -> bool {
    output.contains(STATE_LOCK_CONTENTION_MARKER)
}

/// The pure retry decision for the shared teardown body: retry a
/// failed destroy only when the failure was classified as state-lock
/// contention AND attempts remain (`attempt` is 1-based).
#[must_use]
pub fn destroy_retry_decision(attempt: u32, was_contention: bool) -> bool {
    was_contention && attempt < DESTROY_CONTENTION_ATTEMPTS
}

/// The `ssh-poc` reservation refusal: the checked-in reference
/// stack owns that run id's GCP names with its own state authority
/// (tfstate alongside `infra/ssh-poc`, outside [`RUNS_DIR`]), so the
/// scratch-based runner must refuse it. `None` for every other
/// (valid) run id.
#[must_use]
pub fn run_id_reservation_refusal(run_id: &str) -> Option<String> {
    (run_id == RESERVED_RUN_ID).then(|| {
        format!(
            "run id {run_id:?} is reserved for the checked-in reference stack \
             (infra/ssh-poc): its tfstate lives there, outside {RUNS_DIR}/, so a \
             second state authority over the same GCP resource names would collide \
             with it. Choose a different run id"
        )
    })
}

// --- the run registry lease (work item #20, build-list item 2) ---
//
// The lifecycle binding's lease (docs/research/lifecycle-binding.md,
// "Who writes, when"): `lrd run` acquires `runs/<run-id>/lease` as
// its FIRST cloud effect — before the scratch directory, the local
// `run.lock`, and the tfvars, so a losing same-id racer (the 412)
// has created nothing at all — and every teardown path that
// completes a destroy releases it in the registry's record-first
// order. The protocol (the precondition-0 create, the generation
// receipt, the record-first release) is [`crate::registry`]'s; this
// section is the RUN-FLOW wiring: the opt-in gate, the field
// population, and the release sites.
//
// THE OPT-IN GATE, stated honestly: the registry bucket does not
// exist until the operator applies `infra/lrd-run-registry` (build
// item 1, the lrd-cache pattern — operator-applied once, after
// merge). A hard dependency would fail every dispatch's lease
// create with a 404 from the moment this wiring merges until that
// apply happens, so the lease is ACTIVE ONLY WHEN
// [`LRD_REGISTRY_BUCKET_ENV`] NAMES THE BUCKET: unset or empty means
// today's behavior exactly — no lease, no release, no `gcloud
// storage` call anywhere in the run or its teardowns. The cutover
// is the operator's two-step: apply the module, then set the
// variable (in CI, a protected project variable — the same
// maintainer-gated channel as AGENT_SPEC; for operator runs, the
// environment). The design's own residual already prices a bucket
// outage as "availability, not safety" once the registry is on;
// the gate keeps the pre-apply window from being that outage.

/// Environment variable naming the run registry bucket — the OPT-IN
/// gate for the lease. Unset or empty: no lease (today's behavior).
/// Set: must be a valid GCS bucket name (the shape
/// `infra/lrd-run-registry`'s `bucket_name` validates), and the
/// bucket's IAM must grant the lease-writer path to the credential
/// this run holds (the provisioner WIF principal in CI, the
/// operator's identity locally).
///
/// An operator-owned reserved channel (trust.rs
/// `OPERATOR_OWNED_VARS`): the supervisor sets it, never job code —
/// in untrusted-job mode it is refused like every other `LRD_*`
/// channel (the phase-1 runner passes registry configuration as a
/// structured input instead).
pub const LRD_REGISTRY_BUCKET_ENV: &str = "LRD_REGISTRY_BUCKET";

/// Environment variable overriding the lease TTL — the dispatch's
/// smaller-value channel (the design: "the dispatch may override it
/// with a smaller value"; the acceptance test's minutes-scale
/// TTLs). Bare seconds or `Ns`/`Nm`/`Nh`/`Nd` (the `CI_JOB_TIMEOUT`
/// shapes); zero is refused (a zero TTL would make the lease dead
/// on arrival and the run sweepable mid-flight).
pub const LRD_LEASE_TTL_ENV: &str = "LRD_LEASE_TTL";

/// The sum of the dispatched phase jobs' timeouts, from
/// `.gitlab-ci.yml`, historically agent-provision 2h + agent-session
/// 3h + agent-teardown 1h (the `SaaS` phase jobs retired 2026-12-17).
/// No legitimate dispatched pipeline outlives
/// this (each phase dies at its own bound), so it is the base the
/// lease's wall-clock expiry derives from. Pinned against the yaml
/// by test (`phase_timeout_sum_matches_the_ci_yaml`) so a timeout
/// edit cannot silently diverge the lease bound from the real one.
pub const PHASE_TIMEOUT_SUM_SECS: u64 = 6 * 60 * 60;

/// The default DISPATCHED lease TTL: the phase-timeout sum doubled
/// — the design's "generous margin included" (queue waits, phase
/// retries, and the destroy's own contention back-off all fit
/// inside the margin without a live run ever reading as expired).
pub const DISPATCHED_LEASE_TTL_SECS: u64 = 2 * PHASE_TIMEOUT_SUM_SECS;

/// The default OPERATOR lease TTL (7 days): an operator-driven `lrd
/// run` has no pipeline bound behind it, so the wall-clock bound is
/// the operator's own working horizon — long enough that a
/// multi-day debugging seat is never swept, short enough that an
/// abandoned one eventually is (the design's `expires_at` section).
pub const OPERATOR_LEASE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Parse a lease TTL override: all-digits as seconds, else
/// `N` followed by `s`/`m`/`h`/`d` — the `CI_JOB_TIMEOUT` shapes
/// the ACP client's clock already parses, so one duration dialect
/// covers the CI variables. Zero (and negative, which the digit
/// parse cannot express but the suffix parse could via overflow)
/// is refused.
///
/// # Errors
///
/// A message naming the value and the accepted shapes.
pub fn parse_lease_ttl(value: &str) -> Result<u64, String> {
    let refuse = |reason: &str| {
        Err(format!(
            "{LRD_LEASE_TTL_ENV}={value:?} is {reason}: the TTL is bare seconds \
             or N followed by s/m/h/d (e.g. 90m, 12h, 7d), and must be at least 1s"
        ))
    };
    if value.chars().all(|c| c.is_ascii_digit()) && !value.is_empty() {
        return match value.parse::<u64>() {
            Ok(0) => refuse("zero"),
            Ok(secs) => Ok(secs),
            Err(_) => refuse("too large to be a TTL"),
        };
    }
    let Some((number, unit)) = value.split_at_checked(value.len().saturating_sub(1)) else {
        return refuse("not a duration");
    };
    let unit_secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return refuse("not a duration"),
    };
    match number.parse::<u64>() {
        Ok(0) => refuse("zero"),
        Ok(n) => n
            .checked_mul(unit_secs)
            .ok_or_else(|| format!("{LRD_LEASE_TTL_ENV}={value:?} overflows the TTL space")),
        Err(_) => refuse("not a duration"),
    }
}

/// Resolve the lease TTL: an explicit override (the `--lease-ttl`
/// flag, or [`LRD_LEASE_TTL_ENV`] for a dispatch) wins; otherwise
/// the dispatched default ([`DISPATCHED_LEASE_TTL_SECS`] — a
/// pipeline id is present exactly when the run rides one) or the
/// operator default ([`OPERATOR_LEASE_TTL_SECS`]).
#[must_use]
pub fn lease_ttl_secs(pipeline_id: Option<u64>, override_ttl: Option<u64>) -> u64 {
    match override_ttl {
        Some(ttl) => ttl,
        None if pipeline_id.is_some() => DISPATCHED_LEASE_TTL_SECS,
        None => OPERATOR_LEASE_TTL_SECS,
    }
}

/// Whether `name` is a valid GCS bucket name — the shape
/// `infra/lrd-run-registry`'s `bucket_name` variable validates
/// (3-222 chars of `[a-z0-9._-]`, alphanumeric first and last), so
/// a typo'd [`LRD_REGISTRY_BUCKET_ENV`] value fails HERE, in
/// seconds, instead of as an opaque gcloud 404 deep in the acquire.
#[must_use]
pub fn is_valid_bucket_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 3 || bytes.len() > 222 {
        return false;
    }
    let ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    ok(bytes[0])
        && ok(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|&c| ok(c) || matches!(c, b'-' | b'_' | b'.'))
}

/// The lease's bucket from the environment (as `(name, value)`
/// pairs): `None` when [`LRD_REGISTRY_BUCKET_ENV`] is unset or
/// empty — the opt-in gate's off state, today's exact behavior.
///
/// # Errors
///
/// A message naming the variable when it is set to a value that is
/// not a valid bucket name: a configured registry must be
/// addressable, and a typo should fail before anything else runs.
pub fn lease_bucket_from_env(env: &[(String, String)]) -> Result<Option<String>, String> {
    let Some(raw) = env
        .iter()
        .find(|(key, _)| key == LRD_REGISTRY_BUCKET_ENV)
        .map(|(_, value)| value.trim())
    else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if !is_valid_bucket_name(raw) {
        return Err(format!(
            "{LRD_REGISTRY_BUCKET_ENV}={raw:?} is not a valid GCS bucket name \
             (3-222 chars of lowercase letters, digits, '-', '_' and '.', \
             alphanumeric first and last) — unset it to run without the \
             registry lease, or name the bucket infra/lrd-run-registry created"
        ));
    }
    Ok(Some(raw.to_string()))
}

/// The dispatch pipeline behind the run, from `CI_PIPELINE_ID`: the
/// fast path's router in the lease body (`None` for operator runs
/// with no dispatch pipeline behind them — the variable exists only
/// inside GitLab CI jobs, which is exactly the dispatched shape).
///
/// # Errors
///
/// A message naming the variable when it is set but not a number:
/// GitLab always sets digits, so anything else is a broken
/// environment, and a garbage pipeline id would corrupt the fast
/// path's routing (it would read every leased run as
/// forge-unknown). Fail fast, in seconds.
pub fn pipeline_id_from_env(env: &[(String, String)]) -> Result<Option<u64>, String> {
    match env.iter().find(|(key, _)| key == "CI_PIPELINE_ID") {
        None => Ok(None),
        Some((_, raw)) => {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(None);
            }
            raw.parse::<u64>().map(Some).map_err(|_| {
                format!(
                    "CI_PIPELINE_ID={raw:?} is not a pipeline id (a number) — the \
                     lease's pipeline routing needs the real one"
                )
            })
        }
    }
}

/// Whether a GitLab project path is shape-valid (the dispatch
/// guards' rule: path segments of `[A-Za-z0-9_.-]`, at least two,
/// joined by `/`).
#[must_use]
fn is_valid_project_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').count() >= 2
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
        && !path.starts_with('/')
        && !path.ends_with('/')
}

/// The lease's issue pointer — where the run reports to humans, so
/// the reconcile sweep's best-effort note finds the run's home —
/// from the dispatch variables: `AGENT_TARGET_ISSUE` (the target
/// issue's iid) plus `AGENT_TARGET_PROJECT` (the issue's project,
/// defaulting to `CI_PROJECT_PATH`, exactly the
/// the retired `resolve-run` block's `TARGET_PROJECT` derivation). No target
/// issue (the `--no-target` dispatch shape, an MR-targeted
/// dispatch, or an operator run): `None` — the pointer is optional
/// reporting data.
///
/// # Errors
///
/// A message naming the variable when the shape is confused: an
/// iid that is not digits, a project that is not a path, or an
/// issue with neither project variable to anchor it. A confused
/// dispatch should fail in seconds, not after the environment is
/// up (the container-auth pre-provision discipline).
pub fn issue_pointer_from_env(
    env: &[(String, String)],
) -> Result<Option<crate::registry::IssuePointer>, String> {
    let value = |name: &str| {
        env.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.trim().to_string())
    };
    let Some(raw_iid) = value("AGENT_TARGET_ISSUE") else {
        return Ok(None);
    };
    if raw_iid.is_empty() {
        return Ok(None);
    }
    let iid = raw_iid.parse::<u64>().map_err(|_| {
        format!(
            "AGENT_TARGET_ISSUE={raw_iid:?} is not an issue iid (a number) — the \
             lease's issue pointer needs the real target"
        )
    })?;
    let project = value("AGENT_TARGET_PROJECT")
        .or_else(|| value("CI_PROJECT_PATH"))
        .ok_or_else(|| {
            "AGENT_TARGET_ISSUE is set but neither AGENT_TARGET_PROJECT nor \
             CI_PROJECT_PATH is — the issue pointer has no project to anchor \
             the note to"
                .to_string()
        })?;
    if !is_valid_project_path(&project) {
        return Err(format!(
            "the lease's issue project {project:?} is not a GitLab project path \
             (e.g. REPLACE_ME_GROUP/forge-agent-infra)"
        ));
    }
    Ok(Some(crate::registry::IssuePointer { project, iid }))
}

/// The identity facts a run's lease record is built from — the
/// design's record shape as data: the caller's identity (run id,
/// generation — minted before any cloud effect), the dispatch
/// router (`pipeline_id`), the resolved spec's placement
/// (`project`/`zone`), the reporting pointer (`issue`), and the
/// clock inputs (`ttl_secs`, `now_unix`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseFacts {
    /// The run id (the lease's key).
    pub run_id: String,
    /// The acquisition's incarnation token.
    pub generation: String,
    /// The dispatch pipeline behind the run, when there is one.
    pub pipeline_id: Option<u64>,
    /// The GCP project the environment lives in (the RESOLVED
    /// spec's — the infra may not live in the CLI default zone's
    /// project).
    pub project: String,
    /// The zone the dev VM runs in (the resolved spec's).
    pub zone: String,
    /// Where the run reports to humans (the sweep's note pointer).
    pub issue: Option<crate::registry::IssuePointer>,
    /// The wall-clock bound, in seconds.
    pub ttl_secs: u64,
    /// Unix seconds now (`created`'s clock).
    pub now_unix: crate::registry::UnixSeconds,
}

/// Build the run's lease record from its identity facts — the pure
/// field population (everything the design's record shape carries):
/// `vm`/`prefix` derived from the run id, `state` live, and
/// `created`/`expires_at` from `now_unix` plus the TTL —
/// `expires_at` formatted by the registry's own
/// [`crate::registry::format_rfc3339_utc`] so the readers' parser
/// round-trips it by construction.
///
/// # Errors
///
/// A message when `ttl_secs` overflows the timestamp space (a TTL
/// no clock can represent would make `expires_at` unparseable —
/// which the registry conservatively reads as never-expiring, the
/// opposite of the bound's meaning; refuse it at the door).
pub fn build_lease_record(facts: &LeaseFacts) -> Result<crate::registry::LeaseRecord, String> {
    let LeaseFacts {
        run_id,
        generation,
        pipeline_id,
        project,
        zone,
        issue,
        ttl_secs,
        now_unix,
    } = facts;
    let ttl = i64::try_from(*ttl_secs)
        .ok()
        .and_then(|ttl| now_unix.checked_add(ttl))
        .ok_or_else(|| format!("the lease TTL {ttl_secs}s overflows the clock"))?;
    Ok(crate::registry::LeaseRecord {
        run_id: run_id.clone(),
        generation: generation.clone(),
        state: crate::registry::RecordState::Live,
        created: crate::registry::format_rfc3339_utc(*now_unix),
        expires_at: crate::registry::format_rfc3339_utc(ttl),
        pipeline_id: *pipeline_id,
        project: project.clone(),
        zone: zone.clone(),
        vm: vm_name(run_id),
        prefix: resolve::resource_prefix(run_id),
        issue: issue.clone(),
    })
}

/// The lease-release context a teardown actor holds: the registry
/// bucket, the run id, and the generation token the actor's release
/// is receipted on (the lease BODY must still name it — the
/// cross-runner ABA fence; see [`crate::registry::release`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRelease {
    /// The registry bucket (the gate variable's value).
    pub bucket: String,
    /// The run being released.
    pub run_id: String,
    /// The generation this actor holds.
    pub generation: String,
}

/// Resolve a SCRATCH-BASED actor's release context (`lrd destroy`,
/// the CI no-tfvars path): the bucket from the environment gate,
/// the generation from the scratch's [`GENERATION_NAME`] file — the
/// authoritative copy that survives the run process and, in CI,
/// rides the artifact into the teardown container.
///
/// # Errors
///
/// `Ok(None)` when the registry is not configured (the gate's off
/// state — no release, today's behavior). `Err(message)` when it IS
/// configured but the scratch carries no readable generation file:
/// the actor holds no token to receipt the release on, so it must
/// touch nothing — the message names the reconcile pass's reclaim
/// as the recovery (the lease's TTL bounds the wait).
pub fn lease_release_for(scratch: &Path, run_id: &str) -> Result<Option<LeaseRelease>, String> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let Some(bucket) = lease_bucket_from_env(&env)? else {
        return Ok(None);
    };
    match read_scratch_generation(scratch) {
        Some(generation) => Ok(Some(LeaseRelease {
            bucket,
            run_id: run_id.to_string(),
            generation,
        })),
        None => Err(format!(
            "the run registry is configured ({LRD_REGISTRY_BUCKET_ENV}={bucket:?}) but {} \
             carries no readable {} file — this teardown holds no generation token to \
             receipt a lease release on, so it will not touch the lease; the reconcile \
             pass's reclaim frees the id once the run is dead (the lease TTL bounds \
             the wait)",
            scratch.join(GENERATION_NAME).display(),
            GENERATION_NAME
        )),
    }
}

/// The cleanup-watch child's release context: the bucket from the
/// environment gate (inherited from `lrd run`), the run id parsed
/// from the var-file name (`<run-id>.tfvars.json` — the child's
/// argv is deliberately two-argument and stable), and the
/// generation from the child's own [`LRD_RUN_GENERATION_ENV`]
/// token.
///
/// # Errors
///
/// `Ok(None)` when the registry is not configured (the gate's off
/// state). `Err(message)` when it is configured but the release
/// context cannot be derived — an invalid bucket name, or a
/// var-file name that does not carry the run id (an internal
/// invariant break: the parent built it with
/// [`run_tfvars_filename`]) — the caller warns and proceeds without
/// a release (the destroy must not be blocked; the reconcile
/// pass's reclaim is the backstop).
pub fn lease_release_for_watch(
    var_file: &str,
    generation: &str,
) -> Result<Option<LeaseRelease>, String> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let bucket = lease_bucket_from_env(&env)?;
    let Some(bucket) = bucket else {
        return Ok(None);
    };
    let run_id = var_file
        .strip_suffix(".tfvars.json")
        .filter(|id| !id.is_empty() && resolve::is_valid_run_id(id))
        .ok_or_else(|| {
            format!(
                "the var-file name {var_file:?} does not carry the run id (expected \
                 <run-id>.tfvars.json, the run_tfvars_filename shape)"
            )
        })?;
    Ok(Some(LeaseRelease {
        bucket,
        run_id: run_id.to_string(),
        generation: generation.to_string(),
    }))
}

/// Acquire the run's registry lease through the real gcloud-storage
/// adapter — the run's FIRST cloud effect. The one `gcloud storage
/// cp --if-generation-match=0` of the acquire, then the registry's
/// own validation and 412 classification ([`crate::registry::acquire`]).
///
/// # Errors
///
/// A [`RunError`] whose message is the acquire failure — on the 412
/// fence, the registry's `Held` rendering with the WINNER'S FACTS
/// (pipeline id, created, expires, generation) plus the remedies,
/// so the loser's job log names exactly what holds the id.
pub fn acquire_run_lease(
    lease: &crate::registry::LeaseRecord,
    bucket: &str,
    path: &str,
) -> Result<(), RunError> {
    let mut store = crate::registry::GcloudStorage::new(bucket, path);
    crate::registry::acquire(&mut store, lease)
        .map_err(|e| RunError::new("acquire run lease", e.to_string()))
}

/// Release the run's registry lease — the record-first order and
/// both fences are [`crate::registry::release`]'s; this is the
/// subprocess adapter plus the `finished` timestamp.
///
/// # Errors
///
/// A [`RunError`] carrying the release refusal or storage failure
/// (the caller decides loudness: the in-process teardown paths are
/// best-effort, the `lrd registry release` subcommand reports).
pub fn release_run_lease(
    lease: &LeaseRelease,
    outcome: crate::registry::TeardownOutcome,
    path: &str,
) -> Result<crate::registry::ReleaseOutcome, RunError> {
    let finished = crate::bootstrap::utc_rfc3339(SystemTime::now());
    let mut store = crate::registry::GcloudStorage::new(&lease.bucket, path);
    crate::registry::release(
        &mut store,
        &lease.run_id,
        &lease.generation,
        outcome,
        &finished,
    )
    .map_err(|e| RunError::new("release run lease", e.to_string()))
}

/// The best-effort release every in-process teardown path uses
/// after its own load-bearing work succeeded (the destroy, or the
/// nothing-to-destroy early exit): a failed release leaves the
/// lease held — the TTL reclaims it via the reconcile pass, slower,
/// still correct (the design's "best-effort-but-loud") — so it
/// WARNS and never fails the path it rides on. The outcomes that
/// matter print: a clean release, a concurrent winner (the benign
/// 412), and no lease at all (someone else's release won first, or
/// the run never leased — both fine).
fn release_run_lease_best_effort(lease: &LeaseRelease, outcome: crate::registry::TeardownOutcome) {
    let path = std::env::var("PATH").unwrap_or_default();
    match release_run_lease(lease, outcome, &path) {
        Ok(crate::registry::ReleaseOutcome::Released) => {
            eprintln!(
                "lrd: run-registry lease for {:?} released (terminal record: {})",
                lease.run_id,
                outcome_str(outcome)
            );
        }
        Ok(crate::registry::ReleaseOutcome::NoLease) => {
            eprintln!(
                "lrd: no run-registry lease for {:?} — nothing to release",
                lease.run_id
            );
        }
        Ok(crate::registry::ReleaseOutcome::ConcurrentRelease) => {
            eprintln!(
                "lrd: run-registry lease for {:?} was released concurrently (the \
                 benign fence) — nothing of the winner's was touched",
                lease.run_id
            );
        }
        Err(e) => {
            eprintln!(
                "lrd: WARNING: the run-registry lease release failed ({e}) — the \
                 lease stays held; the reconcile pass's reclaim frees the id once \
                 the run is dead (the lease TTL bounds the wait)"
            );
        }
    }
}

/// The terminal-record outcome as report text.
fn outcome_str(outcome: crate::registry::TeardownOutcome) -> &'static str {
    match outcome {
        crate::registry::TeardownOutcome::Destroyed => "destroyed",
        crate::registry::TeardownOutcome::Failed => "failed",
        crate::registry::TeardownOutcome::OrphanedSwept => "orphaned-swept",
    }
}

// --- runner (real effects; verified by real runs, not tests) ---

/// A `run` failure: the step that failed plus a specific message,
/// mirroring `BootstrapError`'s step-name style.
#[derive(Debug)]
pub struct RunError {
    /// Name of the failed step, e.g. `tofu apply`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl RunError {
    fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

/// The pipe-watcher cleanup subprocess: its stdin is one end of a
/// `UnixStream` pair (the returned parent end), and it runs in its
/// own process group so terminal-group signals (Ctrl-C) that kill
/// the parent do not reach it — only an explicit kill of ITS pid
/// could, and nothing does that. When the parent dies for ANY reason
/// (clean exit, signal, SIGKILL, crash) the parent end is dropped by
/// the kernel and the child sees EOF on stdin, triggering the
/// teardown. The caller must keep the returned handle alive for the
/// whole run.
///
/// The child is spawned with the run's GENERATION token
/// ([`LRD_RUN_GENERATION_ENV`]): its authority to destroy and to
/// remove the lock is fenced on that token still matching the
/// scratch's [`GENERATION_NAME`] file, so it can never act on a
/// replacement run that re-acquired a freed run-id scratch.
fn spawn_cleanup_child(
    scratch_dir: &str,
    var_file: &str,
    generation: &str,
) -> Result<CleanupWatch, RunError> {
    let argv = cleanup_watch_argv(scratch_dir, var_file);
    let (parent_end, child_end) = UnixStream::pair().map_err(|e| {
        RunError::new(
            "spawn cleanup watcher",
            format!("failed to create stream pair: {e}"),
        )
    })?;
    let child = Command::new(&argv[0])
        .args(&argv[1..])
        .env(LRD_RUN_GENERATION_ENV, generation)
        .stdin(Stdio::from(Into::<std::os::fd::OwnedFd>::into(child_end)))
        .process_group(0)
        .spawn()
        .map_err(|e| {
            RunError::new(
                "spawn cleanup watcher",
                format!("failed to spawn {}: {e}", argv.join(" ")),
            )
        })?;
    // Dropping the Child handle does NOT kill the process; the child
    // outlives this run by design and is reparented when the parent
    // dies (which is exactly its trigger).
    drop(child);
    Ok(CleanupWatch { parent_end })
}

/// The live pipe-watcher: dropping this (or dying, which closes the
/// fd in the kernel) closes the pipe and triggers the teardown.
struct CleanupWatch {
    /// Held for the whole run; EOF on the child's end is the
    /// dead-man's switch.
    parent_end: UnixStream,
}

impl Drop for CleanupWatch {
    fn drop(&mut self) {
        // Close the pipe deliberately (clean exit path); the kernel
        // does the same for every non-clean death mode.
        let _ = self.parent_end.shutdown(std::net::Shutdown::Both);
    }
}

/// Remove the run's lockfile when (and only when) the fence still
/// holds; prints the outcome. Best-effort like [`release_run_lock`],
/// but GATED: a fence mismatch means the run id now belongs to a
/// different run and its lock must survive.
fn release_lock_fenced(scratch: &Path, fence: &LockReleaseFence) {
    let lock_path = scratch.join(RUN_LOCK_NAME);
    let current = std::fs::read_to_string(&lock_path).ok();
    if !lock_release_allowed(fence, current.as_deref()) {
        eprintln!(
            "lrd: keeping {} — the release fence no longer matches (the run id belongs \
             to a different run now); not removing it",
            lock_path.display()
        );
        return;
    }
    match std::fs::remove_file(&lock_path) {
        Ok(()) => eprintln!("lrd: released {}", lock_path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!(
            "lrd: WARNING: failed to remove {} ({e}); remove it manually before \
             re-running this run id",
            lock_path.display()
        ),
    }
}

/// Run one `tofu destroy` attempt in the run's scratch dir,
/// returning its status and combined output (pure effect wrapper:
/// the classification and retry decisions live in
/// [`is_state_lock_contention`] / [`destroy_retry_decision`]).
fn destroy_once(
    scratch: &Path,
    argv: &[String],
) -> Result<(std::process::ExitStatus, String), RunError> {
    use std::io::{BufRead as _, BufReader};
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(scratch)
        // `-auto-approve` means tofu asks nothing; a null stdin keeps
        // any stray prompt from inheriting the watcher's EOF-triggered
        // stdin (which would make it exit immediately).
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            RunError::new(
                "tofu destroy",
                format!("failed to run tofu in {}: {e}", scratch.display()),
            )
        })?;
    // Piped + tee THREADS: the destroy takes minutes, so the output
    // must stream live (a hung destroy is otherwise indistinguishable
    // from a working one in CI logs) while still being accumulated
    // for contention classification.
    let accumulate = |stream: Option<std::process::ChildStdout>| {
        stream.map(|s| {
            std::thread::spawn(move || {
                let mut text = String::new();
                let mut reader = BufReader::new(s);
                let mut buf = Vec::new();
                loop {
                    buf.clear();
                    let n = match reader.read_until(b'\n', &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    print!("{chunk}");
                    text.push_str(&chunk);
                }
                text
            })
        })
    };
    let out_handle = accumulate(child.stdout.take());
    let err_handle = child.stderr.take().map(|s| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let mut reader = BufReader::new(s);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                let n = match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let chunk = String::from_utf8_lossy(&buf[..n]);
                eprint!("{chunk}");
                text.push_str(&chunk);
            }
            text
        })
    });
    let mut text = String::new();
    if let Some(h) = out_handle
        && let Ok(t) = h.join()
    {
        text.push_str(&t);
    }
    if let Some(h) = err_handle
        && let Ok(t) = h.join()
    {
        text.push_str(&t);
    }
    let _ = std::io::stdout().flush();
    let status = child.wait().map_err(|e| {
        RunError::new(
            "tofu destroy",
            format!("failed to wait for tofu in {}: {e}", scratch.display()),
        )
    })?;
    Ok((status, text))
}

/// Run the shared teardown body: `tofu destroy` in the run's
/// scratch dir with the run's var file (which carries the per-run
/// network allocation), removing the run's lockfile ONLY on a
/// successful destroy AND only when the release fence still holds.
/// This is the one teardown body shared by the cleanup-watch child
/// and `lrd destroy <run-id>` — both go through
/// [`tofu_destroy_argv`], so there is exactly one destroy argv
/// builder. The scratch dir itself (and its state file) is kept:
/// the state is the evidence of what was destroyed, and removing
/// the directory would race anything still reading it.
///
/// The registry lease rides the same success path (`lease`, when
/// the run holds one): after the fenced lock release, the
/// record-first release — terminal record, then the preconditioned
/// lease delete — best-effort-but-loud, exactly like the lock
/// release (a failed release leaves the lease held and the TTL
/// reclaims it; it must never fail a destroy that succeeded). A
/// FAILED destroy keeps the lease for the same reason it keeps the
/// lockfile: the environment may be partially up, so the run id
/// must not be silently re-claimable while its resources exist.
///
/// A destroy failure that looks like backend state-lock contention
/// (the parent-SIGKILLed-mid-apply race: the orphaned apply still
/// holds the local state lock) is retried up to
/// [`DESTROY_CONTENTION_ATTEMPTS`] times with
/// [`DESTROY_CONTENTION_BACKOFF`] between attempts, so the apply
/// can finish and release first instead of the watcher giving up
/// and orphaning the infrastructure. For a [`LockReleaseFence::Generation`]
/// fence the generation is re-checked before EVERY attempt: a
/// destroy must stop the moment the scratch stops belonging to this
/// run.
///
/// # Errors
///
/// A [`RunError`] only for the pre-tofu step (spawning tofu);
/// tofu's own failure is reported by its exit code (and leaves the
/// lockfile in place: the environment may be partially up and the
/// run id must not be silently reusable).
pub fn destroy_scratch(
    scratch: &Path,
    var_file: &str,
    release_fence: &LockReleaseFence,
    lease: Option<&LeaseRelease>,
) -> Result<ExitCode, RunError> {
    let argv = tofu_destroy_argv(var_file);
    let mut attempt = 1u32;
    let status = loop {
        if let LockReleaseFence::Generation(token) = release_fence
            && let Err(refusal) = generation_fence_scratch_decision(token, scratch)
        {
            eprintln!("lrd: REFUSING teardown: {refusal}");
            return Ok(ExitCode::from(FENCE_REFUSED_EXIT));
        }
        let (status, text) = destroy_once(scratch, &argv)?;
        if status.success() || !destroy_retry_decision(attempt, is_state_lock_contention(&text)) {
            break status;
        }
        eprintln!(
            "lrd: destroy failed with state-lock contention (attempt {attempt}/{}) — \
             the previous apply may still be running and holding the lock; retrying \
             in {}s",
            DESTROY_CONTENTION_ATTEMPTS,
            DESTROY_CONTENTION_BACKOFF.as_secs()
        );
        std::thread::sleep(DESTROY_CONTENTION_BACKOFF);
        attempt += 1;
    };
    if status.success() {
        eprintln!("lrd: environment torn down");
        // The routing marker: a destroyed scratch must not shadow a
        // newer remote run of the same id (the state stays as
        // evidence; the marker tells `lrd status/outputs/attach` to
        // take the GitLab-side view). Best-effort: an unwritable
        // marker only degrades routing to the pre-marker behavior.
        let _ = std::fs::write(scratch.join(crate::worker::DESTROYED_MARKER), "destroyed\n");
        release_lock_fenced(scratch, release_fence);
        // The registry lease, after the fenced lock release: the
        // destroy completed, so the run is terminal — the
        // record-first release (best-effort-but-loud, see the fn
        // docs). Terminality written after the destroy is also what
        // makes the sweep race-free (the design's "why the loop
        // reconciles after launcher authority is gone": the destroy
        // removed the per-run launcher SA with the stack).
        if let Some(lease) = lease {
            release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Destroyed);
        }
    } else {
        // NIT-flagged honesty: the failed destroy keeps the lease
        // exactly like the lockfile, and the operator recovering by
        // hand needs to know BOTH holds — the id stays leased (and
        // same-id re-dispatches 412) until the destroy is completed
        // or the TTL reclaims.
        let lease_note = lease.map_or_else(String::new, |lease| {
            format!(
                " The run-registry lease for {:?} stays held too, until a \
                 successful destroy releases it (or its TTL expires and the \
                 reconcile pass reclaims the id).",
                lease.run_id
            )
        });
        eprintln!(
            "lrd: WARNING: teardown exited {status}; the lockfile {} is kept — the \
             environment may be partially up. Destroy it manually (e.g. `lrd destroy \
             <run-id>`, or `tofu destroy -auto-approve -var-file={var_file}` in {}), \
             then remove the lockfile.{lease_note}",
            scratch.join(RUN_LOCK_NAME).display(),
            scratch.display()
        );
    }
    // tofu's exit code, truncated to the u8 ExitCode can carry (tofu
    // only uses small codes in practice); a signal death is MAX.
    Ok(ExitCode::from(
        status
            .code()
            .map_or(u8::MAX, |c| u8::try_from(c).unwrap_or(u8::MAX)),
    ))
}

/// Run the hidden `__cleanup-watch` subcommand body: block until EOF
/// on stdin (the parent died), then tear the run's scratch down via
/// the shared [`destroy_scratch`] — fenced on the generation token
/// the parent passed in [`LRD_RUN_GENERATION_ENV`].
///
/// The ordering contract with the parent (roadmap 1h, the
/// "especially easy" early-exit variant): once this child is alive,
/// ONLY the child releases the run lock — and the registry lease,
/// when the run holds one (the same sole-releaser rule, one fence):
/// the parent's pre-apply failure paths skip their own releases in
/// non-detach mode; this child — holding the same generation — does
/// them instead.
///
/// Nothing-to-destroy shortcut: when the scratch has no
/// `.terraform` directory, `tofu init` never completed here — and a
/// running `tofu apply` requires a completed init — so there is
/// provably nothing to destroy; the child skips tofu and releases
/// the (fenced) lock and lease directly.
///
/// # Errors
///
/// A [`RunError`] for the pre-tofu steps (missing generation env,
/// stdin read, spawning tofu); tofu's own failure is reported by its
/// exit code (and leaves the lockfile in place: the environment may
/// be partially up and the run id must not be silently reusable).
pub fn run_cleanup_watch(scratch_dir: &str, var_file: &str) -> Result<ExitCode, RunError> {
    let scratch = Path::new(scratch_dir);
    let generation = std::env::var(LRD_RUN_GENERATION_ENV)
        .ok()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            RunError::new(
                "cleanup watch",
                format!(
                    "{LRD_RUN_GENERATION_ENV} is not set: this subcommand is spawned by \
                     `lrd run`, which passes the run's generation token (the teardown \
                     fence) in the environment"
                ),
            )
        })?;
    // The registry lease context, when the run holds one: the bucket
    // from the inherited environment gate, the generation from this
    // child's own token. A context that cannot be derived (an
    // invalid bucket name, an invariant-broken var-file name) is
    // reported and skipped — never a release under a guessed run id,
    // and never a reason to skip the destroy itself.
    let lease = match lease_release_for_watch(var_file, &generation) {
        Ok(lease) => lease,
        Err(message) => {
            eprintln!(
                "lrd run: WARNING: the run-registry lease cannot be released by the \
                 cleanup watcher ({message}); the reconcile pass's reclaim frees it"
            );
            None
        }
    };
    // Drain stdin until EOF: this is the wait for the parent to die.
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    std::io::copy(&mut lock, &mut std::io::sink())
        .map_err(|e| RunError::new("cleanup watch", format!("failed to read stdin: {e}")))?;
    drop(lock);
    eprintln!("lrd run: parent exited — tearing down the environment");
    // Generation fence, up front: refuse loudly and touch nothing if
    // the scratch now belongs to a different run.
    if let Err(refusal) = generation_fence_scratch_decision(&generation, scratch) {
        eprintln!("lrd: REFUSING teardown: {refusal}");
        return Ok(ExitCode::from(FENCE_REFUSED_EXIT));
    }
    if !scratch.join(".terraform").exists() {
        eprintln!(
            "lrd run: nothing was initialized in {} — nothing to destroy",
            scratch.display()
        );
        release_lock_fenced(scratch, &LockReleaseFence::Generation(generation.clone()));
        if let Some(lease) = &lease {
            // Nothing was ever applied: the run ended without a
            // destroy because there was nothing to destroy — the
            // terminal record says `failed` (the run did fail; that
            // is why the parent died mid-bring-up).
            release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let code = destroy_scratch(
        scratch,
        var_file,
        &LockReleaseFence::Generation(generation.clone()),
        lease.as_ref(),
    )?;
    if code != ExitCode::SUCCESS && !scratch.join(TFSTATE_NAME).is_file() {
        // The destroy failed but nothing was ever applied under this
        // lock (no state file): the failure is debris-level (e.g. a
        // half-failed init left .terraform without providers), so the
        // run id must not stay held by it.
        eprintln!(
            "lrd run: no {} in {} — nothing was applied; releasing the lock anyway",
            TFSTATE_NAME,
            scratch.display()
        );
        release_lock_fenced(scratch, &LockReleaseFence::Generation(generation));
        if let Some(lease) = &lease {
            release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
        }
        return Ok(ExitCode::SUCCESS);
    }
    Ok(code)
}

/// Run the `registry release` subcommand: release the run's registry
/// lease keyed on the scratch's [`GENERATION_NAME`] file — the
/// NO-DESTROY teardown path's release (the retired teardown's no-tfvars
/// exit: `lrd run` acquires the lease as its first cloud effect and
/// a run that died before writing tfvars holds a lease over ZERO
/// resources, which no destroy will ever release). The design's
/// reclaim step would free it on the next `lrd reconcile` pass;
/// with the lease wired into `lrd run`, the teardown job can
/// release it directly, in seconds instead of at the next pass.
///
/// The terminal record says `failed` (the run ended without a
/// destroy because it died mid-bring-up). The generation receipt
/// is the scratch's copy of the token — the release's own fence
/// (the lease body must still name it), so a replacement run that
/// re-acquired the id in between is refused, never deleted.
///
/// # Errors
///
/// A [`RunError`] when the registry is configured but the release
/// could not be derived or performed (no scratch generation file —
/// the actor holds no token; or the storage failure). An
/// UNCONFIGURED registry is not an error: exit 0 with a note (the
/// opt-in gate's off state — the CI script calls this
/// unconditionally and must not fail on it).
pub fn run_registry_release(run_id: &str) -> Result<ExitCode, RunError> {
    let run_id = checked_release_run_id(run_id)?;
    let scratch = run_scratch_dir(&run_id);
    let lease =
        lease_release_for(&scratch, &run_id).map_err(|e| RunError::new("registry release", e))?;
    let Some(lease) = lease else {
        println!(
            "run registry not configured ({LRD_REGISTRY_BUCKET_ENV} unset or empty) — \
             nothing to release"
        );
        return Ok(ExitCode::SUCCESS);
    };
    let path = std::env::var("PATH").unwrap_or_default();
    match release_run_lease(&lease, crate::registry::TeardownOutcome::Failed, &path)? {
        crate::registry::ReleaseOutcome::Released => {
            println!(
                "released the run-registry lease for {:?} (terminal record: failed — \
                 the run ended without a destroy)",
                lease.run_id
            );
        }
        crate::registry::ReleaseOutcome::NoLease => {
            println!(
                "no run-registry lease for {:?} — nothing to release (the run never \
                 leased, or a concurrent release won first)",
                lease.run_id
            );
        }
        crate::registry::ReleaseOutcome::ConcurrentRelease => {
            println!(
                "the run-registry lease for {:?} was released concurrently (the benign \
                 fence) — nothing of the winner's was touched",
                lease.run_id
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Validate a `registry release` run id (the same rule every
/// run-id consumer applies — it derives the scratch path and the
/// lease key).
fn checked_release_run_id(run_id: &str) -> Result<String, RunError> {
    if run_id.len() > resolve::MAX_RUN_ID_LEN {
        return Err(RunError::new(
            "registry release",
            format!(
                "run id {run_id:?} is {} characters but the maximum is {}",
                run_id.len(),
                resolve::MAX_RUN_ID_LEN
            ),
        ));
    }
    if !resolve::is_valid_run_id(run_id) {
        return Err(RunError::new(
            "registry release",
            format!(
                "invalid run id {run_id:?}: must be 1-{} characters of lowercase \
                 letters, digits, or interior hyphens",
                resolve::MAX_RUN_ID_LEN
            ),
        ));
    }
    if let Some(message) = run_id_reservation_refusal(run_id) {
        return Err(RunError::new("registry release", message));
    }
    Ok(run_id.to_string())
}

/// Run `argv[0] argv[1..]` in `dir` with inherited stdio so output
/// streams live; the real effect the operator sees.
fn run_in_dir(step: &'static str, dir: &Path, argv: &[String]) -> Result<(), RunError> {
    let status = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| RunError::new(step, format!("failed to run {}: {e}", argv[0])))?;
    if status.success() {
        Ok(())
    } else {
        Err(RunError::new(
            step,
            format!("`{}` exited with {status}", argv.join(" ")),
        ))
    }
}

// --- per-run scratch directory (roadmap 1a: parallel environments) ---

/// The per-run tfvars file name: named for the trusted RUN ID (the
/// invocation's identity), not the spec's self-declared name, so
/// concurrent runs never collide on the file and CI can derive it
/// from the run id alone.
#[must_use]
pub fn run_tfvars_filename(run_id: &str) -> String {
    format!("{run_id}.tfvars.json")
}

/// Where a run's scratch directory lives, as pure data: the
/// `$LRD_TF_DIR` override when set (CI points teardown at a known
/// path), else `<runs-dir>/<run-id>`. The run id is validated
/// ([`resolve::is_valid_run_id`]) before it is used as a path
/// component by every caller.
#[must_use]
pub fn run_scratch_dir_from(override_dir: Option<&str>, run_id: &str) -> PathBuf {
    match override_dir {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(RUNS_DIR).join(run_id),
    }
}

/// [`run_scratch_dir_from`] reading `$LRD_TF_DIR` from the
/// environment. Public for the `list`/`status`/`attach`/`outputs`/
/// `destroy` subcommands, which must derive the SAME scratch path
/// the run used (the state and lockfile live there).
#[must_use]
pub fn run_scratch_dir(run_id: &str) -> PathBuf {
    let override_dir = std::env::var(LRD_TF_DIR_ENV).ok();
    run_scratch_dir_from(override_dir.as_deref(), run_id)
}

/// Create the run's lockfile in `scratch` with `O_EXCL` semantics:
/// success means this process owns the run id; `AlreadyExists` is
/// the same-run-id collision refusal, reported with whatever the
/// existing lockfile says (pid + timestamp) so the operator can tell
/// a live run from a stale lock. Public because the scratch/lock
/// contract is integration-tested directly (local filesystem only —
/// no subprocesses, per the testing contract).
///
/// The generation token is PASSED IN, not minted here: the registry
/// lease (when configured) is acquired BEFORE this lock — it is the
/// run's first cloud effect — and the lease body, the lockfile
/// body, and the scratch's [`GENERATION_NAME`] file must all name
/// the ONE token of this acquisition, or the teardown actors'
/// generation receipts (which re-read the scratch and the lease
/// body) would fence a legitimate release. On success the token is
/// written into the lockfile body (`generation=...`) and to a copy
/// in `scratch/generation` ([`GENERATION_NAME`]). The teardown
/// actors (cleanup-watch child, CI `after_script`) re-read the
/// generation before destroying and before removing the lock, and
/// refuse when it no longer matches — the ABA fence of roadmap 1h.
/// A second acquisition of the same scratch (after the lock was
/// freed) mints a NEW token, overwriting the file.
///
/// # Errors
///
/// A [`RunError`] naming the lockfile: refusal when it already
/// exists, or the underlying I/O failure.
pub fn acquire_run_lock(scratch: &Path, generation: &str) -> Result<(), RunError> {
    let lock_path = scratch.join(RUN_LOCK_NAME);
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path);
    match created {
        Ok(mut file) => {
            let pid = std::process::id();
            let now = crate::bootstrap::utc_rfc3339(SystemTime::now());
            let body = format!("pid={pid} started={now} generation={generation}\n");
            file.write_all(body.as_bytes()).map_err(|e| {
                RunError::new(
                    "acquire run lock",
                    format!("failed to write {}: {e}", lock_path.display()),
                )
            })?;
            // The generation copy the teardown actors re-read. Write
            // failures unwind the acquisition (the lock is removed)
            // so a retry is not blocked by a half-written scratch.
            if let Err(e) = std::fs::write(scratch.join(GENERATION_NAME), format!("{generation}\n"))
            {
                let _ = std::fs::remove_file(&lock_path);
                return Err(RunError::new(
                    "acquire run lock",
                    format!(
                        "failed to write {}: {e}",
                        scratch.join(GENERATION_NAME).display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read_to_string(&lock_path).unwrap_or_else(|_| {
                format!("<unreadable: the lockfile {} exists>", lock_path.display())
            });
            Err(RunError::new(
                "acquire run lock",
                format!(
                    "run id is already in use: {} exists ({})\n\
                     if that run is definitively dead (its environment destroyed), \
                     remove the lockfile and retry",
                    lock_path.display(),
                    existing.trim()
                ),
            ))
        }
        Err(e) => Err(RunError::new(
            "acquire run lock",
            format!("failed to create {}: {e}", lock_path.display()),
        )),
    }
}

/// Best-effort UNFENCED lock release for early-exit paths where
/// NOTHING was applied yet AND no cleanup-watch child is alive (the
/// child is the sole releaser once it exists — see
/// [`run_cleanup_watch`]'s ordering contract). The lock is ours, no
/// environment exists, and a retry must not be blocked by our own
/// failure. Removal failures are ignored — the acquisition refusal
/// on the next run names the lockfile and its manual-recovery rule.
/// Public for the same reason as [`acquire_run_lock`]: the
/// scratch/lock contract is integration-tested directly (local
/// filesystem only, per the testing contract).
pub fn release_run_lock(scratch: &Path) {
    let _ = std::fs::remove_file(scratch.join(RUN_LOCK_NAME));
}

/// Copy the tf module from `tf_dir` (the repo checkout's infra
/// slice) into the run's scratch directory. Copies are used rather
/// than symlinks: tofu resolves `file("${path.module}/...")` at plan
/// time inside the working dir, and a copy is immune to a moving
/// source checkout. Per-run artifacts are never copied in: state
/// files, tfvars, and the lockfile belong to whichever run made
/// them.
///
/// The `.terraform` provider cache is deliberately skipped: it can
/// carry absolute paths from the source checkout, and a fresh
/// `tofu init` per scratch is the honest cost of isolation.
fn copy_tf_module(tf_dir: &Path, scratch: &Path) -> Result<(), RunError> {
    let step = "prepare run scratch";
    let entries = std::fs::read_dir(tf_dir)
        .map_err(|e| RunError::new(step, format!("{}: {e}", tf_dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| RunError::new(step, format!("read {}: {e}", tf_dir.display())))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let meta = entry
            .metadata()
            .map_err(|e| RunError::new(step, format!("{}: {e}", entry.path().display())))?;
        if meta.is_dir() {
            if name == ".terraform" {
                continue;
            }
            // No module subdirectory exists today; refusing (rather
            // than half-copying an unknown layout) keeps a future
            // module change from silently dropping files.
            return Err(RunError::new(
                step,
                format!(
                    "unexpected subdirectory {} in {} (only .terraform is skipped); \
                     the per-run copy does not know how to handle it",
                    entry.path().display(),
                    tf_dir.display()
                ),
            ));
        }
        if !meta.is_file() {
            return Err(RunError::new(
                step,
                format!(
                    "unexpected non-regular file {} in {}",
                    entry.path().display(),
                    tf_dir.display()
                ),
            ));
        }
        if name.starts_with("terraform.tfstate") || name.ends_with(".tfvars.json") {
            continue;
        }
        std::fs::copy(entry.path(), scratch.join(name.as_ref())).map_err(|e| {
            RunError::new(
                step,
                format!(
                    "copy {} -> {}: {e}",
                    entry.path().display(),
                    scratch.join(name.as_ref()).display()
                ),
            )
        })?;
    }
    Ok(())
}

/// Prepare the run's scratch directory: create it (0700 — it holds
/// the run's state, which names cloud resources), copy the tf
/// module in, and acquire the `O_EXCL` lockfile. The lock refusal
/// happens BEFORE any tofu call, so two concurrent runs with the
/// same run id fail fast instead of racing tofu's own (absent,
/// local-backend) state locking. The generation token is the
/// caller's (minted before the registry lease, which precedes this
/// step — the lease body and the lockfile must name the one token
/// of this acquisition).
///
/// RESIDUAL: if the scratch path already exists as a non-directory,
/// or the source module contains attacker-planted symlinks, the
/// copy follows them — the scratch root is inside the operator's
/// own checkout, so this is the same trust boundary as `--tf-dir`
/// itself, not a new one.
fn prepare_scratch_dir(tf_dir: &Path, run_id: &str, generation: &str) -> Result<PathBuf, RunError> {
    // Defense in depth: the run id becomes a path component, so it
    // is re-checked here even though every caller validated it.
    if !resolve::is_valid_run_id(run_id) {
        return Err(RunError::new(
            "prepare run scratch",
            format!("invalid run id {run_id:?}"),
        ));
    }
    let scratch = run_scratch_dir(run_id);
    if scratch.exists() {
        if !scratch.is_dir() {
            return Err(RunError::new(
                "prepare run scratch",
                format!(
                    "{} exists but is not a directory; refusing to use it as the run scratch",
                    scratch.display()
                ),
            ));
        }
    } else {
        let parent = scratch
            .parent()
            .ok_or_else(|| RunError::new("prepare run scratch", "scratch dir has no parent"))?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                RunError::new(
                    "prepare run scratch",
                    format!("failed to create {}: {e}", parent.display()),
                )
            })?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&scratch)
            .map_err(|e| {
                RunError::new(
                    "prepare run scratch",
                    format!("failed to create {}: {e}", scratch.display()),
                )
            })?;
    }
    // Lock BEFORE copying: the copy must not race a second run with
    // the same id writing the same files. The token is the run's
    // generation identity (roadmap 1h fence), passed in — see the
    // module docs for why the minting moved before the lease.
    acquire_run_lock(&scratch, generation)?;
    if let Err(e) = copy_tf_module(tf_dir, &scratch) {
        // This process owns the lock and nothing ran against it —
        // release it so a retry is not blocked by our own failure.
        // No cleanup child exists yet at this point.
        release_run_lock(&scratch);
        return Err(e);
    }
    println!(
        "run scratch: {} (from {})",
        scratch.display(),
        tf_dir.display()
    );
    Ok(scratch)
}

/// Steps 5-6 of [`run_run`]: write the run's tfvars into its scratch
/// and apply. Every failure BEFORE the apply releases the run lock —
/// and the registry lease, when the run holds one (the same
/// nothing-was-applied rule: the id must not stay held by a run
/// that owns nothing) — UNLESS the cleanup-watch child is alive
/// (`cleanup_child_alive`): then both releases are the CHILD's job
/// alone (it holds the same generation and releases fenced; see
/// [`run_cleanup_watch`]'s ordering contract) — one releaser, no
/// window where a freed lock is acted on by two actors. An apply
/// failure deliberately KEEPS the lock and the lease (the
/// environment may be partially up, so a same-id retry must be
/// refused) and names the recovery path.
fn write_tfvars_and_apply(
    scratch: &Path,
    var_file: &str,
    spec: &resolve::ValidatedSpec,
    spec_path: &str,
    cleanup_child_alive: bool,
    lease: Option<&LeaseRelease>,
) -> Result<(), RunError> {
    // Write the tfvars INTO the scratch (never the source module
    // dir): concurrent runs would collide there.
    let dir =
        cap_std::fs::Dir::open_ambient_dir(scratch, cap_std::ambient_authority()).map_err(|e| {
            RunError::new(
                "resolve spec",
                format!("failed to open {}: {e}", scratch.display()),
            )
        })?;
    if let Err(e) = resolve::write_tfvars(&dir, var_file, spec) {
        // Still nothing applied. Non-detach: the cleanup child owns
        // the release (it tears down the empty scratch itself and
        // releases the lock, generation-fenced); detach: no child
        // exists, so this process releases.
        if !cleanup_child_alive {
            release_run_lock(scratch);
            if let Some(lease) = lease {
                release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
            }
        }
        return Err(RunError::new("resolve spec", e.to_string()));
    }
    println!(
        "resolved {} -> {}/{}",
        spec_path,
        scratch.display(),
        var_file
    );

    // Apply: real effects on the operator's machine with their
    // credentials; output streams live. Runs in the scratch, so the
    // state is this run's alone.
    if let Err(e) = run_in_dir("tofu init", scratch, &tofu_init_argv()) {
        // init touches no infrastructure: same early-exit release
        // rules as the tfvars write above.
        if !cleanup_child_alive {
            release_run_lock(scratch);
            if let Some(lease) = lease {
                release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
            }
        }
        return Err(e);
    }
    if let Err(e) = run_in_dir("tofu apply", scratch, &tofu_apply_argv(var_file)) {
        return Err(RunError::new(
            e.step,
            format!(
                "{}\n\
                 the run id stays locked: the environment may be partially up. \
                 Destroy it (e.g. `tofu destroy -auto-approve -var-file={var_file}` \
                 in {}), then remove {}/{} and retry",
                e.message,
                scratch.display(),
                scratch.display(),
                RUN_LOCK_NAME
            ),
        ));
    }
    Ok(())
}

/// Run one SSH session with all output discarded: readiness polling
/// must be quiet (the `up` recipe's `2>/dev/null`), and the operator
/// sees the timestamped progress lines instead. A spawn failure
/// counts as not-ready; readiness polling must never crash the run.
fn probe_succeeds(args: &IapSshArgs, path: &str) -> bool {
    cli::spawn_iap_ssh(args, path, Stdio::null(), Stdio::null(), Stdio::null())
        .and_then(|mut session| session.child.wait())
        .is_ok_and(|s| s.success())
}

/// `HH:MM:SS` UTC now, for progress lines matching the `up` recipe's
/// `[$(date +%H:%M:%S)]` style. Slicing is safe: `utc_rfc3339`
/// returns fixed-width `YYYY-MM-DDTHH:MM:SSZ`.
fn hhmmss() -> String {
    crate::bootstrap::utc_rfc3339(SystemTime::now())[11..19].to_string()
}

/// Unix seconds now — the lease timestamps' clock currency
/// ([`crate::registry::UnixSeconds`]).
fn unix_now() -> crate::registry::UnixSeconds {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Interpret one stdin line (already read) plus an optional default
/// into the answer: EOF (`None`) is cancellation, an empty (trimmed)
/// line accepts the default, and anything else is the trimmed line
/// itself. An empty line with no default returns the empty string —
/// callers' validation loops re-prompt on it.
///
/// Pure on purpose: the EOF/empty/default logic is the part worth
/// unit-testing (a previous version returned the literal string
/// `"true"` for every nonempty answer).
///
/// # Errors
///
/// [`PromptEof`] when the line is `None` (EOF on stdin): prompting
/// is cancelled rather than silently accepting a default.
pub fn answer_from_line(line: Option<&str>, default: Option<&str>) -> Result<String, PromptEof> {
    match line {
        None => Err(PromptEof),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(default.unwrap_or("").to_string())
            } else {
                Ok(trimmed.to_string())
            }
        }
    }
}

/// Marker for EOF on stdin while prompting (see [`answer_from_line`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptEof;

/// Read one line from stdin, prompting with `prompt` (`default`
/// shown; an empty line accepts it). EOF on stdin is a cancellation
/// (Ctrl-D at the prompt), never a silent default acceptance.
fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String, RunError> {
    let mut stdout = std::io::stdout();
    let write_res = match default {
        Some(d) => write!(stdout, "{prompt} [{d}]: "),
        None => write!(stdout, "{prompt}: "),
    };
    write_res
        .map_err(|e| RunError::new("questionnaire", format!("failed to write prompt: {e}")))?;
    stdout
        .flush()
        .map_err(|e| RunError::new("questionnaire", format!("failed to write prompt: {e}")))?;
    let mut line = String::new();
    let n = std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| RunError::new("questionnaire", format!("failed to read stdin: {e}")))?;
    if n == 0 {
        // EOF: stdin closed. Cancelling is the only safe answer —
        // silently accepting the default could provision the wrong
        // thing.
        return Err(RunError::new(
            "questionnaire",
            "stdin closed (EOF) while prompting — cancelled",
        ));
    }
    answer_from_line(Some(&line), default)
        .map_err(|_| RunError::new("questionnaire", "stdin closed (EOF) while prompting"))
}

/// Prompt for the run id, re-prompting until it passes the resolver's
/// rule (the same rule `--run-id` is validated against).
fn prompt_run_id() -> Result<String, RunError> {
    loop {
        let id = prompt_line(
            "run id (from the MR iid and pipeline id in CI, e.g. mr123-p456; \
             interactively, your operator session)",
            None,
        )
        .map_err(|e| RunError::new("acquire run id", e.message))?;
        if id.len() > resolve::MAX_RUN_ID_LEN {
            eprintln!(
                "run id {id:?} is longer than {}; try again",
                resolve::MAX_RUN_ID_LEN
            );
            continue;
        }
        if resolve::is_valid_run_id(&id) {
            // The reservation is part of the interactive loop too:
            // re-prompt with the pointer to the legacy recipes.
            if let Some(message) = run_id_reservation_refusal(&id) {
                eprintln!("{message}");
                continue;
            }
            return Ok(id);
        }
        eprintln!(
            "run id {id:?} must be 1-{} characters of lowercase letters, digits, \
             or interior hyphens; try again",
            resolve::MAX_RUN_ID_LEN
        );
    }
}

/// Prompt for the questionnaire, validating each answer and
/// re-prompting on error. Defaults per the spec: n2-standard-2,
/// rhel-10, get-proxy.
fn prompt_questionnaire(run_id: &str) -> Result<Questionnaire, RunError> {
    let machine_type = loop {
        let v = prompt_line("machine type", Some("n2-standard-2"))?;
        if is_valid_gcp_token(&v) {
            break v;
        }
        eprintln!(
            "machine type {v:?} must be lowercase letters, digits, or interior \
             hyphens; try again"
        );
    };
    let image_family = loop {
        let v = prompt_line("RHEL image family", Some("rhel-10"))?;
        if is_valid_gcp_token(&v) {
            break v;
        }
        eprintln!(
            "image family {v:?} must be lowercase letters, digits, or interior \
             hyphens; try again"
        );
    };
    let egress_mode = loop {
        let v = prompt_line(
            &format!("egress mode ({})", resolve::EGRESS_MODES.join("/")),
            Some("get-proxy"),
        )?;
        if resolve::EGRESS_MODES.contains(&v.as_str()) {
            break v;
        }
        eprintln!(
            "egress mode {v:?} must be one of {}; try again",
            resolve::EGRESS_MODES.join("/")
        );
    };
    let q = Questionnaire {
        run_id: run_id.to_string(),
        machine_type,
        image_family,
        egress_mode,
    };
    validate_questionnaire(&q).map_err(|e| RunError::new("questionnaire", e.to_string()))?;
    Ok(q)
}

/// The gcloud IAP error code for a refused tunnel, as it appears in
/// the probe's captured stderr (boot-6: `Error while connecting
/// [4033: 'not authorized']`).
const IAP_AUTH_ERROR_CODE: &str = "4033";
/// The human-readable half of the same failure. Both markers are
/// required: the code alone could collide with an unrelated number in
/// free-form output, and the phrase alone with an unrelated
/// permission denial — same conservative discipline as
/// [`STATE_LOCK_CONTENTION_MARKER`].
const IAP_AUTH_ERROR_PHRASE: &str = "not authorized";
/// The remote probe's own reason strings (see
/// [`readiness_command`]): their presence means the probe
/// EXECUTED on the VM and the appliance simply is not ready yet —
/// the expected state during bring-up.
const PROBE_REASON_MARKER: &str = "readiness: bootstrap marker missing";
const PROBE_REASON_INFERENCE: &str = "readiness: inference probe failed";
/// The dev VM's startup script wrote its fail-fast marker (round 4):
/// dev-init runs ONCE per boot, so this state is terminal — the
/// environment can never become ready without operator action.
const PROBE_REASON_DEV_INIT: &str = "readiness: dev-init gave up";

/// Which remote check the probe's reason named — the discriminator
/// between the two halves of a readiness failure (round 2 of the
/// proving run burned 30 attempts with this distinction lost: ssh's
/// host-key warning always occupies stderr, the reason rides stdout,
/// and the old stderr preference dropped it from every attempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeCheck {
    /// `readiness: bootstrap marker missing` — the dev VM booted and
    /// answered SSH, but the appliance never finished bringing up its
    /// services (dead appliance: boot chain, startup script, or
    /// dev-init's 15-min proxy-wait bound dying with it).
    BootstrapMarker,
    /// `readiness: inference probe failed` — the bootstrap marker is
    /// present but the inference round-trip through the appliance
    /// failed (the example/agentgateway path, not the boot chain).
    InferenceRoundTrip,
}

/// The check a probe output's remote reason named, if any. Pure on
/// purpose: the reason-to-check mapping is the part worth unit
/// testing (it is the dead-appliance vs dead-inference discriminator).
#[must_use]
pub fn probe_check_named(text: &str) -> Option<ProbeCheck> {
    if text.contains(PROBE_REASON_MARKER) {
        Some(ProbeCheck::BootstrapMarker)
    } else if text.contains(PROBE_REASON_INFERENCE) {
        Some(ProbeCheck::InferenceRoundTrip)
    } else {
        None
    }
}

/// How a failed readiness probe's captured output is classified.
/// Drives [`probe_retry_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailureKind {
    /// IAP refused to open the tunnel (the `4033: 'not authorized'`
    /// pair). This is CONFIGURATION — typically the control service
    /// account missing `roles/iap.tunnelResourceAccessor` — not
    /// boot-in-progress, so retrying can never fix it.
    Authorization,
    /// The probe ran remotely and found dev-init's fail-fast marker
    /// (see [`readiness_command`]): the dev VM's startup script
    /// exited nonzero ONCE and nothing restarts it — terminal, like
    /// [`ProbeFailureKind::Authorization`], but with the failing
    /// command named in the remote output. The round-4 shape: a dead
    /// appliance proxy exhausted dev-init's 15-min proxy-wait bound
    /// while the readiness loop kept retrying to its full 30-min
    /// budget for a marker that could never appear.
    DevInitGaveUp,
    /// The probe ran remotely and reported the appliance not ready
    /// yet (marker or inference reason): keep retrying.
    BootInProgress,
    /// Anything else (spawn failure, network error, unrecognized
    /// gcloud output, or no captured output at all): retry within
    /// the [`MAX_PROBE_ATTEMPTS`] bound.
    Unknown,
}

/// Classify one failed probe attempt's captured output — a SINGLE
/// stream (the primitive; the loop classifies both streams via
/// [`classify_probe_streams`]).
/// HEURISTIC on purpose, conservative in the same direction as
/// [`is_state_lock_contention`]: only the exact authorization pair
/// fails fast; every other failure keeps the (now bounded) retry
/// behavior, so a misclassification degrades to the old loop, never
/// to a spurious abort.
#[must_use]
pub fn classify_probe_failure(text: &str) -> ProbeFailureKind {
    if text.contains(IAP_AUTH_ERROR_CODE) && text.contains(IAP_AUTH_ERROR_PHRASE) {
        ProbeFailureKind::Authorization
    } else if text.contains(PROBE_REASON_DEV_INIT) {
        ProbeFailureKind::DevInitGaveUp
    } else if text.contains(PROBE_REASON_MARKER) || text.contains(PROBE_REASON_INFERENCE) {
        ProbeFailureKind::BootInProgress
    } else {
        ProbeFailureKind::Unknown
    }
}

/// Classify one failed probe attempt's TWO captured streams. The
/// remote reason (stdout — what the probe echoed on the VM) and the
/// transport output (stderr — gcloud/ssh's own noise, always
/// including the host-key warning on a first connect) are classified
/// independently and combined: an authorization refusal in EITHER
/// stream wins (fail fast on configuration), a remote reason in
/// either stream means boot-in-progress, anything else is unknown.
/// This fixes round 2's evidence loss: preferring stderr whenever
/// non-empty meant ssh's host-key warning SHADOWED the remote reason
/// in every attempt's classification and output.
#[must_use]
pub fn classify_probe_streams(stdout: &str, stderr: &str) -> ProbeFailureKind {
    match (
        classify_probe_failure(stdout),
        classify_probe_failure(stderr),
    ) {
        (ProbeFailureKind::Authorization, _) | (_, ProbeFailureKind::Authorization) => {
            ProbeFailureKind::Authorization
        }
        (ProbeFailureKind::DevInitGaveUp, _) | (_, ProbeFailureKind::DevInitGaveUp) => {
            ProbeFailureKind::DevInitGaveUp
        }
        (ProbeFailureKind::BootInProgress, _) | (_, ProbeFailureKind::BootInProgress) => {
            ProbeFailureKind::BootInProgress
        }
        _ => ProbeFailureKind::Unknown,
    }
}

/// The pure retry decision for the readiness loop (`attempt` is
/// 1-based): an authorization-shaped failure never retries (boot-6:
/// 52 attempts over the full job hour, all identical), and neither
/// does a dev-init give-up (terminal for the same reason — the
/// startup script will not run again), everything else retries until
/// [`MAX_PROBE_ATTEMPTS`].
#[must_use]
pub fn probe_retry_decision(kind: ProbeFailureKind, attempt: u32) -> bool {
    !matches!(
        kind,
        ProbeFailureKind::Authorization | ProbeFailureKind::DevInitGaveUp
    ) && attempt < MAX_PROBE_ATTEMPTS
}

/// The error message for the readiness loop giving up, as a pure
/// function so the naming of the failed check is testable (round 2's
/// post-mortem: the final error carried ssh's host-key warning
/// instead of the reason, so the dead-appliance vs dead-inference
/// question was unanswerable from the log). `check` is the check the
/// last attempt's REMOTE output named ([`probe_check_named`]);
/// `remote`/`transport` are that attempt's captured stdout/stderr.
#[must_use]
pub fn probe_failure_error(
    kind: ProbeFailureKind,
    attempt: u32,
    check: Option<ProbeCheck>,
    remote: Option<&str>,
    transport: Option<&str>,
) -> String {
    let remote = remote.unwrap_or("(no output captured)");
    let transport = transport.unwrap_or("(no output captured)");
    // Empty when no check was named; each sentence carries its own
    // trailing space so the no-check shape reads as one paragraph.
    let check_named = match check {
        None => String::new(),
        Some(ProbeCheck::BootstrapMarker) => "The last probe reported the bootstrap marker \
             MISSING: the dev VM booted and answered SSH, but the appliance never finished \
             bringing up its services (a dead appliance — boot chain, startup script, or \
             the 15-min proxy-wait bound), NOT an inference-path failure. The appliance \
             serial console is the next evidence. "
            .to_string(),
        Some(ProbeCheck::InferenceRoundTrip) => "The last probe reported the INFERENCE \
             round-trip failing: the bootstrap marker is present, so the appliance booted — \
             the failure is the example/agentgateway path (key, route, or gateway), not the \
             boot chain. "
            .to_string(),
    };
    match kind {
        ProbeFailureKind::Authorization => format!(
            "readiness probe failed with an IAP authorization error after {attempt} \
             attempt(s) — this is configuration, not boot-in-progress, so it was not \
             retried. Likely cause: the control service account is missing \
             roles/iap.tunnelResourceAccessor on the project (grant it, or check \
             which identity gcloud authenticated as). Observed transport error: {transport}"
        ),
        ProbeFailureKind::DevInitGaveUp => format!(
            "readiness probe found dev-init's fail-fast marker after {attempt} \
             attempt(s) — the dev VM's startup script exited nonzero ONCE and nothing \
             restarts it, so the environment can never become ready and retrying was \
             stopped early. The failing step, from the marker: {remote} The appliance \
             serial console (the run's appliance-serial.log artifact) is the next \
             evidence — the round-4 shape was the appliance services container \
             crash-looping while dev-init's 15-min proxy-wait bound burned; its \
             daemon output is mirrored there."
        ),
        _ => format!(
            "readiness probe did not succeed within {attempt} attempt(s) (~{MAX_PROBE_ATTEMPTS} min; the \
             appliance's measured bring-up is ~9 min, so this is >3x margin). {check_named}\
             Last remote output (stdout): {remote}. Last transport output (stderr): {transport}",
        ),
    }
}

/// Wait for readiness: poll every [`POLL_INTERVAL`], up to
/// [`MAX_PROBE_ATTEMPTS`] attempts, by probing `lrd-<run id>-vm`
/// through the existing iap-ssh machinery (non-interactive
/// `--command` form, output discarded), printing timestamped progress
/// lines like the `up` recipe. The caller can still bound the whole
/// run with `/bin/timeout` (the pipe-watcher cleanup subprocess
/// catches the resulting death), but the in-process attempt budget is
/// no longer redundant: boot-6 showed a failure mode the job timeout
/// alone turns into an hour of silent retrying with no diagnostic, so
/// the loop now fails fast on terminal probe errors (authorization
/// configuration; dev-init's fail-fast marker — the startup script
/// will not run again) and bounds everything else. A failed
/// attempt's output is re-captured with both streams kept SEPARATE
/// and labeled (remote reason vs transport noise) — see the comment
/// in the loop for why the single-stream preference was a defect.
fn wait_for_readiness(project: &str, zone: &str, run_id: &str) -> Result<(), RunError> {
    println!(
        "--- waiting for boot + bootstrap (bounded at {MAX_PROBE_ATTEMPTS} attempts; \
         use /bin/timeout to bound tighter)"
    );
    let path = std::env::var("PATH").unwrap_or_default();
    let probe = readiness_iap_args(project, zone, run_id);
    let mut attempt = 1u32;
    loop {
        if probe_succeeds(&probe, &path) {
            return Ok(());
        }
        // Surface WHY the probe failed, in two clearly labeled
        // halves: the REMOTE reason (stdout — the probe's own echo,
        // e.g. marker vs inference) and the TRANSPORT output (stderr
        // — gcloud/ssh's own noise, which on a first connect ALWAYS
        // includes the host-key warning). Round 2 of the proving run
        // lost the discriminator by preferring stderr whenever
        // non-empty: the host-key warning shadowed the reason in
        // every attempt's log lines and in the final error.
        let out = match cli::spawn_iap_ssh(
            &probe,
            &path,
            Stdio::null(),
            Stdio::piped(),
            Stdio::piped(),
        ) {
            Ok(cli::IapSshChild {
                child,
                tunnel: _tunnel,
            }) => child.wait_with_output().ok(),
            Err(_) => None,
        };
        let (remote, transport) = out.map_or((String::new(), String::new()), |o| {
            (
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        });
        for line in remote.lines().filter(|l| !l.trim().is_empty()).take(4) {
            println!(
                "[{}] probe (remote): {}",
                hhmmss(),
                line.chars().take(200).collect::<String>()
            );
        }
        for line in transport.lines().filter(|l| !l.trim().is_empty()).take(4) {
            println!(
                "[{}] probe (transport): {}",
                hhmmss(),
                line.chars().take(200).collect::<String>()
            );
        }
        let kind = classify_probe_streams(&remote, &transport);
        let check = probe_check_named(&remote);
        if !probe_retry_decision(kind, attempt) {
            return Err(RunError::new(
                "readiness",
                probe_failure_error(
                    kind,
                    attempt,
                    check,
                    nonempty_opt(&remote),
                    nonempty_opt(&transport),
                ),
            ));
        }
        println!("[{}] not ready yet (attempt {attempt}), retrying", hhmmss());
        std::thread::sleep(POLL_INTERVAL);
        attempt += 1;
    }
}

/// `Some` for a non-empty captured stream, `None` when nothing was
/// captured (the error message degrades on the difference).
fn nonempty_opt(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

/// A private temp directory holding a questionnaire-built spec,
/// removed (recursively, best-effort) on Drop — including `?` early
/// returns and panics up-stack, so no exit path leaks the spec.
///
/// Creation is the `tempfile` crate's secure pattern: an
/// unpredictably-named 0700 directory under the system temp dir,
/// with the spec written via a fresh 0600 `O_EXCL`-style create-new
/// file inside it, so the name is not precreatable or guessable by
/// another local user.
struct TempSpecDir {
    dir: tempfile::TempDir,
}

impl TempSpecDir {
    /// Create the private dir and write `body` to `spec.ncl` inside
    /// it.
    fn create(body: &str) -> Result<Self, RunError> {
        let dir = tempfile::tempdir().map_err(|e| {
            RunError::new("questionnaire", format!("failed to create temp dir: {e}"))
        })?;
        let file = dir.path().join("spec.ncl");
        let wrote = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .and_then(|mut f| {
                use std::io::Write as _;
                f.write_all(body.as_bytes())
            });
        if let Err(e) = wrote {
            // Dropping `dir` removes the now-useless tree
            // (best-effort, like every other exit path).
            return Err(RunError::new(
                "questionnaire",
                format!("failed to write {}: {e}", file.display()),
            ));
        }
        Ok(Self { dir })
    }

    /// Path of the spec file inside the dir.
    fn spec_path(&self) -> PathBuf {
        self.dir.path().join("spec.ncl")
    }
}

/// `SplitMix64` finalizer: cheap avalanche so nearby inputs (retries
/// one nanosecond apart) do not produce nearby names.
fn splitmix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

static NONCE_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The dev VM's SSH key configuration from the run owner's
/// environment (`LRD_SSH_PUBLIC_KEY`/`LRD_SSH_PRIVATE_KEY`/
/// `LRD_SSH_USER`, plus the optional dispatch-time
/// `AGENT_COORDINATOR_SSH_KEY`), validated and injected into the
/// resolved spec for the tfvars projection. The OWNER key pair is
/// ALL-OR-NOTHING: only the public key (VM provisioning) or only the
/// private key (the iap-ssh client side) is a misconfiguration that
/// would provision a key nobody can use (or leave iap-ssh holding a
/// key the VM does not accept), so it fails fast naming both
/// variables. With neither set, the dev VM keeps OS Login (the
/// legacy gcloud SSH path). The COORDINATOR key (public half only,
/// the private one lives on the coordinator's machine) is an extra
/// `ssh-keys` metadata line alongside the owner's, so `lrd attach`
/// from the dispatching machine authenticates with the coordinator's
/// own keypair; it requires the owner pair, because the metadata-key
/// path is only active when the owner key turns OS Login off.
///
/// The private key is verified USABLE — a regular file (a directory
/// `File::open`s fine on Unix and only fails much later, inside
/// ssh) that this process can actually open — so a typo'd,
/// unreadable, or wrong-typed path fails in seconds instead of at
/// the first readiness probe.
///
/// # Errors
///
/// A [`RunError`] when only one half of the key pair is set, the
/// public key or user fails validation, or the private key is not
/// readable.
pub fn inject_dev_ssh_key(
    mut spec: resolve::ValidatedSpec,
    public_key: Option<String>,
    private_key: Option<String>,
    user: Option<String>,
    coordinator_key: Option<String>,
) -> Result<resolve::ValidatedSpec, RunError> {
    if public_key.is_some() != private_key.is_some() {
        let missing = if private_key.is_none() {
            "LRD_SSH_PRIVATE_KEY"
        } else {
            "LRD_SSH_PUBLIC_KEY"
        };
        return Err(RunError::new(
            "resolve spec",
            format!(
                "the dev VM SSH key is all-or-nothing: LRD_SSH_PUBLIC_KEY (provisions the \
                 VM) and LRD_SSH_PRIVATE_KEY (the iap-ssh client side) must be set \
                 together; {missing} is missing. Set both, or neither for the legacy \
                 OS Login path"
            ),
        ));
    }
    let (Some(public_key), Some(private_key)) = (public_key, private_key) else {
        if coordinator_key.is_some() {
            // A coordinator key with no owner keypair would be
            // silently USELESS: OS Login stays on (the tf module
            // disables it only when the owner provisions a key), and
            // with enable-oslogin=TRUE the guest agent IGNORES
            // metadata ssh-keys entirely. Fail fast naming both.
            return Err(RunError::new(
                "resolve spec",
                "AGENT_COORDINATOR_SSH_KEY is set but the owner keypair is not \
                 (LRD_SSH_PUBLIC_KEY/LRD_SSH_PRIVATE_KEY): the coordinator key rides \
                 the ssh-keys metadata path, which is only active when the owner key \
                 turns OS Login off. Set the owner pair too, or unset \
                 AGENT_COORDINATOR_SSH_KEY",
            ));
        }
        // Both unset: the legacy OS Login path.
        return Ok(spec);
    };
    resolve::validate_dev_ssh_public_key(&public_key)
        .map_err(|e| RunError::new("resolve spec", e.to_string()))?;
    spec.dev_ssh_public_key = Some(public_key);
    // The coordinator key is public-only by design (the coordinator
    // holds the private half on their own machine); it rides the
    // same metadata lines as the owner key after the same shape
    // validation.
    if let Some(key) = coordinator_key {
        resolve::validate_dev_ssh_public_key(&key).map_err(|e| {
            RunError::new(
                "resolve spec",
                format!("AGENT_COORDINATOR_SSH_KEY: {}", e.message()),
            )
        })?;
        spec.dev_extra_ssh_public_keys = vec![key];
    }
    let user = user.unwrap_or_else(|| cli::DEFAULT_SSH_USER.to_string());
    resolve::validate_dev_ssh_user(&user)
        .map_err(|e| RunError::new("resolve spec", e.to_string()))?;
    spec.dev_ssh_user = user;
    // Verify the private key is a regular file AND openable: the
    // open catches a missing or permission-denied path that
    // `metadata()` alone would miss, and the is_file check catches a
    // directory (which `File::open` happily opens on Unix — only
    // reading it fails, much later, inside ssh).
    let private_meta = std::fs::metadata(&private_key).map_err(|e| {
        RunError::new(
            "resolve spec",
            format!("LRD_SSH_PRIVATE_KEY={private_key:?} is not readable: {e}"),
        )
    })?;
    if !private_meta.is_file() {
        return Err(RunError::new(
            "resolve spec",
            format!("LRD_SSH_PRIVATE_KEY={private_key:?} is not a regular file"),
        ));
    }
    drop(std::fs::File::open(&private_key).map_err(|e| {
        RunError::new(
            "resolve spec",
            format!("LRD_SSH_PRIVATE_KEY={private_key:?} is not readable: {e}"),
        )
    })?);
    Ok(spec)
}

/// Print the post-readiness connection info for a `--detach` run:
/// how to connect (key path or legacy gcloud, matching what this
/// process used), where the safe-outputs live, and how to tear down
/// — including the scratch dir (its state is what destroy needs)
/// and the lockfile, which stays held until the environment is
/// destroyed (the run id must not be reusable while it is live).
fn print_detach_info(
    spec: &resolve::ValidatedSpec,
    run_id: &str,
    scratch_dir: &Path,
    lease: Option<&LeaseRelease>,
) {
    println!("ready — detached");
    println!("run id: {run_id}");
    println!("vm: {}", vm_name(run_id));
    println!("scratch: {}", scratch_dir.display());
    println!("attach a seat with: lrd attach {run_id}");
    println!("collect safe-outputs with: lrd outputs {run_id} (on the VM: {SAFE_OUTPUTS_PATH})");
    println!("tear down with: lrd destroy {run_id}");
    if let Some(lease) = lease {
        println!(
            "run registry: the lease in {} holds the id until the destroy releases it \
             (or its TTL expires and the reconcile sweep reclaims the environment — \
             the coarse backstop; the in-appliance dead-man's switch, roadmap 3, \
             remains the fine-grained layer)",
            crate::registry::object_url(&lease.bucket, &crate::registry::lease_key(run_id)),
        );
    }
    if cli::env_ssh_private_key().is_some() {
        println!(
            "(attach/outputs use LRD_SSH_PRIVATE_KEY/LRD_SSH_USER/LRD_GCLOUD_ACCOUNT from \
             the environment, like this run did)"
        );
    } else {
        let ssh = cli::build_gcloud_argv(&interactive_iap_args(&spec.project, &spec.zone, run_id))
            .join(" ");
        println!("(the legacy OS Login connect command, for reference: {ssh})");
    }
    println!(
        "NOTE: nothing tears this environment down automatically. The dead-man's \
         switch (roadmap 3) is designed but NOT yet built — a detached run keeps \
         running (and consuming quota) until `lrd destroy {run_id}` (or a manual \
         `tofu destroy` in {}) removes it. The lockfile {} holds the run id \
         until the destroy succeeds.",
        scratch_dir.display(),
        scratch_dir.join(RUN_LOCK_NAME).display()
    );
}

/// Resolve the run's tf module source under the trust boundary.
/// The operator modes keep today's behavior (the `--tf-dir` value
/// or the checkout-relative default); untrusted-job mode refuses a
/// caller-named directory outright — the tf module is the executor
/// implementation, and a claimed checkout supplying its own is the
/// runner-pivot design's "trusted implementation" escalation — and
/// uses the operator-designated location
/// ([`crate::trust::TRUSTED_TF_DIR_ENV`] or the built-in path next
/// to the binary) instead.
fn resolve_run_tf_dir(
    trust_mode: crate::trust::TrustMode,
    args: &RunArgs,
) -> Result<PathBuf, RunError> {
    if let Some(message) = crate::trust::tf_dir_refusal(trust_mode, args.tf_dir.as_deref()) {
        return Err(RunError::new("trust boundary", message));
    }
    match trust_mode {
        crate::trust::TrustMode::UntrustedJob => crate::trust::resolve_trusted_tf_dir(
            std::env::var(crate::trust::TRUSTED_TF_DIR_ENV)
                .ok()
                .as_deref(),
            &std::env::current_exe().map_err(|e| {
                RunError::new(
                    "trust boundary",
                    format!("cannot locate the lrd binary for the built-in tf module: {e}"),
                )
            })?,
        )
        .map_err(|e| RunError::new("trust boundary", e.to_string())),
        _ => Ok(PathBuf::from(
            args.tf_dir
                .clone()
                .unwrap_or_else(|| DEFAULT_TF_DIR.to_string()),
        )),
    }
}

/// Step 3c of [`run_run`]: acquire the run registry lease — the
/// run's FIRST cloud effect (the lifecycle binding design's
/// placement: after the credential sanity check, before the local
/// `acquire_run_lock`). Everything above this step in the run is
/// local (trust guard, spec resolution in-process, key validation);
/// the one `gcloud storage cp --if-generation-match=0` here is the
/// first thing the run does that the cloud sees, so a losing
/// same-id racer has created nothing — no scratch, no lock, no
/// tfvars — when the 412 fails it fast with the winner's facts.
///
/// OPT-IN: the lease is active only when [`LRD_REGISTRY_BUCKET_ENV`]
/// names the bucket; unset, this returns `None` and the run behaves
/// exactly as today (see the lease section's docs for the
/// cutover reasoning).
///
/// # Errors
///
/// A [`RunError`] for a misconfigured gate (an invalid bucket name,
/// a confused dispatch variable) — fail fast, in seconds — or for
/// the acquire itself: on the 412 fence, the registry's `Held`
/// rendering with the WINNER'S FACTS, so the loser's job log names
/// exactly what holds the id.
fn acquire_the_run_lease(
    args: &RunArgs,
    run_id: &str,
    generation: &str,
    spec: &resolve::ValidatedSpec,
) -> Result<Option<LeaseRelease>, RunError> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let Some(bucket) =
        lease_bucket_from_env(&env).map_err(|e| RunError::new("acquire run lease", e))?
    else {
        return Ok(None);
    };
    let pipeline_id =
        pipeline_id_from_env(&env).map_err(|e| RunError::new("acquire run lease", e))?;
    let issue = issue_pointer_from_env(&env).map_err(|e| RunError::new("acquire run lease", e))?;
    let override_ttl = match &args.lease_ttl {
        // Already shape-checked by parse_args; re-parsed here (not
        // unwrapped) so the mapping stays total.
        Some(value) => {
            Some(parse_lease_ttl(value).map_err(|e| RunError::new("acquire run lease", e))?)
        }
        None => std::env::var(LRD_LEASE_TTL_ENV)
            .ok()
            // Empty reads as unset (the gate's convention), matching
            // the early shape check at run_run's step 0b.
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                parse_lease_ttl(value.trim())
                    .map_err(|message| RunError::new("acquire run lease", message))
            })
            .transpose()?,
    };
    let ttl = lease_ttl_secs(pipeline_id, override_ttl);
    let record = build_lease_record(&LeaseFacts {
        run_id: run_id.to_string(),
        generation: generation.to_string(),
        pipeline_id,
        project: spec.project.clone(),
        zone: spec.zone.clone(),
        issue,
        ttl_secs: ttl,
        now_unix: unix_now(),
    })
    .map_err(|e| RunError::new("acquire run lease", e))?;
    let path = std::env::var("PATH").unwrap_or_default();
    acquire_run_lease(&record, &bucket, &path)?;
    eprintln!(
        "run lease: {} acquired over run {run_id:?} (expires {}, {ttl}s TTL)",
        crate::registry::object_url(&bucket, &crate::registry::lease_key(run_id)),
        record.expires_at,
    );
    Ok(Some(LeaseRelease {
        bucket,
        run_id: run_id.to_string(),
        generation: generation.to_string(),
    }))
}

/// Steps 4 and 4b of [`run_run`]: prepare the per-run scratch
/// (roadmap 1a: copy the tf module into `.lrd-runs/<run-id>/` (or
/// the `$LRD_TF_DIR` override), with the run's own state, its
/// run-id-named tfvars, and an `O_EXCL` lockfile — a second
/// concurrent run with the SAME run id is refused here, before any
/// tofu call, and different run ids never share state or tfvars),
/// then, unless `detach`, spawn the pipe-watcher cleanup subprocess
/// (after the scratch exists, so teardown has a target), carrying
/// the run's generation token for its teardown fence: every later
/// death mode of the parent (tofu failure, readiness hang, signal,
/// crash, clean exit) tears the environment down via EOF on the
/// socketpair. The handle is held for the whole run.
///
/// A failure in EITHER step unwinds everything the run holds and
/// owns nothing: the lock (already released inside the scratch
/// prep's own early exits, or here for the child-spawn failure) and
/// the registry lease — the same nothing-was-applied rule the
/// lock's early-exit paths use, so a retry is not blocked by our
/// own failure.
fn scratch_and_cleanup_child(
    tf_dir: &Path,
    run_id: &str,
    generation: &str,
    var_file: &str,
    detach: bool,
    lease: Option<&LeaseRelease>,
) -> Result<(PathBuf, Option<CleanupWatch>), RunError> {
    let scratch = match prepare_scratch_dir(tf_dir, run_id, generation) {
        Ok(scratch) => scratch,
        Err(e) => {
            if let Some(lease) = lease {
                release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
            }
            return Err(e);
        }
    };
    let cleanup = if detach {
        None
    } else {
        match spawn_cleanup_child(&scratch.display().to_string(), var_file, generation) {
            Ok(child) => Some(child),
            Err(e) => {
                // Nothing has been applied under this lock AND the
                // child is not alive; release both so a retry is not
                // blocked by our own failure.
                release_run_lock(&scratch);
                if let Some(lease) = lease {
                    release_run_lease_best_effort(lease, crate::registry::TeardownOutcome::Failed);
                }
                return Err(e);
            }
        }
    };
    Ok((scratch, cleanup))
}

/// Step 0b of [`run_run`]: shape-check the [`LRD_LEASE_TTL_ENV`]
/// channel pre-build and pre-gate, for the same reason `--lease-ttl`
/// is checked in the parser: the variable is only READ when the
/// registry is configured (the acquire consults it after the bucket
/// resolves), so a typo'd dispatch variable would otherwise surface
/// only after cutover — failing every post-cutover run at the
/// acquire instead of this one at seconds. An unset or empty value
/// is quiet (empty reads as unset, the [`LRD_REGISTRY_BUCKET_ENV`]
/// gate's convention); a set, parseable one passes even when the
/// gate is off (it is simply unused until the registry is
/// configured).
///
/// # Errors
///
/// A [`RunError`] carrying the TTL parse's refusal, naming the
/// variable and the accepted shapes.
fn check_lease_ttl_env_early() -> Result<(), RunError> {
    if let Ok(value) = std::env::var(LRD_LEASE_TTL_ENV) {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            parse_lease_ttl(trimmed).map_err(|e| RunError::new("acquire run lease", e))?;
        }
    }
    Ok(())
}

/// Run the `run` subcommand: resolve, apply, wait for readiness,
/// connect.
///
/// # Errors
///
/// A [`RunError`] naming the failing step; the caller exits nonzero.
pub fn run_run(args: &RunArgs) -> Result<ExitCode, RunError> {
    let interactive = std::io::stdin().is_terminal();

    // 0. The supervisor trust boundary (runner-pivot phase 0.5):
    //    the environment this process inherited must be owned by
    //    the trusted supervisor, not merged with job variables. The
    //    guard refuses reserved variables the caller has no channel
    //    for, audits (by name) the ones it does, and resolves the
    //    trust mode the steps below enforce (spec path, tf source).
    let trust_mode = crate::trust::guard_entry(args.untrusted_job)
        .map_err(|e| RunError::new("trust boundary", e.to_string()))?;

    // 0b. The lease TTL override's env channel is shape-checked HERE,
    //     pre-build and pre-gate (see [`check_lease_ttl_env_early`]'s
    //     docs for why the check cannot wait for the acquire).
    check_lease_ttl_env_early()?;

    // 1. The run id is REQUIRED trusted identity, and it comes FIRST:
    //    it names the per-run scratch directory (step 4) and thereby
    //    everything below. Nothing exists to tear down before it is
    //    known, so the cleanup child is no longer spawned here. The
    //    legacy stack's id is RESERVED (roadmap 1h): its state lives
    //    in infra/ssh-poc itself, so a scratch-based run over the
    //    same GCP names would be a second state authority.
    let run_id = match &args.run_id {
        Some(id) => id.clone(),
        None if interactive => prompt_run_id()?,
        None => {
            return Err(RunError::new(
                "acquire run id",
                resolve::RUN_ID_DERIVATION.to_string(),
            ));
        }
    };
    if let Some(message) = run_id_reservation_refusal(&run_id) {
        return Err(RunError::new("acquire run id", message));
    }

    // 2. The spec: given, or built from the questionnaire. Both go
    //    through the identical resolve path. A questionnaire-built
    //    spec lands in a PRIVATE, unpredictably-named temp directory
    //    (0700 dir, 0600 file, removed on every exit path by
    //    TempSpecDir's Drop) — a predictable path via plain
    //    `fs::write` is symlink-followable and precreatable by
    //    another local user.
    let temp_spec: Option<TempSpecDir> = if args.spec.is_none() && !interactive {
        return Err(RunError::new(
            "questionnaire",
            "no spec file was given and stdin is not a terminal (cannot \
                 ask the questionnaire non-interactively); pass a SPEC.ncl",
        ));
    } else if args.spec.is_some() {
        None
    } else {
        let q = prompt_questionnaire(&run_id)?;
        let temp = TempSpecDir::create(&questionnaire_spec(&q))?;
        println!("built spec from answers: {}", temp.spec_path().display());
        Some(temp)
    };
    let spec_path = match (&args.spec, &temp_spec) {
        (Some(s), _) => s.clone(),
        (None, Some(temp)) => temp.spec_path().display().to_string(),
        // The None/None combination was rejected above.
        (None, None) => {
            return Err(RunError::new(
                "questionnaire",
                "internal error: no spec after questionnaire check",
            ));
        }
    };

    if let Some(message) = crate::trust::spec_path_refusal(trust_mode, &spec_path) {
        return Err(RunError::new("trust boundary", message));
    }

    // 2b. The tf module source, under the trust boundary (see
    //     [`resolve_run_tf_dir`]): the operator modes keep today's
    //     behavior; untrusted-job mode refuses a caller-named
    //     directory and uses the operator-designated location.
    //     Both trust checks are pure argv/env decisions and fire
    //     BEFORE any spec evaluation or filesystem work, so a
    //     hostile caller learns the refusal, not the resolver's
    //     behavior on hostile paths.
    let tf_dir = resolve_run_tf_dir(trust_mode, args)?;
    if !tf_dir.is_dir() {
        return Err(RunError::new(
            "tofu init",
            format!(
                "infrastructure directory {} does not exist; --tf-dir defaults \
                 to {} relative to a repo checkout",
                tf_dir.display(),
                DEFAULT_TF_DIR
            ),
        ));
    }

    // 3. Resolve: in-process Nickel, validation. The tf dir must
    //    exist — it is the repo checkout's infra slice, the SOURCE
    //    module the run copies into its own scratch (step 4).
    let spec = resolve::resolve_spec(&spec_path, &run_id)
        .map_err(|e| RunError::new("resolve spec", e.to_string()))?;
    // 3b. Inject the dev VM's SSH credential, when the run owner
    //     provided one. Like the run id, the key is per-invocation
    //     caller material (never specifiable in the spec): CI mints
    //     a keypair per run, the public half rides the tfvars into
    //     instance metadata, the private half never leaves the job.
    //     Without it the dev VM keeps OS Login and the legacy
    //     gcloud SSH path.
    let spec = inject_dev_ssh_key(
        spec,
        cli::env_ssh_public_key(),
        cli::env_ssh_private_key(),
        cli::env_ssh_user(),
        cli::coordinator_ssh_public_key(),
    )?;

    // 3c. The run registry lease (work item #20; the lifecycle
    //     binding design's placement: after the credential sanity
    //     check, before the local acquire_run_lock) — the run's
    //     FIRST cloud effect, acquired by [`acquire_the_run_lease`]
    //     (its docs carry the ordering and the opt-in reasoning).
    //     The generation token is minted HERE, before both the
    //     lease and the lock, because the two must name the ONE
    //     token of this acquisition (the lease body's generation
    //     receipt and the lockfile's generation= key fence the same
    //     incarnation).
    let generation = new_generation_token();
    let lease = acquire_the_run_lease(args, &run_id, &generation, &spec)?;

    // 4 + 4b. The per-run scratch and (unless --detach) the
    //        pipe-watcher cleanup child — [`scratch_and_cleanup_child`]'s
    //        docs carry the contracts; a failure in either unwinds the
    //        lease (this run holds it and owns nothing).
    let var_file = run_tfvars_filename(&run_id);
    let (scratch, cleanup) = scratch_and_cleanup_child(
        &tf_dir,
        &run_id,
        &generation,
        &var_file,
        args.detach,
        lease.as_ref(),
    )?;
    // The generation is the run's identity for every teardown actor
    // (printed here for the log; the authoritative copy is the
    // scratch's `generation` file, which survives this process — and
    // in CI, survives into the after_script container).
    println!("run generation: {generation}");

    // 5-6. Write the tfvars into the scratch and apply there. The
    //      helper owns the early-exit lock-release contract (nothing
    //      applied -> release, unless the cleanup child is alive and
    //      is the sole releaser; apply failure -> keep + name
    //      recovery) — and the lease rides the same contract.
    write_tfvars_and_apply(
        &scratch,
        &var_file,
        &spec,
        &spec_path,
        cleanup.is_some(),
        lease.as_ref(),
    )?;

    // 7. Wait for readiness: bootstrap marker AND a real inference
    //    round-trip, probed through the existing iap-ssh machinery.
    //    Project/zone come from the RESOLVED spec — the infra may not
    //    live in the CLI default zone. Unbounded: /bin/timeout bounds
    //    the run if wanted, and the pipe-watcher catches the death.
    wait_for_readiness(&spec.project, &spec.zone, &run_id)?;

    // 8a. --detach: print the connection info and leave the
    //     environment running (no cleanup child was spawned). It
    //     lives until an explicit destroy; the dead-man's switch
    //     (roadmap 3) is designed but not yet built.
    if args.detach {
        print_detach_info(&spec, &run_id, &scratch, lease.as_ref());
        return Ok(ExitCode::SUCCESS);
    }

    // 8b. Connect: the interactive SSH seat. `lrd run` exits with the
    //     SSH session's exit code, not a synthetic success.
    println!("ready — connecting…");
    let path = std::env::var("PATH").unwrap_or_default();
    let ssh_code = cli::run_iap_ssh(
        &interactive_iap_args(&spec.project, &spec.zone, &run_id),
        &path,
    )
    .map_err(|e| RunError::new("connect", format!("failed to start the SSH session: {e}")))?;

    // 9. Hand back the safe-outputs data BEFORE the teardown: the
    //    `_cleanup` handle drops when this function returns, which
    //    destroys the environment — the proposals must be off the VM
    //    by then. Order matters: collect, then destroy.
    collect_safe_outputs(&spec.project, &spec.zone, &run_id)?;

    Ok(ssh_code)
}
