//! The supervisor trust boundary (runner-pivot phase 0.5).
//!
//! The runner-pivot design's core rule: **labels select jobs; they
//! do not establish trust.** A job arriving on a runner label is
//! *routed*, not *vouched for* — and a hostile branch of a trusted
//! project is the baseline attacker. Before the runner daemon
//! exists (phase 1), the existing `lrd run` / worker-subcommand
//! machinery is what job-influenced code reaches; this module makes
//! the "job variables never merge into the supervisor's
//! environment" rule enforceable rather than aspirational for that
//! machinery, and lays the operator-designated-implementation rule
//! for the tf module.
//!
//! # The trust model in force
//!
//! Three modes, resolved per invocation:
//!
//! - **Operator (default)**: no trust variables set. The caller is
//!   the operator's CI job or the operator's shell — today's
//!   trusted supervisor. Reserved variables on the
//!   [`OPERATOR_OWNED_VARS`] list (the designed per-invocation
//!   channels: `LRD_SSH_*`, `LRD_TF_DIR`, `LRD_GCLOUD_ACCOUNT`,
//!   `LRD_RUN_GENERATION`) pass through, audited by name. Any OTHER
//!   reserved variable ([`RESERVED_PREFIXES`] /
//!   [`RESERVED_EXACT_NAMES`]) is REFUSED: the supervisor's
//!   environment is trusted state, and an unexplained
//!   `GOOGLE_*`/`CLOUDSDK_*`/`TF_VAR_*` string in it is exactly the
//!   injection the design forbids. The error names the offenders
//!   and the [`TRUSTED_ENV_OPT_IN`] escape hatch.
//! - **Trusted opt-in** (`LRD_TRUSTED_ENV=1`): the caller asserts
//!   ownership of the whole environment (the CI job that mints WIF
//!   credentials into `GOOGLE_APPLICATION_CREDENTIALS`, or an
//!   operator debug shell). All reserved variables are allowed —
//!   but each one is AUDITED by name, so the merge is visible and
//!   greppable, never silent.
//! - **Untrusted job** (`--untrusted-job` on `lrd run`, or
//!   `LRD_UNTRUSTED_JOB=1`): the caller is treated as untrusted
//!   job code. EVERY reserved variable is refused (the
//!   operator-owned channels included — in runner-world the runner
//!   passes those as structured inputs, not inherited env), and the
//!   tf module must come from the operator-designated location
//!   ([`TRUSTED_TF_DIR_ENV`] or installed next to the binary),
//!   never from a caller-named or checkout-relative path.
//!
//! Who may set `LRD_TRUSTED_ENV=1` / `LRD_TRUSTED_TF_DIR`: the
//! trusted supervisor only. Today that rests on GitLab CI variable
//! precedence — branch-push and MR pipelines have no channel to
//! override `.gitlab-ci.yml` job variables, so a hostile branch
//! cannot flip the opt-in — and on the operator's own shell. The
//! phase-1 runner makes it a hard boundary by never merging job
//! variables into its environment at all.
//!
//! # Testing contract
//!
//! Everything here is pure data in, decision out: the check
//! functions take the environment as a slice of pairs (the real
//! [`std::env::vars`] is read only by [`guard_entry`]), so the
//! hostile-branch acceptance tests in `tests/trust.rs` drive argv
//! and env as data — no subprocesses, no process-global env
//! mutation.

use std::path::{Component, Path, PathBuf};

/// The operator opt-in that asserts ownership of the whole
/// environment: with value `1`, all reserved variables are allowed
/// (each still audited by name). Set it only at the trusted
/// supervisor level (CI job variables, the operator's shell) — see
/// the module docs for the precedence argument.
pub const TRUSTED_ENV_OPT_IN: &str = "LRD_TRUSTED_ENV";

/// Selects untrusted-job mode with value `1`: every reserved
/// variable is refused and the tf module must come from the
/// operator-designated location. The phase-1 runner sets this (or
/// its equivalent) around everything a claimed job influenced.
pub const UNTRUSTED_JOB_ENV: &str = "LRD_UNTRUSTED_JOB";

/// Names the operator-designated tf module directory used in
/// untrusted-job mode. Unlike every other `LRD_*` variable it is
/// allowed even there: it is the operator's designation of trusted
/// implementation (set by the supervisor at job level), and it
/// cannot inject credentials or override CLI behavior — worst case
/// it names a directory, which is exactly the operator's
/// prerogative.
pub const TRUSTED_TF_DIR_ENV: &str = "LRD_TRUSTED_TF_DIR";

/// The directory name, relative to the `lrd` binary, that serves as
/// the built-in operator-designated tf module in untrusted-job mode
/// when [`TRUSTED_TF_DIR_ENV`] is unset: `<dir-of-lrd>/lrd-tf`.
/// Operators installing the runner install the tf module there
/// (next to the binary = operator-controlled, vs. the checkout =
/// claimed content).
pub const BUILTIN_TRUSTED_TF_DIR_NAME: &str = "lrd-tf";

/// Variable-name prefixes the supervisor must own: `lrd`'s own
/// configuration channel, Google/gcloud credentials and defaults,
/// terraform/tofu variables (which flow into tf state and provider
/// config), and the gitlab-runner custom-executor job channel
/// (`CUSTOM_ENV_`, how every CI variable — including secret values —
/// reaches a driver process; reserving it means a job variable can
/// never re-export itself into a supervisor channel, and the
/// runner-exec driver's env-forwarding decisions must strip and
/// re-check each one explicitly — see [`crate::runner_exec`]). Added
/// for the runner pivot's phase 1 (executor-integration-check §3.4).
pub const RESERVED_PREFIXES: [&str; 5] = ["LRD_", "GOOGLE_", "CLOUDSDK_", "TF_VAR_", "CUSTOM_ENV_"];

/// Reserved variable names without a reserved prefix.
pub const RESERVED_EXACT_NAMES: [&str; 1] = ["TF_PLUGIN_CACHE_DIR"];

/// The designed per-invocation operator channels: variables the
/// trusted supervisor legitimately sets today (CI's per-run SSH
/// keypair and gcloud account, the scratch-dir override, the
/// cleanup child's generation fence). They pass the operator-mode
/// guard, audited by name — and are REFUSED in untrusted-job mode,
/// where the runner passes the same facts as structured inputs.
pub const OPERATOR_OWNED_VARS: [&str; 8] = [
    "LRD_TF_DIR",
    "LRD_SSH_PUBLIC_KEY",
    "LRD_SSH_PRIVATE_KEY",
    "LRD_SSH_USER",
    "LRD_GCLOUD_ACCOUNT",
    "LRD_RUN_GENERATION",
    // The run-registry lease's channels (work item #20): the bucket
    // name is the lease's opt-in gate (a config pointer, the
    // LRD_TF_DIR class — never a credential), and the TTL override
    // is a dispatch-side duration. See run.rs's lease section.
    "LRD_REGISTRY_BUCKET",
    "LRD_LEASE_TTL",
];

/// Reserved variables allowed even in untrusted-job mode: the guard
/// itself consumes the two mode selectors, and the trusted-tf-dir
/// designation is the operator's implementation pointer (see
/// [`TRUSTED_TF_DIR_ENV`]).
const UNTRUSTED_ALLOWED: [&str; 3] = [TRUSTED_ENV_OPT_IN, UNTRUSTED_JOB_ENV, TRUSTED_TF_DIR_ENV];

/// The trust mode resolved for one invocation. See the module docs
/// for what each mode allows; [`guard_entry`] resolves it from the
/// real environment, [`TrustMode::from_env`] from data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustMode {
    /// Default: operator caller; operator-owned reserved variables
    /// pass (audited), everything else reserved is refused.
    Operator,
    /// `LRD_TRUSTED_ENV=1`: the caller owns the whole environment;
    /// every reserved variable passes, audited.
    TrustedOptIn,
    /// `--untrusted-job` / `LRD_UNTRUSTED_JOB=1`: job code is the
    /// caller; every reserved variable outside
    /// [`UNTRUSTED_ALLOWED`] is refused, and the tf module must be
    /// operator-designated.
    UntrustedJob,
}

impl TrustMode {
    /// Resolve the mode from an environment (as `(name, value)`
    /// pairs) plus the `--untrusted-job` argv flag. The explicit
    /// opt-in wins over the untrusted selectors: setting
    /// `LRD_TRUSTED_ENV=1` is the operator's assertion, and the
    /// untrusted selectors are what the supervisor wraps around
    /// untrusted calls — the supervisor's own assertion comes last
    /// and loudest.
    #[must_use]
    pub fn from_env(env: &[(String, String)], untrusted_flag: bool) -> Self {
        let has = |name: &str| env.iter().any(|(k, v)| k == name && v == "1");
        if has(TRUSTED_ENV_OPT_IN) {
            Self::TrustedOptIn
        } else if untrusted_flag || has(UNTRUSTED_JOB_ENV) {
            Self::UntrustedJob
        } else {
            Self::Operator
        }
    }
}

/// A trust-boundary refusal: the message names the offending
/// variables and the escape hatch. Values are NEVER included — a
/// reserved variable is presumed to hold credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustError(pub String);

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for TrustError {}

/// Whether `name` falls in a reserved namespace the supervisor must
/// own ([`RESERVED_PREFIXES`] or [`RESERVED_EXACT_NAMES`]).
#[must_use]
pub fn is_reserved_name(name: &str) -> bool {
    RESERVED_PREFIXES.iter().any(|p| name.starts_with(p)) || RESERVED_EXACT_NAMES.contains(&name)
}

/// The environment check: given the resolved mode and the
/// environment as `(name, value)` pairs, return the names of the
/// reserved variables that were ALLOWED (the audit list — names
/// only) or a refusal naming every offender.
///
/// # Errors
///
/// A [`TrustError`] naming each offending reserved variable (sorted,
/// deduplicated) plus the trust rationale and the
/// [`TRUSTED_ENV_OPT_IN`] escape hatch.
pub fn check_reserved_env(
    mode: TrustMode,
    env: &[(String, String)],
) -> Result<Vec<String>, TrustError> {
    let mut reserved: Vec<&str> = env
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| is_reserved_name(k))
        .collect();
    reserved.sort_unstable();
    reserved.dedup();

    let allowed = |name: &str| match mode {
        TrustMode::TrustedOptIn => true,
        TrustMode::Operator => OPERATOR_OWNED_VARS.contains(&name),
        TrustMode::UntrustedJob => UNTRUSTED_ALLOWED.contains(&name),
    };

    let (passed, refused): (Vec<&str>, Vec<&str>) = reserved.into_iter().partition(|k| allowed(k));

    if !refused.is_empty() {
        return Err(TrustError(format!(
            "the environment carries reserved variables this command must own: {}. \
             The supervisor's environment is trusted state; job- or \
             workflow-controlled variables must never merge into it (they can \
             steer tofu, gcloud, and the lrd configuration channels they name). \
             Remove them, or — if YOU are the trusted operator who set them — \
             re-run with {TRUSTED_ENV_OPT_IN}=1 to take ownership explicitly \
             (they are then audited by name).",
            refused.join(", "),
        )));
    }
    Ok(passed.iter().map(|s| (*s).to_string()).collect())
}

/// The refusal, if any, for a caller-supplied spec path under
/// `mode`. Two rules:
///
/// - a `..` component is refused in EVERY mode (a spec path is
///   operator/runner-supplied input; traversal out of the staged
///   location gains nothing legitimate), and
/// - in untrusted-job mode the spec must be ABSOLUTE: a relative
///   path resolves against the caller's cwd, which for a claimed
///   job is the claimed checkout — the runner stages the spec
///   itself and passes an absolute path.
#[must_use]
pub fn spec_path_refusal(mode: TrustMode, path: &str) -> Option<String> {
    if has_parent_component(path) {
        return Some(format!(
            "spec path {path:?} contains a '..' component: a spec path must \
             name its staged location directly, never traverse out of it"
        ));
    }
    if mode == TrustMode::UntrustedJob && !Path::new(path).is_absolute() {
        return Some(format!(
            "spec path {path:?} is relative: in untrusted-job mode the spec \
             must be an absolute path staged by the trusted supervisor — a \
             relative path resolves against the caller's working directory, \
             which for a claimed job is claimed checkout content"
        ));
    }
    None
}

/// The refusal, if any, for a caller-supplied `--tf-dir` under
/// `mode`. A `..` component is refused in every mode; in
/// untrusted-job mode ANY caller-named tf directory is refused —
/// the tf module is the executor implementation, and in
/// runner-world a claimed repo supplying its own executor code is
/// the vulnerability (see the runner-pivot design, "trusted
/// implementation"). The untrusted tf source is
/// [`TRUSTED_TF_DIR_ENV`] or the built-in path next to the binary
/// ([`resolve_trusted_tf_dir`]).
#[must_use]
pub fn tf_dir_refusal(mode: TrustMode, cli_tf_dir: Option<&str>) -> Option<String> {
    if let Some(dir) = cli_tf_dir {
        if has_parent_component(dir) {
            return Some(format!(
                "--tf-dir {dir:?} contains a '..' component: the tf module \
                 directory must be named directly, never via traversal"
            ));
        }
        if mode == TrustMode::UntrustedJob {
            return Some(format!(
                "--tf-dir {dir:?} is refused in untrusted-job mode: the tf \
                 module is the executor implementation and must come from the \
                 operator-designated location, not from caller input (a claimed \
                 checkout supplying its own executor code is the \
                 privilege-escalation path). The trusted source is \
                 {TRUSTED_TF_DIR_ENV} or the {BUILTIN_TRUSTED_TF_DIR_NAME} \
                 directory installed next to the lrd binary"
            ));
        }
    }
    None
}

/// The tf module directory for untrusted-job mode: the
/// operator-designated [`TRUSTED_TF_DIR_ENV`] when set (it must be
/// absolute and traversal-free), else the built-in
/// `<dir-of-binary>/lrd-tf`. Existence is checked by the caller
/// (`lrd run`'s existing `is_dir` refusal), so this is pure path
/// arithmetic.
///
/// # Errors
///
/// A [`TrustError`] when [`TRUSTED_TF_DIR_ENV`] is set but relative
/// or traversal-bearing — the operator designation must be
/// unambiguous.
pub fn resolve_trusted_tf_dir(
    env_value: Option<&str>,
    binary: &Path,
) -> Result<PathBuf, TrustError> {
    if let Some(dir) = env_value {
        if !Path::new(dir).is_absolute() || has_parent_component(dir) {
            return Err(TrustError(format!(
                "{TRUSTED_TF_DIR_ENV}={dir:?} must be an absolute path without \
                 '..' components: it is the operator's designation of the \
                 trusted tf module"
            )));
        }
        return Ok(PathBuf::from(dir));
    }
    let exe_dir = binary.parent().unwrap_or(Path::new("/"));
    Ok(exe_dir.join(BUILTIN_TRUSTED_TF_DIR_NAME))
}

/// Whether `path` contains a `ParentDir` component.
fn has_parent_component(path: &str) -> bool {
    Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

/// The real-env entry guard for `lrd run` and the worker
/// subcommands: resolve the mode (honoring the `--untrusted-job`
/// flag), run [`check_reserved_env`] against the actual process
/// environment, and AUDIT the allowed reserved variables to stderr
/// by NAME (never value — they are presumed to hold credentials).
/// The audit makes the operator-mode merge visible and greppable
/// rather than silent.
///
/// # Errors
///
/// The [`check_reserved_env`] refusal, verbatim.
pub fn guard_entry(untrusted_flag: bool) -> Result<TrustMode, TrustError> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let mode = TrustMode::from_env(&env, untrusted_flag);
    let allowed = check_reserved_env(mode, &env)?;
    if !allowed.is_empty() {
        let label = match mode {
            TrustMode::Operator => "operator-owned",
            TrustMode::TrustedOptIn => "trusted-opt-in",
            TrustMode::UntrustedJob => "untrusted-mode-allowed",
        };
        eprintln!(
            "lrd: trust: {label} reserved variables pass the boundary (names \
             only): {}",
            allowed.join(", ")
        );
    }
    Ok(mode)
}
