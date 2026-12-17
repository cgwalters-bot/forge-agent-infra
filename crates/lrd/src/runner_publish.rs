//! The host-side safe-outputs publisher for the runner dispatch lane
//! (the D3 step of docs/research/runner-dispatch.md).
//!
//! `lrd runner-exec cleanup` collects the guest's
//! `/outputs/safe-outputs.jsonl` (`lrd outputs`) and destroys the
//! VM. This module is what happens NEXT, host-side, when the job
//! was a dispatch carrying the scoped publishing token: the
//! collected worker JSONL is translated, gated, and published by
//! the same pinned agentic-job engine the `SaaS` apply job used —
//! the minimal faithful replication of that job's publish
//! path (translate → policy → collect → check → apply), minus the
//! artifact-channel quarantine (there is no job boundary here: the
//! driver collected the file itself, and every gate input is
//! regenerated in the same process from trusted sources).
//!
//! # The credential invariant (unchanged law)
//!
//! The token arrives in the DRIVER environment as
//! `CUSTOM_ENV_SAFE_OUTPUTS_TOKEN` — visible only to a job that
//! declares the `agentic-job-apply` environment (GitLab
//! environment scoping, ADR-0005) on a protected ref — and is
//! NEVER forwarded into the guest: it is not on
//! [`crate::runner_exec::GUEST_ENV_ALLOWLIST`], and the only child
//! that ever sees it is the engine's apply step, in a curated
//! environment of three variables ([`apply_child_env`]). The guest
//! produced its proposals credential-free; publication is host-side
//! by construction.
//!
//! # The trusted inputs (the runner host has no checkout)
//!
//! The `SaaS` gate reads `.gitlab/agentic-job/bounds.toml` from its
//! checkout. The runner host has no checkout, so the two
//! checkout-derived inputs come from equivalent trusted sources:
//!
//! - the engine pin is COMPILED INTO this binary
//!   ([`AGENTIC_JOB_RELEASE`]/[`AGENTIC_JOB_SHA256`]) — strictly
//!   stronger than the `SaaS` jobs' yaml variables plus their
//!   grep-the-checkout override guard: a pipeline variable cannot
//!   touch it at all;
//! - the bounds are fetched from the FORGE at the pipeline's own
//!   commit ([`bounds_fetch_url`] over `CUSTOM_ENV_CI_COMMIT_SHA`,
//!   runner-provided identity): the immutable content of the exact
//!   tree the guest's staged repo image was built from.
//!
//! # Testing contract
//!
//! Same rule as the rest of the driver: every decision-shaped
//! piece is pure data in, decision out (the publish plan and its
//! refusal rules, the charset guards, the argv builders, the
//! curated child environment, the sha256 check, the URL builders);
//! the real-effect steps (network fetches, subprocess spawns, the
//! forge write) are verified by real runs, never faked.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::runner_exec::{RUNNER_RUNS_DIR, env_value, lrd_subprocess_argv};

/// The pinned agentic-job release every dispatch publishes through
/// (the same value the `SaaS` session/apply jobs pinned in
/// their yaml variables, guarded there by grepping the checkout —
/// see the module docs for why the driver compiles it instead).
pub const AGENTIC_JOB_RELEASE: &str = "v0.6.21";

/// The SHA-256 of the pinned release's musl binary. Fail-closed
/// acquisition: the downloaded bytes must hash to exactly this.
pub const AGENTIC_JOB_SHA256: &str =
    "3b2de1f39540dd0e4fdd2240af8d10b5715f136c62872fcc63347edba1d46c11";

/// The pinned release asset (the static musl build the `SaaS` jobs
/// fetch too).
const AGENTIC_JOB_ASSET: &str = "agentic-job-x86_64-unknown-linux-musl";

/// The checked-in bounds file, inside the dispatching repository,
/// that the policy step compiles against (fetched from the forge at
/// the pipeline's commit — see the module docs).
const BOUNDS_REPO_PATH_ENCODED: &str = ".gitlab%2Fagentic-job%2Fbounds.toml";

// --- the driver-environment variables the publisher reads (all
// host-side; none is ever forwarded into the guest) ---

/// The environment-scoped publishing token (`agentic-job-apply`).
pub const TOKEN_ENV: &str = "CUSTOM_ENV_SAFE_OUTPUTS_TOKEN";
/// The dispatch's target issue iid (this project's issue the
/// proposals post to).
pub const TARGET_ISSUE_ENV: &str = "CUSTOM_ENV_AGENT_TARGET_ISSUE";
/// The dispatch's target PROJECT, when the dispatch named one
/// (cross-project targets stay `SaaS`-only in this lane for now).
pub const TARGET_PROJECT_VAR_ENV: &str = "CUSTOM_ENV_AGENT_TARGET_PROJECT";
/// The dispatching project's full path.
pub const PROJECT_PATH_ENV: &str = "CUSTOM_ENV_CI_PROJECT_PATH";
/// The forge base URL for the engine's `--server`.
pub const SERVER_URL_ENV: &str = "CUSTOM_ENV_CI_SERVER_URL";
/// The pipeline URL for the engine's `--run-url`.
pub const PIPELINE_URL_ENV: &str = "CUSTOM_ENV_CI_PIPELINE_URL";
/// The v4 API root the bounds fetch uses.
pub const API_ROOT_ENV: &str = "CUSTOM_ENV_CI_API_V4_URL";
/// The dispatching project's numeric id (the API path element).
pub const PROJECT_ID_ENV: &str = "CUSTOM_ENV_CI_PROJECT_ID";
/// The commit the pipeline runs on (the bounds fetch's `ref`).
pub const COMMIT_SHA_ENV: &str = "CUSTOM_ENV_CI_COMMIT_SHA";
/// The default branch (the policy's `--base`).
pub const DEFAULT_BRANCH_ENV: &str = "CUSTOM_ENV_CI_DEFAULT_BRANCH";

/// The size cap for the engine download (the musl binary is a few
/// tens of MiB; anything past this is refused, never truncated).
const ENGINE_DOWNLOAD_CAP: u64 = 128 * 1024 * 1024;
/// The size cap for the fetched bounds file (the real file is ~4 KiB).
const BOUNDS_CAP: u64 = 1024 * 1024;
/// The size cap for a captured step's stdout (the policy documents
/// are small; a step that overruns this fails closed at the parse).
const STEP_STDOUT_CAP: u64 = 1024 * 1024;

// --- the publish plan (pure) ---

/// The validated identity facts one publish needs, as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishInputs {
    /// The project the proposals post to (this project — the lane
    /// is same-project only; see [`publish_plan`]).
    pub target_project: String,
    /// The target issue iid, digits only.
    pub target_issue: String,
    /// The forge base URL (`--server`).
    pub server_url: String,
    /// The pipeline URL (`--run-url`).
    pub pipeline_url: String,
    /// The v4 API root (the bounds fetch).
    pub api_root: String,
    /// The dispatching project's numeric id.
    pub project_id: String,
    /// The commit the pipeline runs on.
    pub commit_sha: String,
    /// The default branch (`--base`).
    pub default_branch: String,
}

/// What cleanup should do about the publish, decided from the
/// driver environment as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishPlan {
    /// Not a publishing run: the note says why (no token, no
    /// target, a cross-project target, …) and cleanup proceeds
    /// normally. NOT an error: every non-dispatch `lrd`-tagged job
    /// lands here.
    Skip(String),
    /// A dispatch carrying the token: publish, with these inputs.
    Ready(PublishInputs),
}

/// Whether `s` is a GitLab project path (`a/b`, the `SaaS` lane's
/// charset guard for everything that reaches agentic-job argv).
#[must_use]
pub fn is_project_path(s: &str) -> bool {
    let mut segments = s.split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    let rest: Vec<&str> = segments.collect();
    !rest.is_empty()
        && std::iter::once(first).chain(rest).all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        })
}

/// Whether `s` is a positive issue iid (the `SaaS` lane's guard).
#[must_use]
pub fn is_issue_iid(s: &str) -> bool {
    let mut digits = s.bytes();
    matches!(digits.next(), Some(b'1'..=b'9')) && digits.all(|b| b.is_ascii_digit()) && s.len() <= 8
}

/// Whether `s` is a full commit SHA (40 hex chars).
#[must_use]
pub fn is_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `s` is a printable, quote-free value safe to splice into
/// an argv (belt and braces over the runner-provided identity facts
/// that reach the engine's argv).
#[must_use]
pub fn is_safe_url(s: &str) -> bool {
    s.starts_with("https://")
        && !s
            .bytes()
            .any(|b| b <= b' ' || b >= 0x7f || matches!(b, b'"' | b'\'' | b'\\' | b'$' | b'`'))
}

/// Whether `s` is a branch name safe to splice into argv.
#[must_use]
pub fn is_branch_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/'))
}

/// Derive the publish plan from the driver environment.
///
/// The token is deliberately NOT carried in the result: it exists
/// only in the environment and only ever reaches the apply child's
/// curated environment ([`apply_child_env`]).
///
/// # Errors
///
/// A named refusal when a value is PRESENT but malformed — that is
/// a broken dispatch, and it must fail loud, never silently skip.
/// Absent values are [`PublishPlan::Skip`], not errors.
pub fn publish_plan(env: &[(String, String)]) -> Result<PublishPlan, String> {
    if env_value(env, TOKEN_ENV).is_none_or(|t| t.is_empty()) {
        return Ok(PublishPlan::Skip(format!(
            "no {TOKEN_ENV} in the driver environment — this job does not hold the \
             publishing token (it must declare the agentic-job-apply environment and run \
             on a protected ref); nothing is published host-side"
        )));
    }
    // The narrow bridge's numeric sentinel (the tracker_issue input
    // defaults to 0) normalises to "no target" — the `SaaS` apply's
    // own normalization.
    let Some(target_issue) = env_value(env, TARGET_ISSUE_ENV).filter(|v| !v.is_empty() && v != "0")
    else {
        return Ok(PublishPlan::Skip(format!(
            "no {TARGET_ISSUE_ENV} in the driver environment — the dispatch named no \
             target issue; nothing is published host-side"
        )));
    };
    if !is_issue_iid(&target_issue) {
        return Err(format!(
            "{TARGET_ISSUE_ENV}={target_issue:?} is not a positive issue iid"
        ));
    }
    // The lane posts to the dispatching project only: the token is
    // this project's, and the `SaaS` note-token map (per-target
    // credentials) is not replicated here. A dispatch that named
    // another project is published by the `SaaS` lane; this one
    // skips loudly rather than posting to the wrong place.
    let project_path = env_value(env, PROJECT_PATH_ENV)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| format!("{PROJECT_PATH_ENV} is unset"))?;
    if let Some(named) = env_value(env, TARGET_PROJECT_VAR_ENV).filter(|p| !p.is_empty())
        && named != project_path
    {
        return Ok(PublishPlan::Skip(format!(
            "the dispatch targets {named:?}, not the dispatching project {project_path:?} \
             — cross-project publication stays `SaaS`-only in the runner lane for now; \
             nothing is published here"
        )));
    }
    let mut inputs = publish_inputs(env)?;
    inputs.target_issue = target_issue;
    Ok(PublishPlan::Ready(inputs))
}

/// Validate the runner-provided identity facts a publish needs,
/// from the driver environment (the token and target-issue gates
/// have already run in [`publish_plan`]).
///
/// # Errors
///
/// A named refusal when a fact is absent or malformed — the runner
/// always provides these, so a refusal means a broken environment
/// and must fail loud, never silently skip.
fn publish_inputs(env: &[(String, String)]) -> Result<PublishInputs, String> {
    let target_project = env_value(env, PROJECT_PATH_ENV)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| format!("{PROJECT_PATH_ENV} is unset"))?;
    if !is_project_path(&target_project) {
        return Err(format!(
            "{PROJECT_PATH_ENV}={target_project:?} is not a project path"
        ));
    }
    let server_url = env_value(env, SERVER_URL_ENV)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| format!("{SERVER_URL_ENV} is unset"))?;
    if !is_safe_url(&server_url) {
        return Err(format!("{SERVER_URL_ENV} is not a safe https URL"));
    }
    let pipeline_url = env_value(env, PIPELINE_URL_ENV)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| format!("{PIPELINE_URL_ENV} is unset"))?;
    if !is_safe_url(&pipeline_url) {
        return Err(format!("{PIPELINE_URL_ENV} is not a safe https URL"));
    }
    let api_root = env_value(env, API_ROOT_ENV)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| format!("{API_ROOT_ENV} is unset"))?;
    if !is_safe_url(&api_root) {
        return Err(format!("{API_ROOT_ENV} is not a safe https URL"));
    }
    let project_id = env_value(env, PROJECT_ID_ENV)
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("{PROJECT_ID_ENV} is unset or not numeric"))?;
    let commit_sha = env_value(env, COMMIT_SHA_ENV)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{COMMIT_SHA_ENV} is unset"))?;
    if !is_commit_sha(&commit_sha) {
        return Err(format!("{COMMIT_SHA_ENV} is not a full commit SHA"));
    }
    let default_branch = env_value(env, DEFAULT_BRANCH_ENV)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{DEFAULT_BRANCH_ENV} is unset"))?;
    if !is_branch_name(&default_branch) {
        return Err(format!(
            "{DEFAULT_BRANCH_ENV} is not a branch name safe for argv"
        ));
    }
    Ok(PublishInputs {
        target_issue: String::new(),
        target_project,
        server_url,
        pipeline_url,
        api_root,
        project_id,
        commit_sha,
        default_branch,
    })
}

/// Parse `lrd policy-limits`'s one-line JSON into the two argv
/// values the policy step consumes, re-checked against the closed
/// vocabulary (the `SaaS` lane's charset guards, in Rust).
///
/// # Errors
///
/// A named refusal when the JSON is missing either field or either
/// value leaves the engine's closed argv vocabulary.
pub fn parse_policy_limits(json: &str) -> Result<(String, String), String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("the policy-limits JSON: {e}"))?;
    let outputs = value
        .get("outputs")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "the policy-limits JSON carries no string \"outputs\"".to_string())?
        .to_string();
    let max_outputs = value
        .get("max_outputs")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "the policy-limits JSON carries no string \"max_outputs\"".to_string())?
        .to_string();
    let outputs_ok = !outputs.is_empty()
        && outputs
            .split(',')
            .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    if !outputs_ok {
        return Err(format!(
            "the derived --outputs value is malformed: {outputs:?}"
        ));
    }
    let max_ok = max_outputs == "max"
        || (!max_outputs.is_empty()
            && max_outputs.as_bytes()[0].is_ascii_digit()
            && max_outputs.as_bytes()[0] != b'0'
            && max_outputs[1..].bytes().all(|b| b.is_ascii_digit()));
    if !max_ok {
        return Err(format!(
            "the derived --max-outputs value is malformed: {max_outputs:?}"
        ));
    }
    Ok((outputs, max_outputs))
}

// --- the argv builders (pure) ---

/// The translate step: `lrd translate-outputs <collected>
/// <handback/outputs.jsonl>`.
#[must_use]
pub fn translate_argv(collected: &Path, translated: &Path) -> Vec<String> {
    let collected = collected.display().to_string();
    let translated = translated.display().to_string();
    lrd_subprocess_argv(&["translate-outputs", &collected, &translated])
}

/// The policy-limits step: `lrd policy-limits <spec> --run-id <id>
/// --target-repo <repo>` (its one-line JSON is captured).
#[must_use]
pub fn policy_limits_argv(spec: &Path, run_id: &str, target_repo: &str) -> Vec<String> {
    let spec = spec.display().to_string();
    lrd_subprocess_argv(&[
        "policy-limits",
        &spec,
        "--run-id",
        run_id,
        "--target-repo",
        target_repo,
    ])
}

/// The engine policy step: `agentic-job policy …` (its JSON is
/// captured into the gate's policy file). `--kind analysis` is the
/// lane's fixed kind — comment-only, exactly the `SaaS` comment-path
/// policy. No `--job-token`: apply holds the real token.
#[must_use]
pub fn policy_argv(
    engine: &Path,
    bounds: &Path,
    repo: &str,
    clone_url: &str,
    base: &str,
    outputs: &str,
    max_outputs: &str,
) -> Vec<String> {
    let mut argv = vec![engine.display().to_string(), "policy".to_string()];
    for (flag, value) in [
        ("--allow", bounds.display().to_string()),
        ("--repo", repo.to_string()),
        ("--clone-url", clone_url.to_string()),
        ("--base", base.to_string()),
        ("--kind", "analysis".to_string()),
        ("--outputs", outputs.to_string()),
        ("--max-outputs", max_outputs.to_string()),
    ] {
        argv.push(flag.to_string());
        argv.push(value);
    }
    argv
}

/// The engine collect step.
#[must_use]
pub fn collect_argv(
    engine: &Path,
    policy: &Path,
    handback: &Path,
    collected: &Path,
) -> Vec<String> {
    path_argv(
        engine,
        "collect",
        &[
            ("--policy", policy),
            ("--outputs", handback),
            ("--collected", collected),
        ],
    )
}

/// The engine check step (offline, credential-free; stages the
/// checked evidence apply consumes). The report path derives from
/// the checked directory (`checked/report.json`, upstream's own
/// layout).
#[must_use]
pub fn check_argv(
    engine: &Path,
    policy: &Path,
    handback: &Path,
    collected: &Path,
    checked: &Path,
    comment_repo: &str,
    comment_target: &str,
) -> Vec<String> {
    let mut argv = path_argv(
        engine,
        "check",
        &[
            ("--policy", policy),
            ("--outputs", handback),
            ("--collected", collected),
            ("--report", &checked.join("report.json")),
            ("--stage", checked),
        ],
    );
    for (flag, value) in [
        ("--comment-repo", comment_repo),
        ("--comment-target", comment_target),
    ] {
        argv.push(flag.to_string());
        argv.push(value.to_string());
    }
    argv
}

/// The engine apply step — the only forge write, under the curated
/// token-bearing environment.
#[must_use]
pub fn apply_argv(
    engine: &Path,
    server: &str,
    repo: &str,
    policy: &Path,
    checked: &Path,
    run_url: &str,
    comment_target: &str,
) -> Vec<String> {
    let mut argv = vec![engine.display().to_string(), "apply".to_string()];
    for (flag, value) in [
        ("--forge", "gitlab".to_string()),
        ("--server", server.to_string()),
        ("--repo", repo.to_string()),
        ("--policy", policy.display().to_string()),
        ("--checked", checked.display().to_string()),
        ("--run-url", run_url.to_string()),
        ("--comment-target", comment_target.to_string()),
        ("--comment-target-kind", "issue".to_string()),
    ] {
        argv.push(flag.to_string());
        argv.push(value);
    }
    argv
}

/// One engine subcommand with `(flag, path)` pairs — the shared
/// shape of `collect`/`check`.
fn path_argv(engine: &Path, sub: &str, pairs: &[(&str, &Path)]) -> Vec<String> {
    let mut argv = vec![engine.display().to_string(), sub.to_string()];
    for (flag, value) in pairs {
        argv.push((*flag).to_string());
        argv.push(value.display().to_string());
    }
    argv
}

// --- the URL builders (pure) ---

/// The forge raw-file URL for the checked-in bounds at `sha` (the
/// immutable content of the exact tree the guest's staged image was
/// built from; the token rides a PRIVATE-TOKEN header, never the
/// URL).
#[must_use]
pub fn bounds_fetch_url(api_root: &str, project_id: &str, sha: &str) -> String {
    format!(
        "{}/projects/{}/repository/files/{}/raw?ref={}",
        api_root.trim_end_matches('/'),
        project_id,
        BOUNDS_REPO_PATH_ENCODED,
        sha
    )
}

/// The pinned engine release's download URL (fail-closed
/// acquisition: the bytes must hash to [`AGENTIC_JOB_SHA256`]).
#[must_use]
pub fn engine_download_url() -> String {
    format!(
        "https://github.com/cgwalters-forge/agentic-job/releases/download/{AGENTIC_JOB_RELEASE}/{AGENTIC_JOB_ASSET}"
    )
}

// --- the curated child environments (pure) ---

/// The baseline child environment for the offline publish steps: a
/// PATH and a HOME, nothing else — never the driver's
/// `CUSTOM_ENV_*` job variables, never the token.
#[must_use]
pub fn base_child_env(env: &[(String, String)]) -> Vec<(String, String)> {
    ["PATH", "HOME"]
        .iter()
        .filter_map(|name| env_value(env, name).map(|v| ((*name).to_string(), v)))
        .collect()
}

/// The apply child's environment: the baseline plus
/// `GITLAB_TOKEN` (the scoped publishing token, the same mapping
/// the `SaaS` apply job's comment path exported). This is the
/// ONLY place the token ever reaches a child process.
#[must_use]
pub fn apply_child_env(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut child = base_child_env(env);
    if let Some(token) = env_value(env, TOKEN_ENV).filter(|t| !t.is_empty()) {
        child.push(("GITLAB_TOKEN".to_string(), token));
    }
    child
}

/// sha256 of `bytes` as lowercase hex (the acquisition check).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

// --- the real effects ---

/// The work-directory layout of one publish, all under
/// `<run-root>/<run-id>/publish/` (0700 by construction: the
/// run-root and the per-run dir are the driver's own).
struct PublishPaths {
    /// The translated handback directory (`--outputs`).
    handback: PathBuf,
    /// The translated handback file (`handback/outputs.jsonl`).
    handback_file: PathBuf,
    /// `gate/policy.json`.
    policy: PathBuf,
    /// `gate/collected.json`.
    collected: PathBuf,
    /// The checked-evidence directory (`--checked`); the report
    /// derives inside it (`checked/report.json`).
    checked: PathBuf,
    /// The fetched bounds file.
    bounds: PathBuf,
    /// The downloaded engine binary (0755).
    engine: PathBuf,
}

/// Create the publish work directory for one run id.
///
/// # Errors
///
/// A named filesystem failure.
fn publish_paths(run_id: &str) -> Result<PublishPaths, String> {
    let root = Path::new(RUNNER_RUNS_DIR).join(run_id).join("publish");
    let handback = root.join("handback");
    let gate = root.join("gate");
    let checked = root.join("checked");
    for dir in [&handback, &gate, &checked] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    Ok(PublishPaths {
        handback_file: handback.join("outputs.jsonl"),
        policy: gate.join("policy.json"),
        collected: gate.join("collected.json"),
        bounds: root.join("bounds.toml"),
        engine: root.join("agentic-job"),
        handback,
        checked,
    })
}

/// Write `bytes` to `path` with `mode` (create-or-truncate, never
/// symlink-following surprises beyond what the 0700 parent dir
/// already rules out).
fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// One bounded HTTPS GET, returning the body bytes (refused, never
/// truncated, past `cap`). The token rides a header, never the URL.
fn fetch_bytes(
    url: &str,
    headers: &[(&str, &str)],
    cap: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    // Redirects are required physics on both endpoints (github
    // release assets CDN-hop; the forge may CDN the raw files).
    let agent: ureq::Agent = ureq::config::Config::builder()
        .max_redirects(3)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_mins(10)))
        .build()
        .into();
    let mut request = agent.get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut response = request
        .call()
        .map_err(|e| format!("{label}: GET failed: {e}"))?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(cap + 1)
        .read_to_vec()
        .map_err(|e| format!("{label}: reading the body failed: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "{label}: the body exceeds the {cap}-byte cap — refusing rather than truncating"
        ));
    }
    Ok(bytes)
}

/// Run one publish step as a subprocess with a curated environment
/// (never the inherited one) and inherited stdio, so its progress
/// lands in the job trace. With `capture`, stdout is piped and
/// returned instead (bounded by [`STEP_STDOUT_CAP`]; the two
/// captured steps print small JSON documents).
fn run_step(
    argv: &[String],
    child_env: &[(String, String)],
    capture: bool,
    label: &str,
) -> Result<Option<String>, String> {
    let Some(program) = argv.first().map(String::as_str) else {
        return Err(format!("{label}: an empty argv"));
    };
    let stdout = if capture {
        Stdio::piped()
    } else {
        Stdio::inherit()
    };
    let mut child = Command::new(program)
        .args(&argv[1..])
        .env_clear()
        .envs(child_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{label}: cannot spawn {program}: {e}"))?;
    let mut captured = Vec::new();
    if capture {
        use std::io::Read as _;
        let mut pipe = child
            .stdout
            .take()
            .ok_or_else(|| format!("{label}: the stdout pipe was not captured"))?;
        let mut limited = (&mut pipe).take(STEP_STDOUT_CAP + 1);
        limited
            .read_to_end(&mut captured)
            .map_err(|e| format!("{label}: reading stdout failed: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("{label}: waiting for the step failed: {e}"))?;
    if !status.success() {
        return Err(format!("{label}: exited {status}"));
    }
    if capture {
        let text = String::from_utf8(captured)
            .map_err(|e| format!("{label}: stdout is not UTF-8: {e}"))?;
        if text.len() as u64 > STEP_STDOUT_CAP {
            return Err(format!(
                "{label}: stdout exceeds the {STEP_STDOUT_CAP}-byte cap — refusing rather \
                 than truncating"
            ));
        }
        return Ok(Some(text));
    }
    Ok(None)
}

/// Publish one run's collected safe-outputs, host-side, in the
/// cleanup stage AFTER the destroy (so a publish-side defect can
/// never orphan the VM — the publish works purely on the collected
/// host-side file). No-op with a trace note when this job is not a
/// publishing dispatch ([`PublishPlan::Skip`]).
///
/// # Errors
///
/// A message naming the failed step. A publish that was ATTEMPTED
/// and failed is the dispatch's deliverable not landing — the
/// caller fails the cleanup loudly for it (the dropped-dispatch
/// lesson: a green job must never silently drop a publish).
pub fn publish(env: &[(String, String)], run_id: &str) -> Result<(), String> {
    let inputs = match publish_plan(env)? {
        PublishPlan::Skip(why) => {
            println!("runner-exec publish: {why}");
            return Ok(());
        }
        PublishPlan::Ready(inputs) => inputs,
    };
    // The token is present by construction of the plan; re-read it
    // for the two legs that need it (bounds fetch, apply env).
    let Some(token) = env_value(env, TOKEN_ENV).filter(|t| !t.is_empty()) else {
        return Err(format!(
            "{TOKEN_ENV} vanished between the plan and the publish — internal error"
        ));
    };
    let collected = PathBuf::from(crate::run::safe_outputs_filename(run_id));
    let collected_nonempty = std::fs::metadata(&collected).is_ok_and(|m| m.len() > 0);
    if !collected_nonempty {
        println!(
            "runner-exec publish: no collected safe-outputs for {run_id} — nothing to publish"
        );
        return Ok(());
    }
    let paths = publish_paths(run_id)?;
    let spec = Path::new(RUNNER_RUNS_DIR).join(run_id).join("spec.ncl");
    if !spec.is_file() {
        return Err(format!(
            "the staged spec {} is missing — prepare did not complete",
            spec.display()
        ));
    }
    let child_env = base_child_env(env);
    println!(
        "runner-exec publish: gating and publishing {run_id}'s proposals to {}/issues/{}",
        inputs.target_project, inputs.target_issue
    );
    // 1. Translate the worker JSONL into the engine's field shape.
    run_step(
        &translate_argv(&collected, &paths.handback_file),
        &child_env,
        false,
        "translate-outputs",
    )?;
    // 2. Derive the policy narrowing from the SAME staged spec the
    //    run provisioned under (a non-declaring spec — every
    //    checked-in spec today — compiles to the bounds ceiling).
    let limits_json = run_step(
        &policy_limits_argv(&spec, run_id, &inputs.target_project),
        &child_env,
        true,
        "policy-limits",
    )?
    .unwrap_or_default();
    let (policy_outputs, policy_max_outputs) = parse_policy_limits(&limits_json)?;
    // 3. Acquire the pinned engine (fail closed on the sha256).
    acquire_engine(&paths.engine)?;
    // 4. Fetch the bounds from the forge at this pipeline's commit
    //    (the `SaaS` lane reads its checkout; this host has none).
    fetch_bounds(
        &paths.bounds,
        &inputs.api_root,
        &inputs.project_id,
        &inputs.commit_sha,
        token.as_str(),
    )?;
    // 5-7. Compile the policy and gate the handback (collect +
    //      check, offline and credential-free). check revalidates
    //      the handback against the policy and stages the checked
    //      evidence apply consumes.
    gate_handback(
        &paths,
        &inputs,
        &child_env,
        &policy_outputs,
        &policy_max_outputs,
    )?;
    // 8. Apply — the only forge write, under the curated
    //    token-bearing environment. Its own output (the posted
    //    notes) streams to the job trace.
    run_step(
        &apply_argv(
            &paths.engine,
            &inputs.server_url,
            &inputs.target_project,
            &paths.policy,
            &paths.checked,
            &inputs.pipeline_url,
            &inputs.target_issue,
        ),
        &apply_child_env(env),
        false,
        "agentic-job apply",
    )?;
    println!("runner-exec publish: proposals applied to the target issue");
    Ok(())
}

/// Compile the policy and run the engine's offline gate (collect +
/// check) over the translated handback. Steps 5-7 of [`publish`]:
/// the policy is generated from the trusted bounds and the derived
/// narrowing (comment-only analysis kind — the real token means no
/// `--job-token` fallback), `collect` assembles the handback, and
/// `check` revalidates it against the policy and stages the checked
/// evidence (`checked/report.json`) apply consumes.
///
/// # Errors
///
/// A message naming the failed gate step.
fn gate_handback(
    paths: &PublishPaths,
    inputs: &PublishInputs,
    child_env: &[(String, String)],
    policy_outputs: &str,
    policy_max_outputs: &str,
) -> Result<(), String> {
    let clone_url = format!(
        "{}/{}.git",
        inputs.server_url.trim_end_matches('/'),
        inputs.target_project
    );
    let policy_json = run_step(
        &policy_argv(
            &paths.engine,
            &paths.bounds,
            &inputs.target_project,
            &clone_url,
            &inputs.default_branch,
            policy_outputs,
            policy_max_outputs,
        ),
        child_env,
        true,
        "agentic-job policy",
    )?
    .unwrap_or_default();
    write_private_file(&paths.policy, policy_json.as_bytes(), 0o600)?;
    run_step(
        &collect_argv(
            &paths.engine,
            &paths.policy,
            &paths.handback,
            &paths.collected,
        ),
        child_env,
        false,
        "agentic-job collect",
    )?;
    run_step(
        &check_argv(
            &paths.engine,
            &paths.policy,
            &paths.handback,
            &paths.collected,
            &paths.checked,
            &inputs.target_project,
            &inputs.target_issue,
        ),
        child_env,
        false,
        "agentic-job check",
    )?;
    Ok(())
}

/// Acquire the pinned agentic-job binary to `dest`: download it
/// bounded, verify the sha256 against the compiled pin, write it
/// 0755. Fail closed on every step — the downloaded bytes are never
/// executed unless they hash to exactly the pin.
///
/// # Errors
///
/// A message naming the failed acquisition step.
fn acquire_engine(dest: &Path) -> Result<(), String> {
    let engine_bytes = fetch_bytes(
        &engine_download_url(),
        &[],
        ENGINE_DOWNLOAD_CAP,
        "agentic-job acquisition",
    )?;
    let digest = sha256_hex(&engine_bytes);
    if digest != AGENTIC_JOB_SHA256 {
        return Err(format!(
            "agentic-job acquisition: sha256 mismatch (got {digest}, want {AGENTIC_JOB_SHA256}) \
             — refusing to execute the downloaded bytes"
        ));
    }
    write_private_file(dest, &engine_bytes, 0o755)
}

/// Fetch the checked-in bounds file from the forge at the
/// pipeline's own commit and write it to `dest` (0600).
///
/// # Errors
///
/// A message naming the failed fetch, including the HTTP status
/// class (a 401/403 means the scoped token cannot read the
/// repository-files endpoint).
fn fetch_bounds(
    dest: &Path,
    api_root: &str,
    project_id: &str,
    sha: &str,
    token: &str,
) -> Result<(), String> {
    let bounds_bytes = fetch_bytes(
        &bounds_fetch_url(api_root, project_id, sha),
        &[("PRIVATE-TOKEN", token)],
        BOUNDS_CAP,
        "bounds fetch",
    )?;
    if bounds_bytes.is_empty() {
        return Err("bounds fetch: the forge returned an empty file".to_string());
    }
    write_private_file(dest, &bounds_bytes, 0o600)
}
