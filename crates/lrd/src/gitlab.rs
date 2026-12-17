//! GitLab API access for REMOTE run routing (the coordinator seat).
//!
//! `lrd status`/`lrd outputs` read the run's local scratch when one
//! exists (the operator-seat path), but a coordinator dispatched the
//! run from a machine that has NO scratch — for them, the run's
//! observable state lives in GitLab: the dispatch pipeline's
//! variables (`AGENT_RUN_ID`), the agent-run job's status, and the
//! `<run-id>-safe-outputs.jsonl` job artifact. This module is the
//! Rust port of `scripts/agent-status.sh`'s API walk, in-process via
//! ureq (the dependency the bootstrap already uses) instead of
//! shelling out to curl.
//!
//! # Testing contract
//!
//! Same rule as everywhere in `lrd`: the HTTP calls are REAL and
//! verified by real runs (a read-only live smoke against the actual
//! project is the documented verification), never faked in tests.
//! Everything unit-tested here is pure data — the glab config token
//! extraction, the pipeline/job/variables JSON parsing, the
//! run-id-to-pipeline matching, the artifact job choice, and the
//! job-trace read's status mapping (whose increment application is
//! `watch.rs`'s pure data, driven by a fake forge the reconcile
//! pass established).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

/// The gitlab.com project this repo dispatches agent runs on —
/// `REPLACE_ME`: set to your own dispatch project's numeric id (the
/// same project id your dispatch script hardcodes).
pub const PROJECT_ID: u64 = 0;
/// The instance-scoped API root every project-scoped path (like
/// [`API_ROOT`]) hangs off; the note paths below target OTHER
/// projects (a lease's issue pointer, the drift ops issue), so they
/// build from this root with the project path encoded in.
pub const API_INSTANCE_ROOT: &str = "https://gitlab.com/api/v4";
/// The API root for [`PROJECT_ID`].
pub const API_ROOT: &str = "https://gitlab.com/api/v4/projects/REPLACE_ME_PROJECT_ID";
/// This repo's gitlab.com project as a human URL — the attach
/// banner's pipeline link when the pipeline GET cannot supply the
/// authoritative `web_url` (the same single-source-of-truth shape as
/// [`PROJECT_ID`]: this repo's own dispatch project, hardcoded once).
pub const PROJECT_WEB_URL: &str = "https://gitlab.com/REPLACE_ME_GROUP/forge-agent-infra";
/// The ref dispatch pipelines run on.
pub const REF: &str = "main";
/// How many recent pipelines to scan for a run id — the same bound
/// `scripts/agent-status.sh` uses (30). Stated honestly: a run id
/// whose dispatch is older than the last 30 pipelines on `main` is
/// NOT findable this way; the run-record store (roadmap 1h) is the
/// durable fix.
pub const PIPELINES_SCAN: &str = "30";
/// The job name the agent-run CI job carries.
pub const AGENT_RUN_JOB: &str = "agent-run";
/// The job name the runner-lane dispatch job carries — the trace
/// follow's target: that job's log IS the session log (the rendered
/// ACP lines the session driver tee's to stdout).
pub const DISPATCH_JOB: &str = "dispatch";
/// The pipeline variable carrying the run id.
pub const RUN_ID_VARIABLE: &str = "AGENT_RUN_ID";

// --- pure data: token, pipelines, jobs, variables, traces ---

/// One job-trace read's answer, as data: the HTTP status mapping the
/// follow loop consumes, so its increment rendering is testable
/// against fixtures. The endpoint's contract TODAY is
/// 200-with-the-full-body on every poll and 404 while the job has
/// no trace yet — the `Range` header is not implemented upstream
/// (open feature request gitlab-org/gitlab#216738), so
/// [`TraceRead::Full`] is the answer the live API takes and each
/// poll re-downloads the whole trace (a known cost: O(trace-size)
/// per poll over a long session; the feature request is the fix).
/// The 206/416 answers are the future-proofing for when Range
/// lands: a server that honors `Range: bytes=<offset>-` answers 206
/// Partial Content with the increment, and 416 means the requested
/// offset is past the trace's current end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceRead {
    /// 206: the bytes from the requested offset, plus the byte
    /// offset after them (append-only accounting — the served
    /// length is exact within one job id).
    Increment {
        /// The trace bytes from the requested offset.
        body: Vec<u8>,
        /// The offset the next read should start from.
        next: u64,
    },
    /// 200: the full trace body (the answer the live API gives
    /// today; the caller slices past its own offset).
    Full {
        /// The whole trace as served.
        body: Vec<u8>,
    },
    /// 404: no trace yet.
    NotYet,
    /// 416: the offset is past the trace's current end.
    PastEnd,
}

/// Parse a single-pipeline GET's JSON for its `status` string —
/// the reconcile fast path's oracle half (the verdict mapping is
/// [`crate::registry::pipeline_status_verdict`], merged pure
/// data). `None` when the document carries no status (a malformed
/// response, never a guess).
#[must_use]
pub fn parse_pipeline_status(value: &serde_json::Value) -> Option<String> {
    value
        .get("status")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// Parse a single-pipeline GET's JSON into a [`PipelineBrief`] (its
/// `id`/`status`/`web_url`) — the attach banner's pipeline line.
/// `None` when the document does not carry all three (a malformed
/// response, never a guess).
#[must_use]
pub fn parse_pipeline_brief(value: &serde_json::Value) -> Option<PipelineBrief> {
    Some(PipelineBrief {
        id: value.get("id")?.as_u64()?,
        status: value.get("status")?.as_str()?.to_string(),
        web_url: value.get("web_url")?.as_str()?.to_string(),
    })
}

/// A pipeline's human URL under a project web URL (the link the
/// banner prints next to the pipeline's status).
#[must_use]
pub fn pipeline_web_url(project_web_url: &str, pipeline_id: u64) -> String {
    format!("{project_web_url}/-/pipelines/{pipeline_id}")
}

/// URL-encode a project path for the API (the scripts'
/// `sed 's|/|%2F|g'` form): GitLab addresses a project by its
/// slash-separated path with the slashes percent-encoded.
#[must_use]
pub fn encode_project_path(project: &str) -> String {
    project.replace('/', "%2F")
}

/// Extract the gitlab.com token from a glab CLI config file's text:
/// the first `token:` line at or after the `gitlab.com:` hosts
/// entry — the same parse `scripts/agent-{dispatch,status}.sh` do
/// with awk. Whitespace-tolerant; returns `None` when there is no
/// gitlab.com entry or no token under it.
#[must_use]
pub fn parse_glab_config_token(config: &str) -> Option<String> {
    let mut in_gitlab_com = false;
    for line in config.lines() {
        if line.contains("gitlab.com:") {
            in_gitlab_com = true;
        }
        if in_gitlab_com
            && let Some((key, value)) = line.split_once(':')
            && key.trim() == "token"
        {
            let token = value.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

/// The glab CLI config path (the scripts' fallback token source).
/// macOS-only like the scripts: this repo's operators run glab on
/// macOS laptops; on any other host set `GITLAB_COM_TOKEN`.
#[must_use]
pub fn glab_config_path() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
        .join("Library/Application Support/glab-cli/config.yml")
}

/// One pipeline as the list endpoint returns it (the fields the
/// routing needs; everything else is ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineBrief {
    /// The pipeline id.
    pub id: u64,
    /// The pipeline status (`running`, `success`, ...).
    pub status: String,
    /// The pipeline's web URL.
    pub web_url: String,
}

/// Parse the pipelines list JSON into [`PipelineBrief`]s, in the
/// API's order (newest first). Tolerant: an entry missing a field
/// is skipped, not an error — the caller treats an empty result as
/// "not found".
#[must_use]
pub fn parse_pipelines(value: &serde_json::Value) -> Vec<PipelineBrief> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|p| {
            Some(PipelineBrief {
                id: p.get("id")?.as_u64()?,
                status: p.get("status")?.as_str()?.to_string(),
                web_url: p.get("web_url")?.as_str()?.to_string(),
            })
        })
        .collect()
}

/// The pipeline-variables JSON as a map (`{"key": ..., "value":
/// ...}` entries). Values only, names-and-lengths redaction is the
/// CALLER's choice when printing.
#[must_use]
pub fn parse_variables(value: &serde_json::Value) -> BTreeMap<String, String> {
    let Some(array) = value.as_array() else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for entry in array {
        let (Some(key), Some(value)) = (
            entry.get("key").and_then(|k| k.as_str()),
            entry.get("value").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        map.insert(key.to_string(), value.to_string());
    }
    map
}

/// One job as the pipeline-jobs endpoint returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobBrief {
    /// The job id.
    pub id: u64,
    /// The job name (e.g. `agent-run`).
    pub name: String,
    /// The job status (`success`, `failed`, `manual`, ...).
    pub status: String,
}

/// Parse the pipeline jobs JSON into [`JobBrief`]s.
#[must_use]
pub fn parse_jobs(value: &serde_json::Value) -> Vec<JobBrief> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|j| {
            Some(JobBrief {
                id: j.get("id")?.as_u64()?,
                name: j.get("name")?.as_str()?.to_string(),
                status: j.get("status")?.as_str()?.to_string(),
            })
        })
        .collect()
}

/// Parse an issue-listing page into `(iid, author, title)` triples
/// — the poller's scan view. Entries missing any field are skipped
/// (a malformed entry, never a guess); a non-array page is empty.
#[must_use]
pub fn parse_issue_list(value: &serde_json::Value) -> Vec<(u64, String, String)> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|i| {
            Some((
                i.get("iid")?.as_u64()?,
                i.get("author")?.get("username")?.as_str()?.to_string(),
                i.get("title")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// One note on an issue, as the notes-listing endpoint returns it —
/// the steering relay's read (`acp_session`'s poll selects from
/// these). Only the fields the relay needs; everything else is
/// ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueNote {
    /// The note's id — the poll's dedupe key (`created_at` is not
    /// stable enough to dedupe on, and an edit does not change it).
    pub id: u64,
    /// The note's body, verbatim (the relay frames it, never
    /// truncates it — over-length is a refused note, not a cut one).
    pub body: String,
    /// The author's username (the delivery framing names them).
    pub author: String,
    /// When the note was created (the forge's clock; the relay
    /// selects on it and accepts the skew as a residual).
    pub created_at: SystemTime,
    /// Whether the note is a system note (GitLab's own resource
    /// events — label changes, cross-references). The relay filters
    /// these out: the steering medium is operator comments
    /// (attach.md §5.4), and the flag is kept so the selection's
    /// filter is itself visible and testable.
    pub system: bool,
}

/// Parse one notes-listing page into [`IssueNote`]s, in the API's
/// order (newest first — the caller re-orders; the endpoint is
/// `sort=desc&order_by=created_at`). Tolerant like the other page
/// parses: an entry without an id, body, author username, or
/// parseable `created_at` is skipped, never guessed — a note the
/// relay cannot date cannot be bounded or ordered, so it does not
/// exist for the relay. `created_at` is GitLab's ISO 8601 with
/// fractional seconds (`2026-12-10T12:34:56.789Z`), which
/// [`crate::registry::parse_rfc3339_utc`] deliberately refuses
/// (second-precision only, the registry's own format); the parse
/// reuses `acp_session`'s tolerance-dated parser (one
/// GitLab-timestamp parser in the crate, not two).
#[must_use]
pub fn parse_issue_notes(value: &serde_json::Value) -> Vec<IssueNote> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|i| {
            let created_at = crate::acp_session::parse_iso8601_utc(i.get("created_at")?.as_str()?)?;
            Some(IssueNote {
                id: i.get("id")?.as_u64()?,
                body: i.get("body")?.as_str()?.to_string(),
                author: i.get("author")?.get("username")?.as_str()?.to_string(),
                created_at,
                system: i
                    .get("system")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

/// The notes read's token ladder as pure data: the value of
/// `GITLAB_COM_TOKEN` if it is set and non-blank, else the value of
/// `SAFE_OUTPUTS_TOKEN` if IT is — the dispatch's Reporter-grade
/// notes token (the same credential class the sweep's note step
/// uses, reconcile.rs's Forge contract: `SAFE_OUTPUTS_TOKEN`
/// exported as `GITLAB_COM_TOKEN` in the note-POSTING jobs). The
/// dispatch job has no such export line, so the relay reads
/// the variable itself; `GITLAB_COM_TOKEN` still wins when BOTH
/// are present (an explicit environment beat a pipeline variable).
/// `None` means fall through to glab's config. The CI job token is
/// deliberately NOT a rung: it authenticates with the wrong header
/// shape against gitlab.com and 401s (the yml's documented lesson).
#[must_use]
pub fn notes_token_from_values(
    gitlab_com: Option<&str>,
    safe_outputs: Option<&str>,
) -> Option<String> {
    let nonempty = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
    };
    nonempty(gitlab_com).or_else(|| nonempty(safe_outputs))
}

/// ureq's error as text without the URL's query (tokens never ride
/// a query here, but the discipline is uniform).
fn ureq_err_text(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(code) => format!("HTTP {code}"),
        other => other.to_string(),
    }
}

/// The `agent-run` job of a parsed jobs list, if present.
#[must_use]
pub fn agent_run_job(jobs: &[JobBrief]) -> Option<&JobBrief> {
    jobs.iter().find(|j| j.name == AGENT_RUN_JOB)
}

/// A run's dispatch pipeline, resolved: the pipeline plus its
/// agent-run job (when the job exists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPipeline {
    /// The matched pipeline.
    pub pipeline: PipelineBrief,
    /// The agent-run job, when one exists in the pipeline.
    pub agent_run: Option<JobBrief>,
}

/// Match a run id against scanned pipelines: pipelines whose
/// `AGENT_RUN_ID` variable equals `run_id`, newest first (the API's
/// order, which `pipelines newest first` preserves). `variables` is
/// looked up per pipeline id by the caller (each lookup is one API
/// call); a pipeline with no variables map entry cannot match — a
/// dispatch whose variables were silently dropped looks exactly
/// like that, and the caller reports it.
#[must_use]
pub fn match_run_pipelines<F>(
    pipelines: &[PipelineBrief],
    run_id: &str,
    variables: F,
) -> Vec<RunPipeline>
where
    // The per-pipeline variables lookup (returning None marks an
    // unreadable/absent variable set).
    F: Fn(&PipelineBrief) -> Option<BTreeMap<String, String>>,
{
    pipelines
        .iter()
        .filter_map(|p| {
            let vars = variables(p)?;
            if vars.get(RUN_ID_VARIABLE).map(String::as_str) == Some(run_id) {
                Some(RunPipeline {
                    pipeline: p.clone(),
                    agent_run: None,
                })
            } else {
                None
            }
        })
        .collect()
}

/// The agent-run job status is terminal (the wait-equivalent
/// statuses; a job left `manual` is the broken-dispatch shape, not
/// a running one).
#[must_use]
pub fn job_is_terminal(status: &str) -> bool {
    matches!(status, "success" | "failed" | "canceled" | "skipped")
}

/// Whether a PIPELINE status means the dispatch is still live: a
/// dispatched run whose pipeline is terminal has already run its
/// `after_script` teardown (or never provisioned — `skipped`), so its
/// environment is on its way out or never was. The job-terminal
/// set; anything else (`running`, `pending`, `created`,
/// `waiting_for_resource`, `preparing`, `scheduled`, `manual`)
/// counts as LIVE — over-exclusion is the safe direction for the
/// reaper's cross-run guard, and a `manual` pipeline is the
/// dropped-variables dispatch shape that carries no run id anyway.
#[must_use]
pub fn pipeline_is_live(status: &str) -> bool {
    !job_is_terminal(status)
}

/// The run ids of live dispatched runs over a scanned pipeline
/// list: every LIVE pipeline's `AGENT_RUN_ID`. STRICT by design —
/// this feeds the reaper's cross-run deletion guard: a live
/// pipeline whose variables cannot be READ is an ERROR (an
/// incomplete live set must fail the enumeration closed, never skip
/// the pipeline silently), unlike the routing callers' tolerant
/// matching. A live pipeline with no `AGENT_RUN_ID` (the
/// dropped-variables dispatch shape) contributes nothing: that
/// dispatch never provisioned.
///
/// # Errors
///
/// A [`GitLabError`] naming the live pipeline whose variables could
/// not be read.
pub fn live_run_ids_from<F>(
    pipelines: &[PipelineBrief],
    mut variables: F,
) -> Result<Vec<String>, GitLabError>
where
    F: FnMut(&PipelineBrief) -> Option<BTreeMap<String, String>>,
{
    let mut out: Vec<String> = Vec::new();
    for pipeline in pipelines {
        if !pipeline_is_live(&pipeline.status) {
            continue;
        }
        let vars = variables(pipeline).ok_or_else(|| {
            GitLabError::new(
                format!("/pipelines/{}/variables", pipeline.id),
                "the variables of a live pipeline could not be read — the \
                 live-run set would be incomplete",
            )
        })?;
        if let Some(run_id) = vars.get(RUN_ID_VARIABLE)
            && !out.contains(run_id)
        {
            out.push(run_id.clone());
        }
    }
    Ok(out)
}

/// Which matched pipeline to fetch the safe-outputs artifact from:
/// the most recent one whose agent-run job SUCCEEDED (a later
/// canceled dupe must not shadow a good run — the same rule
/// `scripts/agent-status.sh` applies). `None` when no match has a
/// successful agent-run job.
#[must_use]
pub fn artifact_pipeline(matches: &[RunPipeline]) -> Option<&RunPipeline> {
    matches
        .iter()
        .find(|m| m.agent_run.as_ref().is_some_and(|j| j.status == "success"))
}

// --- the client (real HTTP; verified by live runs, not tests) ---

/// A GitLab API failure: the request path plus a specific message.
#[derive(Debug)]
pub struct GitLabError {
    /// The API path that failed.
    pub path: String,
    /// What went wrong.
    pub message: String,
}

impl GitLabError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for GitLabError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GitLab API {}: {}", self.path, self.message)
    }
}

/// An authenticated GitLab API client. Token resolution follows the
/// scripts' contract: `GITLAB_COM_TOKEN` from the environment, else
/// glab's gitlab.com config entry. The token is never printed.
pub struct GitLabClient {
    agent: ureq::Agent,
    token: String,
}

impl GitLabClient {
    /// Build a client from `GITLAB_COM_TOKEN` or the glab config.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] naming both sources when no token is found.
    pub fn from_env() -> Result<Self, GitLabError> {
        if let Ok(token) = std::env::var("GITLAB_COM_TOKEN")
            && !token.trim().is_empty()
        {
            return Ok(Self::with_token(token.trim().to_string()));
        }
        let path = glab_config_path();
        let config = std::fs::read_to_string(&path).map_err(|e| {
            GitLabError::new(
                "(token)",
                format!(
                    "no gitlab.com token: GITLAB_COM_TOKEN is unset and {} is unreadable \
                     ({e}); set GITLAB_COM_TOKEN or log in with glab",
                    path.display()
                ),
            )
        })?;
        let token = parse_glab_config_token(&config).ok_or_else(|| {
            GitLabError::new(
                "(token)",
                format!(
                    "no gitlab.com token in {} (no token under the gitlab.com entry); \
                     set GITLAB_COM_TOKEN or log in with glab",
                    path.display()
                ),
            )
        })?;
        Ok(Self::with_token(token))
    }

    /// Build a client around an explicit token (tests' seam; the
    /// token is data, never logged).
    #[must_use]
    pub fn with_token(token: String) -> Self {
        // Redirects are policy, like the bootstrap's client: a 3xx
        // to a route the caller did not ask for is a failure.
        let agent: ureq::Agent = ureq::config::Config::builder()
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_mins(2)))
            .build()
            .into();
        Self { agent, token }
    }

    /// GET one API path (relative to [`API_ROOT`]) as text. A 404 is
    /// an error like any other — the routing callers distinguish
    /// "not found" at the JSON level (empty matches), not by status.
    fn get_text(&self, path: &str) -> Result<String, GitLabError> {
        let url = format!("{API_ROOT}{path}");
        let mut response = self
            .agent
            .get(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .call()
            .map_err(|e| {
                // The token is deliberately NOT part of any error
                // message; the URL carries the path only.
                let message = match &e {
                    ureq::Error::StatusCode(code) => format!("HTTP {code}"),
                    _ => e.to_string(),
                };
                GitLabError::new(path, message)
            })?;
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|e| GitLabError::new(path, format!("reading the body failed: {e}")))?;
        Ok(body)
    }

    /// GET one API path and parse it as JSON.
    fn get_json(&self, path: &str) -> Result<serde_json::Value, GitLabError> {
        let body = self.get_text(path)?;
        serde_json::from_str(&body)
            .map_err(|e| GitLabError::new(path, format!("the response is not valid JSON: {e}")))
    }

    /// As [`Self::get_json`], against [`API_INSTANCE_ROOT`] — the
    /// cross-project reads (the poller's scan of other projects,
    /// where [`API_ROOT`]'s own-project prefix would 404).
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    fn get_json_at_instance_root(&self, path: &str) -> Result<serde_json::Value, GitLabError> {
        let url = format!("{API_INSTANCE_ROOT}{path}");
        let mut response = self
            .agent
            .get(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .call()
            .map_err(|e| GitLabError::new(path.to_owned(), ureq_err_text(&e)))?;
        let body = response.body_mut().read_to_string().map_err(|e| {
            GitLabError::new(path.to_owned(), format!("reading the body failed: {e}"))
        })?;
        serde_json::from_str(&body).map_err(|e| {
            GitLabError::new(
                path.to_owned(),
                format!("the response is not valid JSON: {e}"),
            )
        })
    }

    /// The recent api-source pipelines on `main`, newest first.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    pub fn pipelines(&self) -> Result<Vec<PipelineBrief>, GitLabError> {
        let path = format!("/pipelines?ref={REF}&per_page={PIPELINES_SCAN}&source=api");
        Ok(parse_pipelines(&self.get_json(&path)?))
    }

    /// One pipeline's variables, as a map.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    pub fn variables(&self, pipeline_id: u64) -> Result<BTreeMap<String, String>, GitLabError> {
        Ok(parse_variables(&self.get_json(&format!(
            "/pipelines/{pipeline_id}/variables"
        ))?))
    }

    /// One pipeline's jobs.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    pub fn jobs(&self, pipeline_id: u64) -> Result<Vec<JobBrief>, GitLabError> {
        Ok(parse_jobs(
            &self.get_json(&format!("/pipelines/{pipeline_id}/jobs"))?,
        ))
    }

    /// Resolve a run id to its dispatch pipelines (newest first),
    /// each with its agent-run job filled in. Read-only.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    pub fn run_pipelines(&self, run_id: &str) -> Result<Vec<RunPipeline>, GitLabError> {
        let pipelines = self.pipelines()?;
        let matches = match_run_pipelines(&pipelines, run_id, |p| self.variables(p.id).ok());
        let mut out = Vec::with_capacity(matches.len());
        for mut m in matches {
            m.agent_run = agent_run_job(&self.jobs(m.pipeline.id)?).cloned();
            out.push(m);
        }
        Ok(out)
    }

    /// The run ids of LIVE dispatched runs (the `lrd status` scan
    /// applied to liveness — the reaper's cross-run guard consumes
    /// this): the recent api-source pipelines on `main`, and the
    /// non-terminal ones' `AGENT_RUN_ID`. Read-only; variables are
    /// fetched only for the live pipelines (usually zero or a few),
    /// keeping the scan cheap. See [`live_run_ids_from`] for the
    /// strictness contract.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, or when a
    /// live pipeline's variables cannot be read (fail closed).
    pub fn live_run_ids(&self) -> Result<Vec<String>, GitLabError> {
        let pipelines = self.pipelines()?;
        live_run_ids_from(&pipelines, |p| self.variables(p.id).ok())
    }

    /// One pipeline's brief — the attach banner's pipeline line: the
    /// same single plain GET [`pipeline_status`] serves, with the web
    /// URL kept so the banner links the operator straight to the
    /// dispatch pipeline.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, or a 404 (a
    /// deleted pipeline).
    pub fn pipeline_brief(&self, pipeline_id: u64) -> Result<PipelineBrief, GitLabError> {
        let path = format!("/pipelines/{pipeline_id}");
        let value = self.get_json(&path)?;
        parse_pipeline_brief(&value).ok_or_else(|| {
            GitLabError::new(
                path,
                "the response carries no id/status/web_url".to_string(),
            )
        })
    }

    /// One pipeline's status string — the reconcile fast path's
    /// oracle: a single plain GET on
    /// `/projects/:id/pipelines/:pipeline_id`, routed by the lease's
    /// `pipeline_id`, pointedly NOT the `lrd status` scan (whose
    /// per-pipeline variables walk is a Maintainer-gated endpoint
    /// above every credential the loop holds, and whose
    /// 30-pipeline window would bound what the fast path reaches —
    /// the lease names the exact pipeline, however old). The status
    /// string is returned raw; the terminality mapping
    /// (success/failed/canceled) is the registry's pure
    /// [`crate::registry::pipeline_status_verdict`]. Note the
    /// deliberate tightening since the [`pipeline_brief`] refactor:
    /// a response carrying `status` but missing `id`/`web_url` now
    /// errors where the old status-only parse succeeded (the banner
    /// needs all three; real API responses carry them).
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, or a 404
    /// (a deleted pipeline) — the caller degrades that run to the
    /// TTL bound; the fast path is strictly an accelerator.
    pub fn pipeline_status(&self, pipeline_id: u64) -> Result<String, GitLabError> {
        Ok(self.pipeline_brief(pipeline_id)?.status)
    }

    /// The issues of a project carrying LABEL, newest first, as
    /// `(iid, author, title)` — the poller's scan. Any state:
    /// the poller's own record is the dedup, not the issue's
    /// state (a closed issue with an unrecorded launch marker is
    /// still a launch the poller owes or reports).
    ///
    /// **The bound**: the first 100 labeled issues, newest by
    /// update. The scan list is the admission boundary and a
    /// repository with more than 100 open launch-marked issues is
    /// a misconfiguration, not a workload — the poller reports
    /// what it sees and the caps bound the pass either way. The
    /// `pipelines()` precedent documents its 30-pipeline bound the
    /// same way; when a real repository hits this, add pagination
    /// (the `x-next-page` header walk) with the pass budget in
    /// mind.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure.
    pub fn labeled_issues(
        &self,
        project: &str,
        label: &str,
    ) -> Result<Vec<(u64, String, String)>, GitLabError> {
        let encoded = encode_project_path(project);
        // API_INSTANCE_ROOT, not API_ROOT: this method addresses
        // OTHER projects (the poller's scan), while API_ROOT carries
        // this repository's own project id.
        let path =
            format!("/projects/{encoded}/issues?labels={label}&per_page=100&order_by=updated_at");
        let answer = self.get_json_at_instance_root(&path)?;
        Ok(parse_issue_list(&answer))
    }

    /// One issue's title and body, `(title, description)` — the
    /// poller's task-text source for a launch (the issue IS the
    /// task; the scan already trusts the label as the marker).
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, or when the
    /// response carries no title (a shape the API does not produce).
    pub fn issue_title_body(
        &self,
        project: &str,
        iid: u64,
    ) -> Result<(String, String), GitLabError> {
        let encoded = encode_project_path(project);
        let answer =
            self.get_json_at_instance_root(&format!("/projects/{encoded}/issues/{iid}"))?;
        let title = answer
            .get("title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let description = answer
            .get("description")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if title.is_empty() {
            return Err(GitLabError::new(
                format!("/projects/{encoded}/issues/{iid}"),
                "the issue carries no title".to_string(),
            ));
        }
        Ok((title, description))
    }

    /// The project's MASKED pipeline-variable names (this
    /// repository's own, via [`API_ROOT`]) — the runner-expansion
    /// guard's inventory for the poller's launch path. Direct API
    /// callers bypass `agent-dispatch.sh`'s guard (a review of the
    /// night batch), so the poller carries its own: an issue body
    /// that `$`-references a masked variable would deliver the raw
    /// secret into the run at env-build. **One page, refuse on
    /// overflow** (the bash guard's discipline — the review's
    /// finding C): a masked variable beyond page 1 must never be
    /// silently invisible to the guard.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, or when the
    /// project carries a full page of variables (the read must be
    /// paginated before the guard can be trusted).
    pub fn masked_variable_names(&self) -> Result<Vec<String>, GitLabError> {
        let answer = self.get_json("/variables?per_page=100")?;
        let entries = answer.as_array().cloned().unwrap_or_default();
        if entries.len() >= 100 {
            return Err(GitLabError::new(
                "/variables?per_page=100",
                format!(
                    "the project carries {} pipeline variables — the guard reads one page; \
                     paginate the read before dispatching",
                    entries.len()
                ),
            ));
        }
        let mut names: Vec<String> = entries
            .iter()
            .filter(|entry| {
                entry
                    .get("masked")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            })
            .filter_map(|entry| {
                entry
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// The `AGENT_RUN_ID`s of the recent api-source pipelines on
    /// `main` (this repository's own, via [`API_ROOT`]) — the
    /// durable launch record the poller's stateless dedup reads
    /// (the workspace `poll-runs.jsonl` does not survive the job;
    /// the pipelines themselves are the state that does). The
    /// 30-pipeline bound is the dispatch script's `check_dupe`
    /// precedent — the same window, the same liveness question,
    /// answered statelessly. **Fail-closed on every read** (the
    /// reaper's `live_run_ids_from` discipline, the review's N1):
    /// a per-pipeline variables read that errors fails the WHOLE
    /// walk — a silently-swallowed read would make a duplicate
    /// invisible, the exact failure the dedup exists to prevent —
    /// and a non-array body is an error, never an empty set.
    /// Residual, stated: the window is 30 api pipelines; once 30
    /// NEWER api pipelines accumulate, an old launch falls out and
    /// a still-open, still-marked issue could re-launch (the
    /// repo-committed record home, #36, closes this).
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport or parse failure, on any
    /// per-pipeline variables read failure, or on a non-array
    /// pipelines body.
    pub fn recent_api_run_ids(&self) -> Result<Vec<String>, GitLabError> {
        let pipelines = self.get_json("/pipelines?ref=main&per_page=30&source=api")?;
        let list = pipelines
            .as_array()
            .cloned()
            .ok_or_else(|| GitLabError::new("/pipelines?ref=main", "the answer is not a list"))?;
        let mut run_ids = Vec::new();
        for pipeline in list {
            // Strict on the authority path (the final a past review's
            // MEDIUM): a row without a numeric id is an unexpected
            // SHAPE, not a skip — skipping it could hide a launch.
            let id = pipeline
                .get("id")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    GitLabError::new(
                        "/pipelines?ref=main",
                        "a pipeline row carries no numeric id".to_string(),
                    )
                })?;
            // No silent swallow, and no TOLERANT parse either (the
            // status listings' parse_variables maps a non-array
            // body to an empty map — fine for display, fail-open on
            // the launch-authority path): fetch the JSON here and
            // demand the array shape.
            let variables_json = self.get_json(&format!("/pipelines/{id}/variables"))?;
            let entries = variables_json.as_array().ok_or_else(|| {
                GitLabError::new(
                    format!("/pipelines/{id}/variables"),
                    "the answer is not a list".to_string(),
                )
            })?;
            for entry in entries {
                if let Some(run_id) = entry.get("key").and_then(serde_json::Value::as_str)
                    && run_id == "AGENT_RUN_ID"
                    && let Some(value) = entry.get("value").and_then(serde_json::Value::as_str)
                {
                    run_ids.push(value.to_string());
                }
            }
        }
        Ok(run_ids)
    }

    /// Create a dispatch pipeline in THIS repository (the hub —
    /// `API_ROOT`'s own project) with the given variables on
    /// `main`, returning `(pipeline id, web url)`. The JSON body
    /// shape is `agent-dispatch.sh`'s (never form-encoded — the
    /// silently-dropped-variables failure the script's header
    /// records).
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport failure or a non-201 answer —
    /// the caller fails the launch loudly (a credential problem
    /// must not become a silent skip).
    pub fn create_dispatch_pipeline(
        &self,
        variables: &[(String, String)],
    ) -> Result<(u64, String), GitLabError> {
        let path = "/projects/REPLACE_ME_PROJECT_ID/pipeline";
        let payload = serde_json::json!({
            "ref": "main",
            "variables": variables
                .iter()
                .map(|(key, value)| serde_json::json!({"key": key, "value": value}))
                .collect::<Vec<_>>(),
        });
        let serialized = serde_json::to_string(&payload).map_err(|e| {
            GitLabError::new(path, format!("the pipeline body did not serialize: {e}"))
        })?;
        let url = format!("{API_INSTANCE_ROOT}{path}");
        let mut response = self
            .agent
            .post(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .header("Content-Type", "application/json")
            .send(serialized.as_str())
            .map_err(|e| GitLabError::new(path, ureq_err_text(&e)))?;
        let status = response.status().as_u16();
        let body: serde_json::Value = response
            .body_mut()
            .read_to_string()
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(serde_json::Value::Null);
        if status != 201 {
            return Err(GitLabError::new(
                path,
                format!(
                    "pipeline creation answered HTTP {status}: {}",
                    body.get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("(no message)")
                ),
            ));
        }
        let id = body
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| GitLabError::new(path, "no pipeline id in the answer".to_string()))?;
        let web_url = body
            .get("web_url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok((id, web_url))
    }

    /// Post one note to a project's issue (or work item): the
    /// reconcile report's per-run sweep notes and the drift note,
    /// best-effort by contract. The issues endpoint is tried first
    /// and the work-items endpoint on a 404 from it — the teardown
    /// note's a past run's lesson: dispatch targets are work items,
    /// and a numeric work-item id 404s on the issues path. Success
    /// is 200/201 from either endpoint.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport failure, or when both
    /// endpoints answered anything but 200/201 — the caller records
    /// a loud failure that never blocks the cleanup.
    pub fn post_issue_note(&self, project: &str, iid: u64, body: &str) -> Result<(), GitLabError> {
        let encoded = encode_project_path(project);
        let payload = serde_json::json!({ "body": body });
        let mut last: Option<GitLabError> = None;
        for endpoint in ["issues", "work_items"] {
            let path = format!("/projects/{encoded}/{endpoint}/{iid}/notes");
            match self.post_json_status(&path, &payload) {
                Ok(200 | 201) => return Ok(()),
                Ok(404) if endpoint == "issues" => {}
                Ok(status) => {
                    last = Some(GitLabError::new(
                        path,
                        format!("the {endpoint} endpoint answered HTTP {status}"),
                    ));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            GitLabError::new(
                format!("/projects/{encoded}/issues/{iid}/notes"),
                "the note was not posted".to_string(),
            )
        }))
    }

    /// POST one JSON body to an instance-rooted API path, returning
    /// the HTTP status as data (the caller decides what counts as
    /// success — a note's 404 fallback needs the code, not an
    /// error-text match). Transport failures are errors. The body
    /// is serialized here and sent with an explicit content type:
    /// ureq's `json` feature is deliberately not enabled (the
    /// workspace's minimal-feature posture), and `serde_json` is
    /// already a dependency.
    fn post_json_status(&self, path: &str, body: &serde_json::Value) -> Result<u16, GitLabError> {
        let url = format!("{API_INSTANCE_ROOT}{path}");
        let serialized = serde_json::to_string(body)
            .map_err(|e| GitLabError::new(path, format!("the note body did not serialize: {e}")))?;
        let request = self
            .agent
            .post(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .header("Content-Type", "application/json")
            .send(serialized.as_str());
        match request {
            Ok(response) => Ok(response.status().as_u16()),
            // 4xx/5xx are errors by the agent's config; the code is
            // the data this helper exists to surface.
            Err(ureq::Error::StatusCode(code)) => Ok(code),
            Err(e) => Err(GitLabError::new(path, e.to_string())),
        }
    }

    /// Build a client for the notes READ (the steering relay's
    /// poll): [`Self::from_env`]'s ladder with one rung added —
    /// `SAFE_OUTPUTS_TOKEN` between `GITLAB_COM_TOKEN` and glab's
    /// config ([`notes_token_from_values`] is the pure ladder; the
    /// why is documented there). The credential is the same
    /// Reporter-grade notes class the reconcile sweep's note step
    /// holds; a notes LIST is a read at or below that grade.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] naming the sources when no token resolves —
    /// the caller treats this as a disabled relay, never a failed
    /// run (steering is additive).
    pub fn notes_from_env() -> Result<Self, GitLabError> {
        if let Some(token) = notes_token_from_values(
            std::env::var("GITLAB_COM_TOKEN").ok().as_deref(),
            std::env::var("SAFE_OUTPUTS_TOKEN").ok().as_deref(),
        ) {
            return Ok(Self::with_token(token));
        }
        // The ladder's last rung is from_env's own: glab's config
        // (reached only when the env rungs were empty, which is
        // exactly when from_env falls through too).
        Self::from_env()
    }

    /// GET one instance-rooted API path, answering either the parsed
    /// JSON document or the HTTP status as data — the GET-side twin
    /// of [`Self::post_json_status`]: the notes read's 404 fallback
    /// needs the code, not an error-text match. Transport failures
    /// are errors; a 2xx whose body is not JSON is an error (a
    /// malformed answer, never a guess).
    fn get_json_or_status(
        &self,
        path: &str,
    ) -> Result<Result<serde_json::Value, u16>, GitLabError> {
        let url = format!("{API_INSTANCE_ROOT}{path}");
        let request = self
            .agent
            .get(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .call();
        let mut response = match request {
            Ok(response) => response,
            Err(ureq::Error::StatusCode(code)) => return Ok(Err(code)),
            Err(e) => return Err(GitLabError::new(path, ureq_err_text(&e))),
        };
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|e| GitLabError::new(path, format!("reading the body failed: {e}")))?;
        let page = serde_json::from_str(&body)
            .map_err(|e| GitLabError::new(path, format!("the response is not valid JSON: {e}")))?;
        Ok(Ok(page))
    }

    /// List one issue's (or work item's) notes, newest first — the
    /// steering relay's poll read. ONE page (`per_page=100`,
    /// `sort=desc&order_by=created_at`), no pagination: the relay's
    /// per-run bound is 10 delivered notes, so a poll only ever
    /// needs the newest page, and a run whose issue carries more
    /// than 100 notes misses older ones — an honest residual stated
    /// here rather than hidden by a silent walk. The issues endpoint
    /// is tried first and the work-items endpoint on a 404 from it —
    /// the note POST's a past run's lesson (dispatch targets are work
    /// items, and a numeric work-item id 404s on the issues path);
    /// the READ rides the same routing.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport failure, or when both
    /// endpoints answered anything but 200 — the relay counts
    /// failures and quiets after its budget
    /// ([`crate::acp_session::STEER_MAX_FAILURES`]), never failing
    /// the session over a read.
    pub fn issue_notes(&self, project: &str, iid: u64) -> Result<Vec<IssueNote>, GitLabError> {
        let encoded = encode_project_path(project);
        let query = "?per_page=100&sort=desc&order_by=created_at";
        let mut last: Option<GitLabError> = None;
        for endpoint in ["issues", "work_items"] {
            let path = format!("/projects/{encoded}/{endpoint}/{iid}/notes{query}");
            match self.get_json_or_status(&path) {
                Ok(Ok(page)) => return Ok(parse_issue_notes(&page)),
                // The issues path 404s for a work-item iid: the
                // fallback, like the note POST's.
                Ok(Err(404)) if endpoint == "issues" => {}
                Ok(Err(status)) => {
                    // Keep the FIRST failure when both endpoints fail:
                    // the issues arm is the honest story (the
                    // work_items arm is the fallback's own error).
                    if last.is_none() {
                        last = Some(GitLabError::new(
                            path,
                            format!("the {endpoint} endpoint answered HTTP {status}"),
                        ));
                    }
                }
                Err(e) => {
                    if last.is_none() {
                        last = Some(e);
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            GitLabError::new(
                format!("/projects/{encoded}/issues/{iid}/notes"),
                "the notes were not read".to_string(),
            )
        }))
    }

    /// Fetch one job artifact's content (the raw file endpoint).
    /// The content is whatever the job wrote — guest-controlled in
    /// the safe-outputs case, so the CALLER validates it.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport failure (including a missing
    /// artifact, which is an HTTP error).
    pub fn artifact(&self, job_id: u64, filename: &str) -> Result<String, GitLabError> {
        self.get_text(&format!("/jobs/{job_id}/artifacts/{filename}"))
    }

    /// Read one job's trace from a byte offset: `GET
    /// /jobs/:job_id/trace` with `Range: bytes=<offset>-`. A READ:
    /// the credential is the notes-credential shape (`from_env`),
    /// whose read scope covers pipelines, jobs, and trace reads —
    /// job logs are Guest/Reporter-class, below the
    /// Maintainer-gated variables endpoint the `lrd status` scan
    /// needs. The endpoint's documented contract TODAY is
    /// 200-with-the-full-body and 404-while-no-trace (the `Range`
    /// header is unimplemented upstream — open feature request
    /// gitlab-org/gitlab#216738), so the live API answers
    /// [`TraceRead::Full`] on every poll and the follow slices past
    /// its own offset at a known cost: each poll re-downloads the
    /// whole trace (O(trace-size) per poll over a long session; the
    /// feature request is the fix). 404 (no trace yet) and 416
    /// (offset past the end, once Range exists) are answers, not
    /// errors — the poll loop treats them as quiet. The response's
    /// own range headers are not consulted: within one job id the
    /// trace is append-only, so offset plus the served length is
    /// the exact next offset.
    ///
    /// # Errors
    ///
    /// A [`GitLabError`] on transport failure or any status other
    /// than 200/206/404/416.
    pub fn job_trace(&self, job_id: u64, offset: u64) -> Result<TraceRead, GitLabError> {
        let path = format!("/jobs/{job_id}/trace");
        let url = format!("{API_ROOT}{path}");
        let request = self
            .agent
            .get(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .header("Range", format!("bytes={offset}-"))
            .call();
        let mut response = match request {
            Ok(response) => response,
            Err(ureq::Error::StatusCode(404)) => return Ok(TraceRead::NotYet),
            Err(ureq::Error::StatusCode(416)) => return Ok(TraceRead::PastEnd),
            Err(e) => {
                // The token is deliberately NOT part of the message.
                let message = match &e {
                    ureq::Error::StatusCode(code) => format!("HTTP {code}"),
                    _ => e.to_string(),
                };
                return Err(GitLabError::new(path, message));
            }
        };
        let body = response
            .body_mut()
            .read_to_vec()
            .map_err(|e| GitLabError::new(path, format!("reading the body failed: {e}")))?;
        if response.status().as_u16() == 200 {
            Ok(TraceRead::Full { body })
        } else {
            let next = offset.saturating_add(u64::try_from(body.len()).unwrap_or(u64::MAX));
            Ok(TraceRead::Increment { body, next })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests may unwrap fixtures"
    )]

    use super::*;

    #[test]
    fn issue_lists_parse_to_scan_triples() {
        let page = serde_json::json!([
            {"iid": 8, "author": {"username": "alice"}, "title": "Digest the items"},
            {"iid": 9, "author": {"username": "bob"}, "title": "Summarize the board"},
            // Malformed entries skip, never guess.
            {"iid": 10, "title": "no author"},
            {"title": "no iid"},
            "junk",
        ]);
        assert_eq!(
            parse_issue_list(&page),
            vec![
                (8, "alice".to_owned(), "Digest the items".to_owned()),
                (9, "bob".to_owned(), "Summarize the board".to_owned()),
            ]
        );
        assert_eq!(parse_issue_list(&serde_json::json!({})), Vec::new());
    }

    fn pipelines_json() -> serde_json::Value {
        serde_json::json!([
            {"id": 95_000_003, "status": "canceled", "web_url": "https://gitlab.com/p/3"},
            {"id": 95_000_002, "status": "success", "web_url": "https://gitlab.com/p/2"},
            {"id": 95_000_001, "status": "running", "web_url": "https://gitlab.com/p/1"},
            // Missing fields: skipped, not fatal.
            {"id": 42, "status": "success"},
            "junk",
        ])
    }

    fn variables_for(pipeline_id: u64) -> Option<BTreeMap<String, String>> {
        match pipeline_id {
            95_000_003 => Some(
                [("AGENT_RUN_ID", "task-a"), ("AGENT_TASK", "review")]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into_iter()
                    .collect(),
            ),
            95_000_002 => Some(
                [
                    ("AGENT_RUN_ID", "task-a"),
                    ("AGENT_TASK", "review"),
                    ("LRD_PROVISION", "true"),
                ]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into_iter()
                .collect(),
            ),
            95_000_001 => Some(
                [("AGENT_RUN_ID", "other-run")]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into_iter()
                    .collect(),
            ),
            // A dispatch whose variables were silently dropped: no
            // variables at all (the broken-dispatch shape).
            95_000_099 => Some(BTreeMap::new()),
            _ => None,
        }
    }

    #[test]
    fn parse_pipelines_takes_the_briefs_in_order() {
        let briefs = parse_pipelines(&pipelines_json());
        assert_eq!(
            briefs.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![95_000_003, 95_000_002, 95_000_001]
        );
        assert_eq!(briefs[0].status, "canceled");
        assert!(
            parse_pipelines(&serde_json::json!({})).is_empty(),
            "a non-array page parses to no pipelines"
        );
    }

    #[test]
    fn match_run_pipelines_finds_newest_first_and_skips_others() {
        let briefs = parse_pipelines(&pipelines_json());
        let matches = match_run_pipelines(&briefs, "task-a", |p| variables_for(p.id));
        assert_eq!(
            matches.iter().map(|m| m.pipeline.id).collect::<Vec<_>>(),
            // API order is newest first and is preserved.
            vec![95_000_003, 95_000_002]
        );
        // No match for an unknown run id.
        assert!(
            match_run_pipelines(&briefs, "no-such-run", |p| variables_for(p.id)).is_empty(),
            "an unmatched run id selects nothing"
        );
        // A pipeline whose variables cannot be read never matches
        // (fail-closed, not fail-open).
        let none_matched = match_run_pipelines(&briefs, "task-a", |p| {
            (p.id != 95_000_099).then(|| variables_for(95_000_099).unwrap())
        });
        assert!(none_matched.is_empty(), "the selector matched nothing");
    }

    #[test]
    fn artifact_pipeline_prefers_the_newest_successful_agent_run() {
        let briefs = parse_pipelines(&pipelines_json());
        let mut matches = match_run_pipelines(&briefs, "task-a", |p| variables_for(p.id));
        // The newest match is a canceled dupe with a canceled
        // agent-run; the older one succeeded — the artifact must
        // come from the SUCCEEDED one.
        matches[0].agent_run = Some(JobBrief {
            id: 111,
            name: AGENT_RUN_JOB.to_string(),
            status: "canceled".to_string(),
        });
        matches[1].agent_run = Some(JobBrief {
            id: 222,
            name: AGENT_RUN_JOB.to_string(),
            status: "success".to_string(),
        });
        let pick = artifact_pipeline(&matches).unwrap();
        assert_eq!(pick.pipeline.id, 95_000_002);
        assert_eq!(pick.agent_run.as_ref().unwrap().id, 222);
        // No successful agent-run anywhere: no artifact source.
        matches[1].agent_run = Some(JobBrief {
            id: 222,
            name: AGENT_RUN_JOB.to_string(),
            status: "running".to_string(),
        });
        assert!(artifact_pipeline(&matches).is_none());
        // The silent-drop shape (an agent-run left manual) is not a
        // success either.
        matches[1].agent_run = Some(JobBrief {
            id: 222,
            name: AGENT_RUN_JOB.to_string(),
            status: "manual".to_string(),
        });
        assert!(artifact_pipeline(&matches).is_none());
    }

    #[test]
    fn parse_variables_and_jobs() {
        let vars = parse_variables(&serde_json::json!([
            {"key": "AGENT_RUN_ID", "value": "task-a"},
            {"key": "broken"},
            {"value": "no key"},
            {"key": "LRD_PROVISION", "value": "true"},
        ]));
        assert_eq!(vars.len(), 2);
        assert_eq!(vars.get("AGENT_RUN_ID").map(String::as_str), Some("task-a"));

        let jobs = parse_jobs(&serde_json::json!([
            {"id": 1, "name": "agent-run", "status": "success"},
            {"id": 2, "name": "image-build", "status": "success"},
        ]));
        assert_eq!(agent_run_job(&jobs).unwrap().id, 1);
        assert!(agent_run_job(&[]).is_none());
        assert!(job_is_terminal("success"));
        assert!(!job_is_terminal("manual"));
    }

    #[test]
    fn pipeline_liveness_follows_the_job_terminal_set() {
        for status in ["success", "failed", "canceled", "skipped"] {
            assert!(!pipeline_is_live(status), "{status}");
        }
        // Everything else is live — over-exclusion is the safe
        // direction for the reaper's cross-run guard.
        for status in [
            "running",
            "pending",
            "created",
            "waiting_for_resource",
            "preparing",
            "scheduled",
            "manual",
        ] {
            assert!(pipeline_is_live(status), "{status}");
        }
    }

    #[test]
    fn live_run_ids_takes_live_pipelines_only_and_fails_closed() {
        let briefs = parse_pipelines(&pipelines_json());
        // 95_000_003 canceled, 95_000_002 success, 95_000_001
        // running — only the running one contributes.
        let ids = live_run_ids_from(&briefs, |p| variables_for(p.id)).unwrap();
        assert_eq!(ids, vec!["other-run".to_string()]);

        // A live pipeline with an unreadable variables set is an
        // ERROR (fail closed), never a silent skip: an incomplete
        // live set is exactly what the reaper must not sweep on.
        let e =
            live_run_ids_from(&briefs, |p| (p.id != 95_000_001).then(BTreeMap::new)).unwrap_err();
        assert!(e.message.contains("incomplete"), "{}", e.message);

        // A live pipeline with NO variables at all (the
        // dropped-variables dispatch shape) contributes nothing —
        // that dispatch never provisioned.
        let ids = live_run_ids_from(&briefs, |p| {
            (p.id != 95_000_099).then(|| variables_for(95_000_099).unwrap())
        })
        .unwrap();
        assert!(ids.is_empty(), "nothing matched");

        // Terminal pipelines' variables are never even fetched (the
        // lookup is not called for them).
        let mut fetched = Vec::new();
        live_run_ids_from(&briefs, |p| {
            fetched.push(p.id);
            variables_for(p.id)
        })
        .unwrap();
        assert_eq!(fetched, vec![95_000_001]);

        // A live pipeline whose AGENT_RUN_ID repeats across
        // pipelines is deduplicated.
        let briefs = vec![
            PipelineBrief {
                id: 1,
                status: "running".to_string(),
                web_url: "u1".to_string(),
            },
            PipelineBrief {
                id: 2,
                status: "pending".to_string(),
                web_url: "u2".to_string(),
            },
        ];
        let ids = live_run_ids_from(&briefs, |_| {
            Some(BTreeMap::from([(
                "AGENT_RUN_ID".to_string(),
                "dup-run".to_string(),
            )]))
        })
        .unwrap();
        assert_eq!(ids, vec!["dup-run".to_string()]);
    }

    #[test]
    fn parse_glab_config_token_follows_the_scripts_parse() {
        let config = "\
hosts:
    gitlab.example.com:
        token: other-token
    gitlab.com:
        token: com-token
        api_protocol: https
";
        assert_eq!(
            parse_glab_config_token(config).as_deref(),
            Some("com-token")
        );
        // No gitlab.com entry: no token.
        assert_eq!(
            parse_glab_config_token("hosts:\n  other:\n    token: x\n"),
            None
        );
        // gitlab.com entry with no token under it.
        assert_eq!(
            parse_glab_config_token("hosts:\n  gitlab.com:\n    api_protocol: https\n"),
            None
        );
        // Whitespace-tolerant.
        assert_eq!(
            parse_glab_config_token("gitlab.com:\n  token:   spaced  \n").as_deref(),
            Some("spaced")
        );
    }

    #[test]
    fn pipeline_status_takes_the_status_field_only() {
        // The fast path's oracle half: the single-pipeline GET's
        // status string, nothing else (the verdict mapping is the
        // registry's pure function, pinned in tests/registry.rs).
        assert_eq!(
            parse_pipeline_status(&serde_json::json!({"id": 1, "status": "canceled"})).as_deref(),
            Some("canceled")
        );
        assert_eq!(
            parse_pipeline_status(&serde_json::json!({"id": 1, "status": "running"})).as_deref(),
            Some("running")
        );
        // No status field, or not an object: no guess.
        assert_eq!(parse_pipeline_status(&serde_json::json!({"id": 1})), None);
        assert_eq!(parse_pipeline_status(&serde_json::json!("canceled")), None);
    }

    #[test]
    fn pipeline_brief_takes_all_three_fields_and_constructs_urls() {
        // The attach banner's pipeline line: the brief needs all of
        // id/status/web_url, and the human URL form is the
        // project/-/pipelines/<id> shape GitLab itself serves.
        let brief = parse_pipeline_brief(&serde_json::json!({
            "id": 3_106_349_240u64, "status": "running",
            "web_url": "https://gitlab.com/g/p/-/pipelines/3106349240"
        }))
        .unwrap();
        assert_eq!(brief.id, 3_106_349_240);
        assert_eq!(brief.status, "running");
        assert_eq!(
            brief.web_url,
            "https://gitlab.com/g/p/-/pipelines/3106349240"
        );
        // Missing any field: no brief, never a guess.
        assert_eq!(
            parse_pipeline_brief(&serde_json::json!({"id": 1, "status": "running"})),
            None
        );
        // The constructed fallback URL (used when the GET failed and
        // no authoritative web_url exists).
        assert_eq!(
            pipeline_web_url(PROJECT_WEB_URL, 42),
            format!("{PROJECT_WEB_URL}/-/pipelines/42")
        );
    }

    #[test]
    fn project_paths_encode_the_way_the_scripts_do() {
        // The teardown note's sed form, as data: a full project path
        // becomes one percent-encoded path segment.
        assert_eq!(
            encode_project_path("REPLACE_ME_GROUP/forge-agent-infra"),
            "REPLACE_ME_GROUP%2Fforge-agent-infra"
        );
        assert_eq!(encode_project_path("group/proj"), "group%2Fproj");
        assert_eq!(encode_project_path("flat"), "flat");
    }

    // --- The notes read (the steering relay's poll's pure half)

    #[test]
    fn the_notes_token_ladder_takes_env_then_the_pipeline_variable() {
        // GITLAB_COM_TOKEN beats SAFE_OUTPUTS_TOKEN; blank values are
        // not tokens; both empty falls through to glab (None here —
        // the caller resolves that rung).
        assert_eq!(
            notes_token_from_values(Some(" a "), None).as_deref(),
            Some("a")
        );
        assert_eq!(
            notes_token_from_values(Some("   "), Some(" pip-1 ")).as_deref(),
            Some("pip-1")
        );
        assert_eq!(
            notes_token_from_values(None, Some("pip-2")).as_deref(),
            Some("pip-2")
        );
        assert_eq!(notes_token_from_values(Some(""), Some("")), None);
        assert_eq!(notes_token_from_values(None, Some(" \t ")), None);
        assert_eq!(notes_token_from_values(None, None), None);
    }

    #[test]
    fn issue_notes_parse_dates_dedupe_keys_and_the_system_flag() {
        // The endpoint's shape: fractional-second ISO 8601, an
        // author object, and system flags on GitLab's own notes.
        let page = serde_json::json!([
            {"id": 4, "body": "left fork", "author": {"username": "alice"},
             "created_at": "2026-12-10T12:34:56.789Z", "system": false},
            {"id": 3, "body": "alice mentioned in x", "author": {"username": "alice"},
             "created_at": "2026-12-10T12:34:50.100Z", "system": true},
            {"id": 5, "body": "no system flag means not a system note",
             "author": {"username": "bob"}, "created_at": "2026-12-10T12:34:57Z"},
            // Malformed entries skip, never guess: no id, no body,
            // no author username, an undateable created_at, junk.
            {"body": "no id", "author": {"username": "a"},
             "created_at": "2026-12-10T12:34:56.789Z"},
            {"id": 6, "author": {"username": "a"}, "created_at": "2026-12-10T12:34:56.789Z"},
            {"id": 7, "body": "no author", "created_at": "2026-12-10T12:34:56.789Z"},
            {"id": 8, "body": "no date", "author": {"username": "a"}, "created_at": "yesterday"},
            "junk",
        ]);
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(
            parse_issue_notes(&page),
            vec![
                IssueNote {
                    id: 4,
                    body: "left fork".to_owned(),
                    author: "alice".to_owned(),
                    created_at: at(1_796_906_096),
                    system: false,
                },
                IssueNote {
                    id: 3,
                    body: "alice mentioned in x".to_owned(),
                    author: "alice".to_owned(),
                    created_at: at(1_796_906_090),
                    system: true,
                },
                IssueNote {
                    id: 5,
                    body: "no system flag means not a system note".to_owned(),
                    author: "bob".to_owned(),
                    created_at: at(1_796_906_097),
                    system: false,
                },
            ]
        );
        assert_eq!(parse_issue_notes(&serde_json::json!({})), Vec::new());
    }

    #[test]
    fn issue_note_dates_parse_through_the_acp_parser_exactly() {
        // The reuse is not approximate: GitLab's fractional-second
        // timestamp parses to the same second the CI-variable
        // parser gives the second-precision form of (the anchor
        // 2026-12-03T09:00:00Z = 1796288400, shared with the
        // acp_session tests' own fixture).
        const ANCHOR_2026_12_03: u64 = 1_796_288_400;
        let page = serde_json::json!([
            {"id": 1, "body": "b", "author": {"username": "u"},
             "created_at": "2026-12-03T09:00:00.123Z", "system": false},
        ]);
        assert_eq!(
            parse_issue_notes(&page)[0].created_at,
            SystemTime::UNIX_EPOCH + Duration::from_secs(ANCHOR_2026_12_03)
        );
    }
}
