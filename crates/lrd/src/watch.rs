//! The attach watch modes: `--trace` and `--serial` (the attach
//! design, docs/research/attach.md §5, slice 2). The SSH seat is
//! the muscle-memory ask and stays the default; these are the two
//! READ-ONLY streams an operator watches before (or instead of)
//! sitting down — the debug loop needs to SEE the run before
//! anything else, which is why the watch leg is slice 2 and
//! steering comes later.
//!
//! - `--trace` follows the runner-lane dispatch pipeline's DISPATCH
//!   JOB TRACE through the GitLab API: the job-trace endpoint read with
//!   a Range offset, the increments printed as they arrive. This is
//!   the SAME rendered stream the session driver tee's to its job
//!   log ("the job trace IS the session log") — attach adds no
//!   renderer, it reads the one that exists. It works from any seat
//!   with the API token (no gcloud, no IAP — a pure-API coordinator
//!   can watch even though it cannot attach a shell), and it
//!   survives the session ending (the trace persists). Latency and
//!   cost, stated honestly: the poll cadence plus GitLab's own
//!   trace lag — near-live, not instant — and, because the
//!   endpoint's `Range` handling is unimplemented upstream (open
//!   feature request gitlab-org/gitlab#216738, it serves 200 with
//!   the full body on every poll today), each poll re-downloads
//!   the whole trace (O(trace-size) per poll; the request is the
//!   fix).
//! - `--serial` follows an instance's serial console: the teardown's
//!   one-shot `gcloud compute instances get-serial-port-output`
//!   capture, as a poll loop under the OPERATOR's own gcloud
//!   credentials (a plain API read — no IAP rights needed). Both
//!   consoles are offered: the dev VM by default, the appliance
//!   with `--appliance` (the boot-failure class — the dev-init
//!   proxy wait, the appliance's dnf — lives in exactly these
//!   streams). The GCE buffer is bounded (~1 MiB per port) and
//!   evicts silently server-side; the follow names the lost range
//!   when the server signals eviction (an adjusted `start`).
//!
//! # Trust shape
//!
//! Both modes only READ. Nothing here writes to any forge, opens no
//! inbound port, runs no listener, and touches no SSH argv — the
//! transport invariants of the seat are untouched because the seat
//! is not taken. The trace's credential is the notes-credential
//! shape (`GitLabClient::from_env`: `GITLAB_COM_TOKEN` or glab's
//! gitlab.com config entry) whose read scope covers pipelines, jobs
//! and traces; the serial read rides the ambient gcloud credential
//! (operator ADC on a laptop).
//!
//! # End conditions and Ctrl-C
//!
//! `--trace` stops cleanly at the JOB's end (a terminal job status
//! — success, failed, canceled, skipped — with one final read to
//! catch the tail) rather than polling forever, and both modes stop
//! after a bounded run of consecutive failed reads (the
//! transport-shaped-retry discipline: a blip is ridden out, a gone
//! target is refused cleanly, never a hang). The operator otherwise
//! stops either mode with Ctrl-C: the default SIGINT disposition —
//! nothing is held (no tunnel, no lease, no marks), so there is
//! nothing to clean up; the same discipline as `tail -f(1)`. Ctrl-C
//! itself is the OS's disposition, not a code path, and is therefore
//! not unit-tested — the terminal-status and failure-budget ends
//! are.
//!
//! # Testing contract
//!
//! The loops are driven through the [`TraceForge`] trait (the
//! reconcile pass's fake-forge pattern) and a PATH-injected fake
//! `gcloud` (the iap-ssh pattern): real loop code, fake endpoints,
//! offline. The runners that build the real client and the default
//! cadence are thin and verified by real runs, like every
//! subprocess/HTTP surface in `lrd`.

use std::io::Write;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use crate::gitlab::{JobBrief, PipelineBrief, RunPipeline, TraceRead};
use crate::reconcile::ForgeError;
use crate::worker::{self, WorkerError};

/// The trace follow's poll cadence (the design's 5–15 s window, at
/// the fast end: this is a debug-watch tool; the honest residual is
/// the cadence plus GitLab's own trace lag).
pub const TRACE_POLL_SECS: u64 = 5;
/// The serial follow's poll cadence (the same window; the console
/// is as live as the serial buffer and this poll are).
pub const SERIAL_POLL_SECS: u64 = 5;
/// How many consecutive failed reads end a watch (the bounded
/// transport-shaped-retry discipline from the design's §2.1: a blip
/// is ridden out; a target that stays unreadable — the VM torn
/// down, the forge unreachable — is refused cleanly, never hung on).
pub const MAX_CONSECUTIVE_FAILURES: u32 = 3;

// --- the forge surface (the reconcile Forge pattern) ---

/// The GitLab surface the trace follow drives, as one trait because
/// one credential backs all of it — the notes credential
/// (`GITLAB_COM_TOKEN`, glab's config) whose read scope covers
/// pipelines, jobs, and traces. The real implementation
/// ([`GitLabTraceForge`]) wraps [`crate::gitlab::GitLabClient`];
/// the tests provide fakes so the follow's increment rendering and
/// end conditions are pinned without the API. The serial mode uses
/// it only for the banner's pipeline line (and tolerates its
/// absence — the console read needs no GitLab credential).
pub trait TraceForge {
    /// One pipeline's brief (status, web URL) — the banner's
    /// pipeline line and the wait-for-job loop's terminality check.
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the GET could not complete.
    fn pipeline_brief(&mut self, pipeline_id: u64) -> Result<PipelineBrief, ForgeError>;

    /// A run id's dispatch pipelines, newest first (the no-lease
    /// fallback resolution — the `lrd status` scan).
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the walk could not complete.
    fn run_pipelines(&mut self, run_id: &str) -> Result<Vec<RunPipeline>, ForgeError>;

    /// One pipeline's jobs.
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the GET could not complete.
    fn jobs(&mut self, pipeline_id: u64) -> Result<Vec<JobBrief>, ForgeError>;

    /// One job's trace from `offset`.
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the read could not complete.
    fn job_trace(&mut self, job_id: u64, offset: u64) -> Result<TraceRead, ForgeError>;
}

/// The real [`TraceForge`] over [`crate::gitlab::GitLabClient`].
pub struct GitLabTraceForge {
    client: crate::gitlab::GitLabClient,
}

impl GitLabTraceForge {
    /// Wrap a client.
    #[must_use]
    pub fn new(client: crate::gitlab::GitLabClient) -> Self {
        Self { client }
    }
}

impl TraceForge for GitLabTraceForge {
    fn pipeline_brief(&mut self, pipeline_id: u64) -> Result<PipelineBrief, ForgeError> {
        self.client
            .pipeline_brief(pipeline_id)
            .map_err(|e| ForgeError::new("pipeline status", e.to_string()))
    }

    fn run_pipelines(&mut self, run_id: &str) -> Result<Vec<RunPipeline>, ForgeError> {
        self.client
            .run_pipelines(run_id)
            .map_err(|e| ForgeError::new("run pipelines", e.to_string()))
    }

    fn jobs(&mut self, pipeline_id: u64) -> Result<Vec<JobBrief>, ForgeError> {
        self.client
            .jobs(pipeline_id)
            .map_err(|e| ForgeError::new("jobs", e.to_string()))
    }

    fn job_trace(&mut self, job_id: u64, offset: u64) -> Result<TraceRead, ForgeError> {
        self.client
            .job_trace(job_id, offset)
            .map_err(|e| ForgeError::new("job trace", e.to_string()))
    }
}

// --- the trace follow: pure data ---

/// What one trace read means for the output, as pure data (the
/// increment rendering the design's slice-2 tests pin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceStep {
    /// Print these bytes; the trace offset advances to `offset`.
    Print {
        /// The bytes to append to the output.
        bytes: Vec<u8>,
        /// The new trace offset.
        offset: u64,
    },
    /// Nothing new; hold the offset.
    Quiet,
}

/// Apply one trace read to the current offset (pure): an increment
/// prints itself and advances; a full body is sliced past the
/// offset (the server ignored the range); a full body NOT longer
/// than the offset is quiet — the trace is append-only within one
/// job id, so a shorter body means the server rebuilt it smaller
/// (chunk churn), and the honest move is to hold the offset and
/// print nothing rather than rewind the terminal with a re-print.
/// 404 (not started) and 416 (past the end) are quiet.
#[must_use]
pub fn apply_trace_read(read: TraceRead, offset: u64) -> TraceStep {
    match read {
        TraceRead::Increment { body, next } => TraceStep::Print {
            bytes: body,
            offset: next,
        },
        TraceRead::Full { body } => {
            let len = u64::try_from(body.len()).unwrap_or(u64::MAX);
            if len > offset {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                TraceStep::Print {
                    bytes: body[start.min(body.len())..].to_vec(),
                    offset: len,
                }
            } else {
                TraceStep::Quiet
            }
        }
        TraceRead::NotYet | TraceRead::PastEnd => TraceStep::Quiet,
    }
}

/// The pipeline's `dispatch` job: the FIRST one bearing the name
/// — the jobs list comes newest-first (the API's order), so the
/// first name-bearer is the newest, the one actually running.
/// Retried attempts are excluded from the default list, and a
/// retry that does surface lands its new job first (a retry after
/// a follow started still ends that follow at the old job's
/// terminal status; the operator re-runs the follow to pick up the
/// new one).
#[must_use]
pub fn pick_dispatch_job(jobs: &[JobBrief]) -> Option<&JobBrief> {
    jobs.iter().find(|j| j.name == crate::gitlab::DISPATCH_JOB)
}

/// Why a trace follow ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEnd {
    /// The job's terminal status (the clean end: the job finished).
    pub status: String,
}

// --- the trace follow: the loop (real code, fake-forge driven) ---

/// Count one failed await-phase read against the blip-riding budget:
/// `None` to ride it out, the aborting error once the budget is
/// spent — the follow phase's discipline (a single 429 between
/// polls must not abort a wait that would succeed on the next
/// one).
fn await_read_failure(failures: &mut u32, what: &str, e: &ForgeError) -> Option<WorkerError> {
    *failures += 1;
    (*failures >= MAX_CONSECUTIVE_FAILURES).then(|| {
        WorkerError::new(
            "attach --trace",
            format!(
                "the {what} read failed {} polls in a row (last: {e}) — stopping the \
                 wait; re-run to retry",
                *failures
            ),
        )
    })
}

/// Wait for the pipeline to create its `dispatch` job. A
/// just-dispatched pipeline queues the job behind anything in
/// flight on the runner, and the operator attaching `--trace` right
/// after dispatch wants to watch from the start — so an absent
/// job is waited for, bounded by the pipeline's own life: a broken
/// dispatch (dropped variables, a failed dispatch job) ends the
/// pipeline, and that ends this wait with the refusal naming what
/// happened. Failed reads ride the
/// same blip budget the follow uses ([`MAX_CONSECUTIVE_FAILURES`]).
///
/// # Errors
///
/// A [`WorkerError`] when the reads keep failing (the budget), the
/// pipeline ended without ever creating the job, or the pipeline is
/// stuck `manual` (a wait that would never end on its own).
pub fn await_dispatch_job(
    forge: &mut dyn TraceForge,
    pipeline_id: u64,
    poll: Duration,
    out: &mut dyn Write,
) -> Result<JobBrief, WorkerError> {
    let mut said_waiting = false;
    let mut failures = 0u32;
    loop {
        let jobs = match forge.jobs(pipeline_id) {
            Ok(jobs) => {
                failures = 0;
                jobs
            }
            Err(e) => {
                if let Some(err) = await_read_failure(&mut failures, "job-list", &e) {
                    return Err(err);
                }
                std::thread::sleep(poll);
                continue;
            }
        };
        if let Some(job) = pick_dispatch_job(&jobs) {
            return Ok(job.clone());
        }
        let brief = match forge.pipeline_brief(pipeline_id) {
            Ok(brief) => {
                failures = 0;
                brief
            }
            Err(e) => {
                if let Some(err) = await_read_failure(&mut failures, "pipeline-status", &e) {
                    return Err(err);
                }
                std::thread::sleep(poll);
                continue;
            }
        };
        // A pipeline left `manual` never ends on its own. In
        // practice unreachable — a manual dispatch carries no
        // AGENT_RUN_ID to match, and a leased pipeline ran — but the
        // wait must never be the thing that hangs.
        if brief.status == "manual" {
            return Err(WorkerError::new(
                "attach --trace",
                format!(
                    "pipeline {pipeline_id} is manual — the dispatch never started, so no \
                     dispatch job will appear"
                ),
            ));
        }
        if !crate::gitlab::pipeline_is_live(&brief.status) {
            return Err(WorkerError::new(
                "attach --trace",
                format!(
                    "pipeline {pipeline_id} is {} and never created a dispatch job — \
                     the dispatch was broken (dropped variables? the dispatch job failed?)",
                    brief.status
                ),
            ));
        }
        if !said_waiting {
            writeln!(
                out,
                "pipeline {pipeline_id} has not created its dispatch job yet \
                 (queued behind the runner) — waiting..."
            )
            .map_err(|e| write_error(&e))?;
            said_waiting = true;
        }
        std::thread::sleep(poll);
    }
}

/// Follow the dispatch job's trace: poll the job-trace endpoint
/// with the byte offset, print the increments, and stop cleanly at
/// the job's terminal status — with one final read after the status
/// flips (the flip can race the last bytes onto the trace). Failed
/// reads ride a bounded budget: [`MAX_CONSECUTIVE_FAILURES`]
/// consecutive failures end the follow with the last error, so a
/// gone forge is refused, never hung on.
///
/// # Errors
///
/// A [`WorkerError`] when the reads keep failing (the budget), the
/// job vanishes from the pipeline's list, or the output cannot be
/// written.
pub fn follow_trace(
    forge: &mut dyn TraceForge,
    pipeline_id: u64,
    job_id: u64,
    poll: Duration,
    out: &mut dyn Write,
) -> Result<TraceEnd, WorkerError> {
    let mut offset = 0u64;
    let mut failures = 0u32;
    loop {
        let mut failure: Option<ForgeError> = None;
        match forge.job_trace(job_id, offset) {
            Ok(read) => {
                if let TraceStep::Print {
                    bytes,
                    offset: new_offset,
                } = apply_trace_read(read, offset)
                {
                    out.write_all(&bytes).map_err(|e| write_error(&e))?;
                    offset = new_offset;
                }
            }
            Err(e) => failure = Some(e),
        }
        let mut status: Option<String> = None;
        match forge.jobs(pipeline_id) {
            Ok(jobs) => match jobs.iter().find(|j| j.id == job_id) {
                Some(job) => status = Some(job.status.clone()),
                None => {
                    return Err(WorkerError::new(
                        "attach --trace",
                        format!(
                            "job {job_id} vanished from pipeline {pipeline_id}'s job list — \
                             refusing to poll a job that no longer exists"
                        ),
                    ));
                }
            },
            Err(e) => {
                if failure.is_none() {
                    failure = Some(e);
                }
            }
        }
        // The terminal check precedes the failure budget: a finished
        // job ends the follow cleanly even when its last reads
        // failed.
        if let Some(status) = status
            && crate::gitlab::job_is_terminal(&status)
        {
            // The final read catches bytes that landed between the
            // trace read and the status flip; a failure here is
            // noted by its absence, not an error — the follow is
            // over and the trace persists for the UI.
            if let Ok(read) = forge.job_trace(job_id, offset)
                && let TraceStep::Print { bytes, .. } = apply_trace_read(read, offset)
            {
                let _ = out.write_all(&bytes);
            }
            return Ok(TraceEnd { status });
        }
        if let Some(e) = failure {
            failures += 1;
            if failures >= MAX_CONSECUTIVE_FAILURES {
                return Err(WorkerError::new(
                    "attach --trace",
                    format!(
                        "the job-trace read of job {job_id} failed {failures} polls in a row \
                         (last: {e}) — stopping the follow; the trace itself persists in the \
                         job log"
                    ),
                ));
            }
        } else {
            failures = 0;
        }
        std::thread::sleep(poll);
    }
}

// --- the trace mode ---

/// Run the `--trace` mode against an injected forge and output (the
/// test seam): resolve the run (the lease's pipeline, else the
/// `AGENT_RUN_ID` scan), wait for the dispatch job, follow its
/// trace, stop at the job's end.
///
/// # Errors
///
/// A [`WorkerError`] naming what could not be resolved or followed:
/// no token-less forge call survives, no pipeline found, a lease
/// with no dispatch pipeline, a broken dispatch, or the follow's own
/// failure budget.
pub fn run_trace_with(
    run_id: &str,
    resolution: worker::LeaseResolution,
    forge: &mut dyn TraceForge,
    poll: Duration,
    out: &mut dyn Write,
) -> Result<ExitCode, WorkerError> {
    // Resolve the run's dispatch pipeline: the lease names it
    // exactly; without a lease the AGENT_RUN_ID scan bounds what is
    // findable (the last 30 api-source pipelines on main).
    let pipeline_id = match worker::attach_route_from_lease(resolution) {
        worker::AttachRoute::Lease(lease) => {
            print_lease_banner_via(&lease, Some(forge), out)?;
            match lease.pipeline_id {
                Some(pipeline_id) => pipeline_id,
                None => {
                    return Err(WorkerError::new(
                        "attach --trace",
                        format!(
                            "the lease for run {run_id:?} names no dispatch pipeline — an \
                             operator run has no job trace to follow; the plain seat \
                             (`lrd attach {run_id}`) is the mode for it"
                        ),
                    ));
                }
            }
        }
        worker::AttachRoute::Fallback(notice) => {
            writeln!(out, "{notice}").map_err(|e| write_error(&e))?;
            let matches = forge
                .run_pipelines(run_id)
                .map_err(|e| WorkerError::new("attach --trace", e.to_string()))?;
            let Some(newest) = matches.first() else {
                return Err(WorkerError::new(
                    "attach --trace",
                    format!(
                        "no dispatch pipeline found for run id {run_id:?} in the last {} \
                         api-source pipelines on {} — dispatches age out of that window (a \
                         configured run registry names the exact pipeline; the run-record \
                         store is the durable fix); scripts/agent-status.sh can search \
                         wider. Credential note: this fallback scan reads pipeline \
                         VARIABLES — the Maintainer-grade token `lrd status` needs — so a \
                         Reporter-grade token finds nothing here even when the dispatch \
                         exists (the lease-bearing path needs no such token)",
                        crate::gitlab::PIPELINES_SCAN,
                        crate::gitlab::REF
                    ),
                ));
            };
            let pipeline_id = newest.pipeline.id;
            let brief = forge
                .pipeline_brief(pipeline_id)
                .map_err(|e| WorkerError::new("attach --trace", e.to_string()))?;
            writeln!(
                out,
                "pipeline {} [{}] {} (resolved by the AGENT_RUN_ID scan of the last {} \
                 api-source pipelines on {})",
                pipeline_id,
                brief.status,
                brief.web_url,
                crate::gitlab::PIPELINES_SCAN,
                crate::gitlab::REF
            )
            .map_err(|e| write_error(&e))?;
            pipeline_id
        }
    };
    let job = await_dispatch_job(forge, pipeline_id, poll, out)?;
    writeln!(
        out,
        "following job {} ({}) of pipeline {pipeline_id} — poll every {}s — Ctrl-C to stop",
        job.id,
        crate::gitlab::DISPATCH_JOB,
        poll.as_secs()
    )
    .map_err(|e| write_error(&e))?;
    let end = follow_trace(forge, pipeline_id, job.id, poll, out)?;
    writeln!(out, "job {} is {} — done", job.id, end.status).map_err(|e| write_error(&e))?;
    Ok(ExitCode::SUCCESS)
}

/// Run the `--trace` mode (the CLI runner): the real forge over the
/// resolved token, the design's cadence, the operator's stdout.
///
/// # Errors
///
/// A [`WorkerError`] when no gitlab.com token resolves (the trace
/// follow is an API walk — the credential is the whole
/// prerequisite), or whatever [`run_trace_with`] reports.
pub fn run_trace(
    run_id: &str,
    resolution: worker::LeaseResolution,
) -> Result<ExitCode, WorkerError> {
    let client = crate::gitlab::GitLabClient::from_env().map_err(|e| {
        WorkerError::new(
            "attach --trace",
            format!(
                "the trace follow needs a gitlab.com token (GITLAB_COM_TOKEN or glab's \
                 gitlab.com config entry) — it is a read-only API walk: {e}"
            ),
        )
    })?;
    let mut forge = GitLabTraceForge::new(client);
    let mut out = std::io::stdout();
    run_trace_with(
        run_id,
        resolution,
        &mut forge,
        Duration::from_secs(TRACE_POLL_SECS),
        &mut out,
    )
}

// --- the serial follow: pure data ---

/// One serial-port read as gcloud's `--format=json` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialRead {
    /// The console bytes from the read's start position.
    pub contents: String,
    /// The byte position this response starts from — the server's
    /// OWN accounting, which it ADJUSTS upward when the requested
    /// offset was evicted from the bounded buffer (that adjustment
    /// is the eviction signal). `None` when the response omits it.
    pub start: Option<u64>,
    /// The byte position after the last served byte — the value the
    /// follow passes back as `--start`. `None` when omitted.
    pub next: Option<u64>,
}

/// Parse a GCE int64-format JSON field: the API's reference types
/// these as STRING (`"1740"`), so `--format=json` emits strings — a
/// number is accepted too (belt and braces, the registry's
/// describe-generation precedent). `None` for anything else.
fn parse_int64_field(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Parse `gcloud compute instances get-serial-port-output
/// --format=json` output: the `contents` string plus the `start`/
/// `next` byte positions (string-typed int64 fields). `None` when
/// the output is not the expected document (a format change is a
/// real failure for the caller, never a guess).
#[must_use]
pub fn parse_serial_output(stdout: &str) -> Option<SerialRead> {
    let value: serde_json::Value = serde_json::from_str(stdout).ok()?;
    let contents = value.get("contents")?.as_str()?.to_string();
    let start = value.get("start").and_then(parse_int64_field);
    let next = value.get("next").and_then(parse_int64_field);
    Some(SerialRead {
        contents,
        start,
        next,
    })
}

/// The `gcloud compute instances get-serial-port-output` argv
/// (including argv[0]) for one poll: the teardown capture's command
/// with `--start` (the byte offset) and `--format=json` (the
/// `contents`/`start`/`next` fields the loop reads —
/// `value(contents)` alone would hide the offset accounting).
/// `--project`/`--zone` route the read at the run's own
/// environment; the name is derived from a validated run id or read
/// from the lease, so the argv carries no untrusted shell metata
/// (and argv is data anyway: no shell is involved).
#[must_use]
pub fn gcloud_serial_argv(name: &str, zone: &str, project: &str, start: u64) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "compute".to_string(),
        "instances".to_string(),
        "get-serial-port-output".to_string(),
        name.to_string(),
        "--zone".to_string(),
        zone.to_string(),
        "--project".to_string(),
        project.to_string(),
        "--start".to_string(),
        start.to_string(),
        "--format=json".to_string(),
    ]
}

// --- the serial follow: the loop (real subprocess, fake-PATH driven) ---

/// Follow an instance's serial console: poll `get-serial-port-output`
/// with the returned-byte offset (the teardown's one-shot capture as
/// a loop), print the increments, from byte zero (the operator wants
/// the boot story, and the teardown reads from zero too). The loop
/// ends only by refusal: [`MAX_CONSECUTIVE_FAILURES`] consecutive
/// failed reads (the instance gone, torn down, or invisible to the
/// caller's credentials — the clean refusal, never a hang) or the
/// operator's Ctrl-C.
///
/// The GCE serial buffer is bounded (~1 MiB per port) and its byte
/// positions are monotonic: eviction is signaled by the server
/// returning an ADJUSTED `start` — it could not serve from the
/// requested offset because those bytes were dropped — and that
/// lost range is said in the stream while the follow continues
/// from the live tail. The offset follows the server's `next`
/// (string-typed in the API's JSON); the offset-plus-length
/// fallback for a response without `next` can re-print overlapping
/// windows while it catches up on a chatty console (bounded,
/// self-correcting — which is why the server's own accounting is
/// preferred whenever present, and the real responses carry it).
///
/// # Errors
///
/// A [`WorkerError`] when the reads keep failing (the budget) or
/// the output cannot be written.
pub fn follow_serial(
    name: &str,
    zone: &str,
    project: &str,
    path: &str,
    poll: Duration,
    out: &mut dyn Write,
) -> Result<(), WorkerError> {
    let mut offset = 0u64;
    let mut failures = 0u32;
    let mut last_error = String::new();
    loop {
        let argv = gcloud_serial_argv(name, zone, project, offset);
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match output {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                if let Some(read) = parse_serial_output(&stdout) {
                    failures = 0;
                    // The eviction signal: the server could not serve
                    // from the requested offset (the bounded buffer
                    // dropped those bytes), so it adjusted its start
                    // upward — name the lost range in the stream.
                    if let Some(start) = read.start
                        && start > offset
                    {
                        writeln!(
                            out,
                            "\n[lrd: the serial buffer evicted bytes {offset}..{start} — \
                             serving from {start}]"
                        )
                        .map_err(|e| write_error(&e))?;
                    }
                    out.write_all(read.contents.as_bytes())
                        .map_err(|e| write_error(&e))?;
                    // Advance by the server's accounting (monotonic:
                    // a real response's `next` is at least the start
                    // it served from, which is at least our offset);
                    // the length fallback covers a response that
                    // omits `next`.
                    let length = u64::try_from(read.contents.len()).unwrap_or(u64::MAX);
                    let next = read.next.unwrap_or(offset.saturating_add(length));
                    offset = next.max(offset);
                } else {
                    failures += 1;
                    last_error = "the read's JSON did not carry contents (a gcloud format \
                         change?)"
                        .to_string();
                }
            }
            Ok(output) => {
                failures += 1;
                last_error = format!(
                    "exit {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Err(e) => {
                failures += 1;
                last_error = format!("failed to run gcloud: {e}");
            }
        }
        if failures >= MAX_CONSECUTIVE_FAILURES {
            return Err(WorkerError::new(
                "attach --serial",
                format!(
                    "the serial-console read of {name} failed {failures} polls in a row \
                     (last: {last_error}) — the VM is not up, was already torn down, or \
                     your credentials do not see its project"
                ),
            ));
        }
        std::thread::sleep(poll);
    }
}

// --- the serial mode ---

/// The serial console's instance name from the run's routing facts:
/// the dev VM, or the appliance with the flag (both instances live
/// in the run's one zone and project; the names are the tf-managed
/// shapes the reaper knows — `<prefix>vm` and `<prefix>appliance`).
#[must_use]
pub fn serial_name(vm: &str, prefix: &str, appliance: bool) -> String {
    if appliance {
        format!("{prefix}appliance")
    } else {
        vm.to_string()
    }
}

/// Run the `--serial` mode against an injected PATH, forge, and
/// output (the test seam): resolve the run (the lease's routing
/// facts plus the banner, else today's ladder), then follow the
/// named console. The forge is consulted only for the banner's
/// pipeline line; `None` degrades that one line honestly (no token
/// is no reason to refuse a console read — it needs no GitLab
/// credential).
///
/// # Errors
///
/// A [`WorkerError`] for an unresolvable run (the ladder's
/// refusals, byte-identical with the seat's) or the follow's
/// failure budget.
pub fn run_serial_with(
    run_id: &str,
    resolution: worker::LeaseResolution,
    appliance: bool,
    path: &str,
    poll: Duration,
    forge: Option<&mut dyn TraceForge>,
    out: &mut dyn Write,
) -> Result<ExitCode, WorkerError> {
    let (name, zone, project) = match worker::attach_route_from_lease(resolution) {
        worker::AttachRoute::Lease(lease) => {
            print_lease_banner_via(&lease, forge, out)?;
            (
                serial_name(&lease.vm, &lease.prefix, appliance),
                lease.zone.clone(),
                lease.project.clone(),
            )
        }
        worker::AttachRoute::Fallback(notice) => {
            writeln!(out, "{notice}").map_err(|e| write_error(&e))?;
            serial_ladder_target(run_id, appliance, path, out)?
        }
    };
    writeln!(
        out,
        "following {name}'s serial console ({project}/{zone}) — poll every {}s — Ctrl-C to \
         stop",
        poll.as_secs()
    )
    .map_err(|e| write_error(&e))?;
    follow_serial(&name, &zone, &project, path, poll, out)?;
    Ok(ExitCode::SUCCESS)
}

/// The serial mode's fallback ladder (the seat's, with the serial
/// step names): the local scratch's tfvars when a live scratch
/// exists, else the gcloud instance lookup under the operator's own
/// credentials — the same refusals the seat prints.
fn serial_ladder_target(
    run_id: &str,
    appliance: bool,
    path: &str,
    out: &mut dyn Write,
) -> Result<(String, String, String), WorkerError> {
    let name = serial_name(
        &crate::run::vm_name(run_id),
        &crate::resolve::resource_prefix(run_id),
        appliance,
    );
    if worker::ladder_routes_remote(run_id)? {
        writeln!(
            out,
            "no local scratch for run {run_id:?} (looked at {}) — looking up {} via gcloud \
             (your own credentials; the serial read is a plain API call, no IAP rights needed)",
            crate::run::run_scratch_dir(run_id).display(),
            name
        )
        .map_err(|e| write_error(&e))?;
        let (project, zone) =
            worker::lookup_instance_project_zone(&name, path, "attach --serial", run_id)?;
        Ok((name, zone, project))
    } else {
        let (_, (project, zone)) = worker::ladder_local_facts(run_id)?;
        Ok((name, zone, project))
    }
}

/// Run the `--serial` mode (the CLI runner): the ambient PATH for
/// gcloud, the design's cadence, the operator's stdout, and the
/// banner's pipeline line through the resolved token when one
/// exists (degraded honestly when none does).
///
/// # Errors
///
/// A [`WorkerError`] for an unresolvable run or the follow's
/// failure budget.
pub fn run_serial(
    run_id: &str,
    resolution: worker::LeaseResolution,
    appliance: bool,
) -> Result<ExitCode, WorkerError> {
    let path = std::env::var("PATH").unwrap_or_default();
    let mut forge = crate::gitlab::GitLabClient::from_env()
        .map(GitLabTraceForge::new)
        .ok();
    let mut out = std::io::stdout();
    let forge_ref = forge.as_mut().map(|f| f as &mut dyn TraceForge);
    run_serial_with(
        run_id,
        resolution,
        appliance,
        &path,
        Duration::from_secs(SERIAL_POLL_SECS),
        forge_ref,
        &mut out,
    )
}

// --- shared helpers ---

/// Print the lease-facts banner, fetching the pipeline line through
/// the forge when the lease names a pipeline (`None` degrades the
/// line honestly — the banner is information, never a gate).
fn print_lease_banner_via(
    lease: &crate::registry::LeaseRecord,
    forge: Option<&mut dyn TraceForge>,
    out: &mut dyn Write,
) -> Result<(), WorkerError> {
    let facts = match lease.pipeline_id {
        None => worker::PipelineFacts::None,
        Some(pipeline_id) => match forge {
            None => worker::PipelineFacts::Unknown {
                reason: "no gitlab.com token (GITLAB_COM_TOKEN or glab's config)".to_string(),
            },
            Some(forge) => worker::pipeline_facts_from(
                forge.pipeline_brief(pipeline_id).map_err(|e| e.to_string()),
            ),
        },
    };
    for line in worker::lease_banner_lines(lease, worker::now_unix(), &facts) {
        writeln!(out, "{line}").map_err(|e| write_error(&e))?;
    }
    Ok(())
}

/// Map an output write failure into the worker error style.
fn write_error(e: &std::io::Error) -> WorkerError {
    WorkerError::new("attach watch", format!("writing the output failed: {e}"))
}
