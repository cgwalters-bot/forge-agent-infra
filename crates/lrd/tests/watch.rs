//! Integration tests for the attach watch modes (`--trace`,
//! `--serial`): the trace follow against a fake forge (the
//! reconcile pass's `Forge` pattern — real loop code, scripted
//! answers), the serial follow against a PATH-injected fake gcloud
//! (the iap-ssh pattern — real subprocesses, offline), and the pure
//! data both ride. The HTTP and the real gcloud remain real-run
//! verified, like every subprocess/HTTP surface in `lrd`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::collections::VecDeque;
use std::time::Duration;

use lrd::gitlab::{JobBrief, PipelineBrief, RunPipeline, TraceRead};
use lrd::reconcile::ForgeError;
use lrd::watch::{self, TraceForge, TraceStep};
use lrd::worker::LeaseResolution;

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn brief(id: u64, status: &str) -> PipelineBrief {
    PipelineBrief {
        id,
        status: status.to_string(),
        web_url: format!("https://gitlab.com/g/p/-/pipelines/{id}"),
    }
}

fn job(id: u64, name: &str, status: &str) -> JobBrief {
    JobBrief {
        id,
        name: name.to_string(),
        status: status.to_string(),
    }
}

/// A lease fixture with routing facts and a dispatch pipeline.
fn lease_for(pipeline_id: Option<u64>) -> lrd::registry::LeaseRecord {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed();
    lrd::registry::LeaseRecord {
        run_id: "trace-1".to_string(),
        generation: "gen-a".to_string(),
        state: lrd::registry::RecordState::Live,
        created: lrd::registry::format_rfc3339_utc(now - 60),
        expires_at: lrd::registry::format_rfc3339_utc(now + 11 * 3_600),
        pipeline_id,
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: "lrd-trace-1-vm".to_string(),
        prefix: "lrd-trace-1-".to_string(),
        issue: Some(lrd::registry::IssuePointer {
            project: "owner/repo".to_string(),
            iid: 57,
        }),
    }
}

// --- the fake forge (scripted answers, recorded requests) ---

/// A scripted forge: each method pops its next scripted answer
/// (panicking when the script runs dry — a test bug should fail
/// loudly, never hang the loop on a quiet default) and records what
/// the loop asked for.
struct FakeTraceForge {
    briefs: VecDeque<Result<PipelineBrief, ForgeError>>,
    scans: VecDeque<Result<Vec<RunPipeline>, ForgeError>>,
    jobs: VecDeque<Result<Vec<JobBrief>, ForgeError>>,
    traces: VecDeque<Result<TraceRead, ForgeError>>,
    trace_requests: Vec<(u64, u64)>,
}

impl FakeTraceForge {
    fn new() -> Self {
        Self {
            briefs: VecDeque::new(),
            scans: VecDeque::new(),
            jobs: VecDeque::new(),
            traces: VecDeque::new(),
            trace_requests: Vec::new(),
        }
    }

    fn with_brief(mut self, answer: Result<PipelineBrief, ForgeError>) -> Self {
        self.briefs.push_back(answer);
        self
    }

    fn with_scan(mut self, matches: Vec<RunPipeline>) -> Self {
        self.scans.push_back(Ok(matches));
        self
    }

    fn with_jobs(mut self, jobs: Vec<JobBrief>) -> Self {
        self.jobs.push_back(Ok(jobs));
        self
    }

    /// A failing jobs read (a 429 blip, or a sustained outage when
    /// it is the last scripted answer).
    fn with_jobs_failure(mut self, message: &str) -> Self {
        self.jobs
            .push_back(Err(ForgeError::new("jobs", message.to_string())));
        self
    }

    fn with_trace(mut self, answer: Result<TraceRead, ForgeError>) -> Self {
        self.traces.push_back(answer);
        self
    }

    fn with_traces(mut self, answers: Vec<Result<TraceRead, ForgeError>>) -> Self {
        for answer in answers {
            self.traces.push_back(answer);
        }
        self
    }
}

impl TraceForge for FakeTraceForge {
    fn pipeline_brief(&mut self, _pipeline_id: u64) -> Result<PipelineBrief, ForgeError> {
        self.briefs
            .pop_front()
            .expect("the script has a pipeline brief for every call")
    }

    fn run_pipelines(&mut self, _run_id: &str) -> Result<Vec<RunPipeline>, ForgeError> {
        self.scans
            .pop_front()
            .expect("the script has a scan answer for every call")
    }

    fn jobs(&mut self, _pipeline_id: u64) -> Result<Vec<JobBrief>, ForgeError> {
        // STICKY-last: the jobs list is polled every iteration and a
        // status legitimately holds until it changes, so the last
        // scripted answer repeats when the script runs dry. Tests
        // that end via a terminal status script it as the last
        // entry; a sticky failure exercises the abort budget.
        // (ForgeError is not Clone, so the sticky repeat rebuilds
        // it from its parts.)
        if self.jobs.len() > 1 {
            self.jobs.pop_front().unwrap()
        } else {
            match self.jobs.front() {
                Some(Ok(jobs)) => Ok(jobs.clone()),
                Some(Err(e)) => Err(ForgeError::new(e.step, e.message.clone())),
                None => Ok(Vec::new()),
            }
        }
    }

    fn job_trace(&mut self, job_id: u64, offset: u64) -> Result<TraceRead, ForgeError> {
        self.trace_requests.push((job_id, offset));
        self.traces
            .pop_front()
            .expect("the script has a trace answer for every call")
    }
}

/// A scripted increment with its CUMULATIVE next offset (the server
/// answers from the requested offset, so `next` is the absolute
/// byte position after the served bytes).
fn increment(text: &str, next: u64) -> TraceRead {
    TraceRead::Increment {
        body: text.as_bytes().to_vec(),
        next,
    }
}

fn forge_error(message: &str) -> Result<TraceRead, ForgeError> {
    Err(ForgeError::new("job trace", message.to_string()))
}

// --- pure data: the trace increment rendering ---

#[test]
fn apply_trace_read_renders_every_answer_shape() {
    // An increment prints itself and advances to the server's next.
    assert_eq!(
        watch::apply_trace_read(
            TraceRead::Increment {
                body: b"hello\n".to_vec(),
                next: 6,
            },
            0,
        ),
        TraceStep::Print {
            bytes: b"hello\n".to_vec(),
            offset: 6,
        }
    );
    // A full body is sliced past the offset (the server ignored the
    // range): only the NEW bytes print, and the offset catches up to
    // the full length.
    assert_eq!(
        watch::apply_trace_read(
            TraceRead::Full {
                body: b"oldnew\n".to_vec(),
            },
            3,
        ),
        TraceStep::Print {
            bytes: b"new\n".to_vec(),
            offset: 7,
        }
    );
    // A full body not longer than the offset is quiet — the trace is
    // append-only within one job id, so a shorter body is server
    // churn, never a reason to rewind the terminal with a re-print.
    assert_eq!(
        watch::apply_trace_read(
            TraceRead::Full {
                body: b"short".to_vec(),
            },
            9,
        ),
        TraceStep::Quiet
    );
    // 404 (no trace yet) and 416 (offset past the end) are quiet.
    assert_eq!(
        watch::apply_trace_read(TraceRead::NotYet, 0),
        TraceStep::Quiet
    );
    assert_eq!(
        watch::apply_trace_read(TraceRead::PastEnd, 42),
        TraceStep::Quiet
    );
}

#[test]
fn pick_dispatch_job_takes_the_newest_name_bearer() {
    // The jobs list comes NEWEST-FIRST (the API's order), so the
    // FIRST name-bearer is the live one; a stale attempt surfacing
    // later in the list must not win.
    let jobs = vec![
        job(10, "dispatch", "running"),
        job(9, "teardown", "created"),
        job(8, "dispatch", "failed"),
        job(7, "setup", "success"),
    ];
    assert_eq!(watch::pick_dispatch_job(&jobs).unwrap().id, 10);
    // A list with no dispatch at all: nothing to follow.
    let no_session = vec![job(9, "teardown", "created"), job(7, "setup", "success")];
    assert!(watch::pick_dispatch_job(&no_session).is_none());
    assert!(watch::pick_dispatch_job(&[]).is_none());
}

// --- the trace follow loop ---

#[test]
fn follow_trace_prints_increments_and_stops_at_the_terminal_job() {
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_jobs(vec![job(9, "dispatch", "success")])
        .with_trace(Ok(increment("hello\n", 6)))
        .with_trace(Ok(increment("world\n", 12)))
        .with_trace(Ok(increment("tail\n", 17)))
        .with_trace(Ok(TraceRead::PastEnd));
    let mut out = Vec::new();
    let end = watch::follow_trace(&mut forge, 77, 9, Duration::ZERO, &mut out).unwrap();
    assert_eq!(end.status, "success");
    let rendered = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(rendered, "hello\nworld\ntail\n");
    // The Range offset advanced across polls, and the terminal
    // status triggered ONE final read (the flip can race the last
    // bytes onto the trace).
    assert_eq!(forge.trace_requests, vec![(9, 0), (9, 6), (9, 12), (9, 17)]);
}

#[test]
fn follow_trace_rides_out_blips_then_refuses_after_the_budget() {
    // The bounded transport-shaped-retry discipline: two failed
    // polls are ridden out (the increments around them still print),
    // the third consecutive failure ends the follow with the last
    // error — a gone forge is refused, never hung on.
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_trace(Ok(increment("first\n", 6)))
        .with_trace(forge_error("blip one"))
        .with_trace(forge_error("blip two"))
        .with_trace(Ok(increment("recovered\n", 15)))
        .with_trace(forge_error("gone one"))
        .with_trace(forge_error("gone two"))
        .with_trace(forge_error("gone for good"));
    let mut out = Vec::new();
    let err = watch::follow_trace(&mut forge, 77, 9, Duration::ZERO, &mut out).unwrap_err();
    assert_eq!(err.step, "attach --trace");
    assert!(err.message.contains("3 polls in a row"), "{}", err.message);
    assert!(err.message.contains("gone for good"), "{}", err.message);
    assert_eq!(String::from_utf8_lossy(&out), "first\nrecovered\n");
}

#[test]
fn follow_trace_refuses_when_the_job_vanishes_from_the_list() {
    // The end conditions must never leave the loop polling a job
    // that no longer exists (a deleted job cannot become terminal).
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![])
        .with_trace(Ok(TraceRead::NotYet));
    let mut out = Vec::new();
    let err = watch::follow_trace(&mut forge, 77, 9, Duration::ZERO, &mut out).unwrap_err();
    assert!(
        err.message.contains("vanished from pipeline 77"),
        "{}",
        err.message
    );
}

#[test]
fn await_dispatch_job_waits_for_a_fresh_dispatch() {
    // A just-dispatched pipeline runs setup first: an
    // absent job is waited for (said once), bounded by the
    // pipeline's own life.
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![])
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_brief(Ok(brief(77, "running")));
    let mut out = Vec::new();
    let found = watch::await_dispatch_job(&mut forge, 77, Duration::ZERO, &mut out).unwrap();
    assert_eq!(found.id, 9);
    let said = String::from_utf8_lossy(&out).into_owned();
    assert!(
        said.contains("pipeline 77 has not created its dispatch job yet"),
        "{said}"
    );
    assert!(
        said.contains("queued behind the runner"),
        "the wait names why: {said}"
    );
}

#[test]
fn await_dispatch_job_refuses_a_broken_dispatch() {
    // setup failed (or the variables were dropped): the
    // pipeline ends without the job, and the wait ends with the
    // refusal naming what happened — never an infinite poll.
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![])
        .with_brief(Ok(brief(77, "running")))
        .with_brief(Ok(brief(77, "failed")));
    let mut out = Vec::new();
    let err = watch::await_dispatch_job(&mut forge, 77, Duration::ZERO, &mut out).unwrap_err();
    assert!(
        err.message
            .contains("pipeline 77 is failed and never created a dispatch job"),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("dispatch was broken"),
        "{}",
        err.message
    );
}

#[test]
fn await_dispatch_job_rides_out_blips() {
    // The wait phase rides the same blip budget the follow uses: a
    // single 429 between polls must not abort a wait that would
    // succeed on the next one.
    let mut forge = FakeTraceForge::new()
        .with_jobs_failure("429 too many requests")
        .with_jobs(vec![job(9, "dispatch", "running")]);
    let mut out = Vec::new();
    let found = watch::await_dispatch_job(&mut forge, 77, Duration::ZERO, &mut out).unwrap();
    assert_eq!(found.id, 9);
}

#[test]
fn await_dispatch_job_aborts_after_the_blip_budget() {
    // A SUSTAINED outage still ends the wait (never a hang): the
    // sticky failing answer trips the budget with the last error.
    let mut forge = FakeTraceForge::new().with_jobs_failure("429 too many requests");
    let mut out = Vec::new();
    let err = watch::await_dispatch_job(&mut forge, 77, Duration::ZERO, &mut out).unwrap_err();
    assert!(
        err.message
            .contains("the job-list read failed 3 polls in a row"),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("429 too many requests"),
        "{}",
        err.message
    );
}

#[test]
fn await_dispatch_job_refuses_a_manual_pipeline() {
    // Unreachable in practice (a manual dispatch carries no
    // AGENT_RUN_ID to match, and a leased pipeline ran) — but a
    // pipeline stuck manual never ends on its own, and the wait must
    // never be the thing that hangs.
    let mut forge = FakeTraceForge::new()
        .with_jobs(vec![])
        .with_brief(Ok(brief(77, "manual")));
    let mut out = Vec::new();
    let err = watch::await_dispatch_job(&mut forge, 77, Duration::ZERO, &mut out).unwrap_err();
    assert!(
        err.message
            .contains("pipeline 77 is manual — the dispatch never started"),
        "{}",
        err.message
    );
}

// --- the trace mode, end to end against the fake forge ---

#[test]
fn trace_mode_follows_a_leased_run_from_the_banner_to_the_done_line() {
    let mut forge = FakeTraceForge::new()
        .with_brief(Ok(brief(77, "running")))
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_jobs(vec![job(9, "dispatch", "running")])
        .with_jobs(vec![job(9, "dispatch", "success")])
        .with_traces(vec![
            Ok(increment("session update one\n", 18)),
            Ok(increment("session update two\n", 36)),
            Ok(increment("closing\n", 44)),
            Ok(TraceRead::PastEnd),
        ]);
    let mut out = Vec::new();
    let code = watch::run_trace_with(
        "trace-1",
        LeaseResolution::Resolved(Box::new(lease_for(Some(77)))),
        &mut forge,
        Duration::ZERO,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    let text = String::from_utf8_lossy(&out).into_owned();
    // The banner printed first (whose run, how long it has left),
    // the pipeline line through the forge, then the follow.
    assert!(
        text.starts_with("run trace-1: live — lease acquired 1m ago, expires in "),
        "{text}"
    );
    assert!(
        text.contains("  pipeline 77 [running] https://gitlab.com/g/p/-/pipelines/77\n"),
        "{text}"
    );
    assert!(
        text.contains("  vm lrd-trace-1-vm (REPLACE_ME_PROJECT/us-east1-b), prefix lrd-trace-1-\n"),
        "{text}"
    );
    assert!(text.contains("  reports to owner/repo#57\n"), "{text}");
    assert!(
        text.contains(
            "following job 9 (dispatch) of pipeline 77 — poll every 0s — Ctrl-C to stop\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("session update one\nsession update two\nclosing\n"),
        "{text}"
    );
    assert!(text.ends_with("job 9 is success — done\n"), "{text}");
}

#[test]
fn trace_mode_resolves_without_a_lease_through_the_scan() {
    let matched = RunPipeline {
        pipeline: brief(55, "running"),
        agent_run: None,
    };
    let mut forge = FakeTraceForge::new()
        .with_scan(vec![matched])
        .with_brief(Ok(brief(55, "running")))
        .with_jobs(vec![job(4, "dispatch", "running")])
        .with_jobs(vec![job(4, "dispatch", "running")])
        .with_jobs(vec![job(4, "dispatch", "failed")])
        .with_traces(vec![
            Ok(increment("line\n", 5)),
            Ok(TraceRead::NotYet),
            Ok(TraceRead::PastEnd),
            Ok(TraceRead::PastEnd),
        ]);
    let mut out = Vec::new();
    let code = watch::run_trace_with(
        "trace-1",
        LeaseResolution::Unconfigured,
        &mut forge,
        Duration::ZERO,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    let text = String::from_utf8_lossy(&out).into_owned();
    // The unconfigured notice, then the scan's own resolution line
    // (the lease-bearing path is exact; this one names its bound).
    assert!(
        text.starts_with("the run registry is not configured (LRD_REGISTRY_BUCKET unset)"),
        "{text}"
    );
    assert!(
        text.contains(
            "pipeline 55 [running] https://gitlab.com/g/p/-/pipelines/55 (resolved by the \
             AGENT_RUN_ID scan of the last 30 api-source pipelines on main)\n"
        ),
        "{text}"
    );
    assert!(text.ends_with("job 4 is failed — done\n"), "{text}");
}

#[test]
fn trace_mode_refuses_when_nothing_resolves() {
    // No lease, and the scan's window holds no dispatch for the id:
    // the clean refusal names both what was tried and the bound.
    let mut forge = FakeTraceForge::new().with_scan(vec![]);
    let mut out = Vec::new();
    let err = watch::run_trace_with(
        "trace-1",
        LeaseResolution::NoLease,
        &mut forge,
        Duration::ZERO,
        &mut out,
    )
    .unwrap_err();
    assert!(
        err.message
            .contains("no dispatch pipeline found for run id \"trace-1\""),
        "{}",
        err.message
    );
    assert!(
        err.message
            .contains("a configured run registry names the exact pipeline"),
        "{}",
        err.message
    );
    // The credential split is stated in the refusal itself: the
    // fallback scan reads pipeline variables (Maintainer-grade),
    // the lease-bearing path does not.
    assert!(
        err.message
            .contains("Maintainer-grade token `lrd status` needs"),
        "{}",
        err.message
    );
    assert!(
        err.message
            .contains("the lease-bearing path needs no such token"),
        "{}",
        err.message
    );

    // A lease with no dispatch behind it (an operator run): the
    // trace has nothing to follow, and the refusal says which mode
    // is the right one.
    let mut forge = FakeTraceForge::new();
    let mut out = Vec::new();
    let err = watch::run_trace_with(
        "trace-1",
        LeaseResolution::Resolved(Box::new(lease_for(None))),
        &mut forge,
        Duration::ZERO,
        &mut out,
    )
    .unwrap_err();
    assert!(
        err.message
            .contains("names no dispatch pipeline — an operator run has no job trace"),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("`lrd attach trace-1`"),
        "{}",
        err.message
    );
}

// --- pure data: the serial follow ---

#[test]
fn parse_serial_output_takes_contents_and_positions() {
    // The REAL GCE response shape: the int64 positions (`start`,
    // `next`) are typed STRING in the API's JSON, so that is what
    // `--format=json` emits.
    let read = watch::parse_serial_output(
        r#"{"contents": "boot line\n", "kind": "compute#serialPortOutput",
            "start": "0", "next": "10"}"#,
    )
    .unwrap();
    assert_eq!(read.contents, "boot line\n");
    assert_eq!(read.start, Some(0));
    assert_eq!(read.next, Some(10));
    // A number-typed position is accepted too (belt and braces, the
    // registry's describe-generation precedent).
    let read = watch::parse_serial_output(r#"{"contents": "x", "start": 3, "next": 4}"#).unwrap();
    assert_eq!(read.start, Some(3));
    assert_eq!(read.next, Some(4));
    // Missing positions: the follow falls back to its own accounting
    // (and the eviction note cannot fire without a `start`).
    let read = watch::parse_serial_output(r#"{"contents": "x"}"#).unwrap();
    assert_eq!(read.start, None);
    assert_eq!(read.next, None);
    // Not the expected document: no guess.
    assert!(watch::parse_serial_output("not json").is_none());
    assert!(watch::parse_serial_output(r#"{"next": "5"}"#).is_none());
    assert!(watch::parse_serial_output(r#"{"contents": 5}"#).is_none());
    // An unparseable position reads as absent (positions are
    // optional; the follow falls back to its own accounting).
    assert_eq!(
        watch::parse_serial_output(r#"{"contents": "x", "next": "not-a-number"}"#)
            .unwrap()
            .next,
        None
    );
}

#[test]
fn gcloud_serial_argv_is_the_teardown_capture_plus_start_and_json() {
    // The teardown's one-shot command, as a poll: `--start` carries
    // the returned-byte offset and `--format=json` exposes the
    // contents/next pair the loop reads.
    assert_eq!(
        watch::gcloud_serial_argv("lrd-trace-1-vm", "us-east1-b", "REPLACE_ME_PROJECT", 42),
        owned(&[
            "gcloud",
            "compute",
            "instances",
            "get-serial-port-output",
            "lrd-trace-1-vm",
            "--zone",
            "us-east1-b",
            "--project",
            "REPLACE_ME_PROJECT",
            "--start",
            "42",
            "--format=json",
        ])
    );
}

#[test]
fn serial_name_selects_the_vm_or_the_appliance() {
    assert_eq!(watch::serial_name("lrd-x-vm", "lrd-x-", false), "lrd-x-vm");
    assert_eq!(
        watch::serial_name("lrd-x-vm", "lrd-x-", true),
        "lrd-x-appliance"
    );
}

// --- the serial follow loop, against a fake gcloud ---

/// A fake `gcloud` serving scripted `get-serial-port-output` reads:
/// call N prints `read.N` from its directory when present, else
/// fails (the instance-gone shape). Every invocation's argv is
/// recorded, in order.
struct FakeSerialGcloud {
    dir: tempfile::TempDir,
}

impl FakeSerialGcloud {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display();
        std::fs::write(
            dir.path().join("gcloud"),
            format!(
                "#!/bin/sh\n\
                 ROOT={root}\n\
                 N=$(( $(cat $ROOT/count 2>/dev/null || echo 0) + 1 ))\n\
                 echo \"$N\" > $ROOT/count\n\
                 printf '%s\\n' \"$@\" >> $ROOT/argv\n\
                 if [ -f \"$ROOT/read.$N\" ]; then cat \"$ROOT/read.$N\"; exit 0; fi\n\
                 echo 'CommandError: instance not found (injected)' >&2\n\
                 exit 1\n"
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.path().join("gcloud"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        Self { dir }
    }

    /// Plant read `n`'s answer.
    fn put_read(&self, n: u32, json: &str) {
        std::fs::write(self.dir.path().join(format!("read.{n}")), json).unwrap();
    }

    /// The PATH selecting the fake.
    fn path(&self) -> String {
        format!("{}:/bin:/usr/bin", self.dir.path().display())
    }

    /// The recorded argv, one argument per line, in invocation
    /// order (all calls).
    fn argv_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The `--start` values, in invocation order.
    fn starts(&self) -> Vec<u64> {
        let argv = self.argv_log();
        argv.iter()
            .zip(argv.iter().skip(1))
            .filter(|&(a, _)| a == "--start")
            .map(|(_, b)| b.parse::<u64>().unwrap())
            .collect()
    }
}

#[test]
fn follow_serial_prints_increments_with_the_returned_byte_offset() {
    let fake = FakeSerialGcloud::new();
    // The real response shape: string-typed int64 positions.
    fake.put_read(
        1,
        r#"{"contents": "boot line\n", "start": "0", "next": "10"}"#,
    );
    fake.put_read(
        2,
        r#"{"contents": "second line\n", "start": "10", "next": "22"}"#,
    );
    // Reads 3+ fail: the instance is gone (torn down mid-watch) —
    // after the failure budget the clean refusal fires, never a
    // hang.
    let mut out = Vec::new();
    let err = watch::follow_serial(
        "lrd-trace-1-vm",
        "us-east1-b",
        "REPLACE_ME_PROJECT",
        &fake.path(),
        Duration::ZERO,
        &mut out,
    )
    .unwrap_err();
    assert_eq!(err.step, "attach --serial");
    assert!(
        err.message.contains("failed 3 polls in a row"),
        "{}",
        err.message
    );
    assert!(
        err.message
            .contains("the VM is not up, was already torn down, or your credentials"),
        "{}",
        err.message
    );
    assert_eq!(String::from_utf8_lossy(&out), "boot line\nsecond line\n");
    // From byte zero (the boot story), advancing by the server's
    // `next` — the failed polls keep requesting the last offset.
    assert_eq!(fake.starts(), vec![0, 10, 22, 22, 22]);
}

#[test]
fn follow_serial_names_the_range_the_buffer_evicted() {
    // The REAL eviction signal: GCE's positions are monotonic, and
    // eviction is the server returning an ADJUSTED `start` — it
    // could not serve from the requested offset because the bounded
    // buffer dropped those bytes. The stream names the lost range
    // and continues from the live tail.
    let fake = FakeSerialGcloud::new();
    fake.put_read(1, r#"{"contents": "old\n", "start": "0", "next": "100"}"#);
    // Requested 100; the server could only serve from 150 — bytes
    // 100..150 were evicted.
    fake.put_read(2, r#"{"contents": "new\n", "start": "150", "next": "180"}"#);
    let mut out = Vec::new();
    let _ = watch::follow_serial(
        "lrd-trace-1-vm",
        "us-east1-b",
        "REPLACE_ME_PROJECT",
        &fake.path(),
        Duration::ZERO,
        &mut out,
    );
    let text = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(
        text,
        "old\n\n[lrd: the serial buffer evicted bytes 100..150 — serving from 150]\nnew\n"
    );
    // The offset followed the server's `next` through the eviction
    // (the failed reads then keep requesting the last offset).
    assert_eq!(fake.starts(), vec![0, 100, 180, 180, 180]);
}

#[test]
fn serial_mode_follows_a_leased_run_and_its_appliance_console() {
    // The lease path: the banner, then the follow against the fake
    // gcloud — the dev VM by default, the appliance with the flag.
    let fake = FakeSerialGcloud::new();
    fake.put_read(1, r#"{"contents": "console\n", "start": "0", "next": "8"}"#);
    let mut out = Vec::new();
    let err = watch::run_serial_with(
        "trace-1",
        LeaseResolution::Resolved(Box::new(lease_for(None))),
        false,
        &fake.path(),
        Duration::ZERO,
        None,
        &mut out,
    )
    .unwrap_err();
    assert_eq!(err.step, "attach --serial");
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.starts_with("run trace-1: live — lease acquired 1m ago, expires in "),
        "{text}"
    );
    assert!(
        text.contains("  pipeline none (an operator run — no dispatch behind this lease)\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "following lrd-trace-1-vm's serial console (REPLACE_ME_PROJECT/us-east1-b) — poll \
             every 0s — Ctrl-C to stop\n"
        ),
        "{text}"
    );
    assert!(text.contains("console\n"), "{text}");
    assert!(
        fake.argv_log().contains(&"lrd-trace-1-vm".to_string()),
        "{:?}",
        fake.argv_log()
    );

    let fake = FakeSerialGcloud::new();
    fake.put_read(
        1,
        r#"{"contents": "appliance dnf\n", "start": "0", "next": "14"}"#,
    );
    let mut out = Vec::new();
    let _ = watch::run_serial_with(
        "trace-1",
        LeaseResolution::Resolved(Box::new(lease_for(None))),
        true,
        &fake.path(),
        Duration::ZERO,
        None,
        &mut out,
    );
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.contains("following lrd-trace-1-appliance's serial console"),
        "{text}"
    );
    assert!(
        fake.argv_log()
            .contains(&"lrd-trace-1-appliance".to_string()),
        "{:?}",
        fake.argv_log()
    );
}

#[test]
fn serial_mode_falls_back_to_the_ladder_without_a_lease() {
    // No lease and no local scratch (the test process's cwd holds
    // no .lrd-runs for this id): the remote ladder — the same
    // instance lookup the seat uses — routes the follow.
    let fake = FakeSerialGcloud::new();
    fake.put_read(1, r#"{"contents": "boot\n", "start": "0", "next": "5"}"#);
    std::fs::write(
        fake.dir.path().join("instances.json"),
        serde_json::json!([{
            "name": "lrd-serlad-1-vm",
            "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b",
            "status": "RUNNING"
        }])
        .to_string(),
    )
    .unwrap();
    // The same fake binary serves the instances list: the prepended
    // handler exits before the read counter, so the console reads
    // still number from 1.
    let script = std::fs::read_to_string(fake.dir.path().join("gcloud")).unwrap();
    std::fs::write(
        fake.dir.path().join("gcloud"),
        format!(
            "#!/bin/sh\n\
             case \"$1 $2 $3\" in\n\
             'compute instances list') cat \"$(dirname \"$0\")/instances.json\"; exit 0;;\n\
             esac\n{script}"
        ),
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = watch::run_serial_with(
        "serlad-1",
        LeaseResolution::NoLease,
        false,
        &fake.path(),
        Duration::ZERO,
        None,
        &mut out,
    );
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.starts_with("no lease for this run id in the registry"),
        "{text}"
    );
    assert!(
        text.contains(
            "no local scratch for run \"serlad-1\" (looked at .lrd-runs/serlad-1) — looking \
             up lrd-serlad-1-vm via gcloud"
        ),
        "{text}"
    );
    assert!(
        text.contains("following lrd-serlad-1-vm's serial console (REPLACE_ME_PROJECT/us-east1-b)"),
        "{text}"
    );
    // The follow actually printed the console (read 1), then the
    // instance "vanished" for the remaining reads.
    assert!(text.contains("boot\n"), "{text}");
}
