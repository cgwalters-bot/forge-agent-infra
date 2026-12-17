//! Integration tests for `lrd acp-session`: the real session driver
//! (the `run_session` loop, the ladder, the cancel choreography, the
//! tee, the exit-code mapping) driven end-to-end against the fake ACP
//! agent (`lrd __fake-acp-agent`), with a shrunken clock — seconds,
//! not minutes. NO live VM, no gcloud: the fake agent is spawned
//! directly over pipes (the iap-ssh spawn itself is verified by real
//! runs, the repo's standing rule; the design's test spec names the
//! fake-agent harness).

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "tests may unwrap fixed fixtures and panic on them"
)]

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use lrd::acp_session::{
    self, AgentPipe, DEFAULT_DRAIN, DEFAULT_MODEL, SessionInputs, SessionOutcome, Tee,
};

/// The seat's repo as the CI job would name it.
const CWD: &str = "/home/agent/forge-agent-infra";
/// The task prompt, as the dispatch would pipe it.
const TASK: &str = "Fix the thing and write your outputs.";

/// One fake-agent session: the spawned `lrd __fake-acp-agent`, the
/// wire built around it, and how its death was observed (the kill
/// closure's report — the hard stop's local half).
struct FakeSession {
    pipe: AgentPipe,
    killed: Arc<Mutex<Option<String>>>,
}

/// Spawn the fake agent with `args` (always `--record
/// dir/<name>-record.jsonl` first), stdio piped.
fn spawn_fake_agent(dir: &std::path::Path, name: &str, args: &[&str]) -> std::process::Child {
    let record = dir.join(format!("{name}-record.jsonl"));
    let record_arg = record.to_str().unwrap().to_owned();
    let mut cmd = vec!["--record".to_owned(), record_arg];
    cmd.extend(args.iter().map(|s| (*s).to_owned()));
    Command::new(env!("CARGO_BIN_EXE_lrd"))
        .arg("__fake-acp-agent")
        .args(&cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

/// Wire the pipe around a spawned fake agent whose stdin is `writer`
/// (the real child's, or a wrapper the stalled-write fixtures put
/// around it), with the write bound the stalled-write tests shrink.
/// The kill closure is the hard stop's local half, as the CLI builds
/// it for the iap-ssh child: kill, reap, report.
fn wire_fake_agent<W: std::io::Write + Send + 'static>(
    mut child: std::process::Child,
    writer: W,
    write_bound: Duration,
) -> FakeSession {
    let stdout = child.stdout.take().unwrap();
    let killed = Arc::new(Mutex::new(None));
    let killed_for_closure = killed.clone();
    let pipe = AgentPipe::with_write_bound(
        stdout,
        writer,
        move || {
            let _ = child.kill();
            let status = child.wait().map(|s| s.to_string()).unwrap_or_default();
            *killed_for_closure.lock().unwrap() = Some(status);
        },
        write_bound,
    );
    FakeSession { pipe, killed }
}

/// Spawn the fake agent with `args` and wire the client's pipe around
/// it: the child's own stdin is the writer, the write bound is the
/// production [`acp_session::WRITE_BOUND`].
fn fake_agent(dir: &std::path::Path, name: &str, args: &[&str]) -> FakeSession {
    let mut child = spawn_fake_agent(dir, name, args);
    let stdin = child.stdin.take().unwrap();
    wire_fake_agent(child, stdin, acp_session::WRITE_BOUND)
}

/// [`fake_agent`] with an explicit write bound — for the fixture
/// that rides the fake agent's own `--stall-stdin-after` (the agent
/// stops draining its stdin; the pipe fills and the WRITE stalls).
/// The huge-prompt test pays its bound exactly once, so it takes a
/// generous one.
fn fake_agent_bounded(
    dir: &std::path::Path,
    name: &str,
    args: &[&str],
    bound: Duration,
) -> FakeSession {
    let mut child = spawn_fake_agent(dir, name, args);
    let stdin = child.stdin.take().unwrap();
    wire_fake_agent(child, stdin, bound)
}

/// A writer around the child's real stdin that stalls forever once
/// the first `stall_after_flushes` sends have gone through (the
/// writer thread flushes once per send): the handshake and the task
/// prompt pass untouched, and the client's next control write — the
/// wrap-up notice, the cancels, the hand-back prompt — finds the
/// pipe wedged MID-SESSION, the exact shape of sol's overnight
/// review finding (the hard stop waiting on the channel it exists
/// to stop). Counting flushes, not polling any external signal,
/// makes the wedge deterministic: it lands exactly between the task
/// prompt and the first ladder rung, however slowly the fake agent
/// booted.
struct StallWriter {
    inner: std::process::ChildStdin,
    stall_after_flushes: usize,
    flushes: usize,
}

impl std::io::Write for StallWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.flushes >= self.stall_after_flushes {
            loop {
                std::thread::park();
            }
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let res = self.inner.flush();
        self.flushes += 1;
        res
    }
}

/// The stalled-write bound the fixtures use: generous against
/// scheduler noise on the healthy writes (a stalled write costs the
/// test this much per send, so it stays small — the huge-prompt
/// fixture below takes an explicit 2s for its single stall).
const STALL_WRITE_BOUND: Duration = Duration::from_secs(1);

/// Spawn the fake agent with a stallable stdin writer and the
/// shrunk write bound: the pipe wedges after the task prompt's
/// flush (see [`StallWriter`]) — every client control write from
/// the first ladder rung on blocks forever.
fn fake_agent_stallable(dir: &std::path::Path, name: &str, args: &[&str]) -> FakeSession {
    let mut child = spawn_fake_agent(dir, name, args);
    let stdin = child.stdin.take().unwrap();
    // Four sends precede the first rung: initialize, session/new,
    // the model selection, the task prompt.
    wire_fake_agent(
        child,
        StallWriter {
            inner: stdin,
            stall_after_flushes: 4,
            flushes: 0,
        },
        STALL_WRITE_BOUND,
    )
}

/// The recorded entries of one fake-agent run: (t, method, params).
/// A trailing line that does not parse is the kill racing the fake's
/// last append (the hard stop kills mid-write — real behavior), so
/// only the LAST line may be partial.
fn record(dir: &std::path::Path, name: &str) -> Vec<(u64, String, serde_json::Value)> {
    let text = std::fs::read_to_string(dir.join(format!("{name}-record.jsonl"))).unwrap();
    let mut out = Vec::new();
    for (i, l) in text.lines().enumerate() {
        if l.trim().is_empty() {
            continue;
        }
        let total = text.lines().count();
        let v = match serde_json::from_str::<serde_json::Value>(l) {
            Ok(v) => v,
            Err(_) if i == total - 1 => break,
            Err(e) => panic!("record line {i} does not parse ({e}): {l}"),
        };
        out.push((
            v["t"].as_u64().unwrap_or(0),
            v["method"].as_str().unwrap_or_default().to_owned(),
            v["params"].clone(),
        ));
    }
    out
}

/// The prompts the fake agent received, in order: their first text
/// block's text.
fn prompts(entries: &[(u64, String, serde_json::Value)]) -> Vec<String> {
    entries
        .iter()
        .filter(|(_, m, _)| m == "session/prompt")
        .map(|(_, _, p)| {
            p["prompt"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// The steering requests the fake agent received, in order: their
/// first prompt block's text (same shape as `prompts`, one method
/// over).
fn steers(entries: &[(u64, String, serde_json::Value)]) -> Vec<String> {
    entries
        .iter()
        .filter(|(_, m, _)| m == "_session/steering")
        .map(|(_, _, p)| {
            p["prompt"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// When the first `_session/steering` request arrived (ms since the
/// fake's start), or `u64::MAX` when none did.
fn first_steer_t(entries: &[(u64, String, serde_json::Value)]) -> u64 {
    entries
        .iter()
        .find(|(_, m, _)| m == "_session/steering")
        .map_or(u64::MAX, |(t, _, _)| *t)
}

/// The session inputs for a test: the model and cwd the CI job
/// passes, with a fast-forward ladder (seconds, not minutes).
fn inputs(ladder: acp_session::Ladder, drain: Duration) -> SessionInputs<'static> {
    SessionInputs {
        cwd: CWD,
        model: DEFAULT_MODEL,
        prompt: TASK,
        ladder,
        drain,
    }
}

/// The tee for a test: rendered lines captured in memory, the raw
/// wire lines in the log file — both assertable.
fn tee(dir: &std::path::Path, name: &str) -> (Tee, Arc<Mutex<Vec<u8>>>, std::path::PathBuf) {
    let log = dir.join(format!("{name}-agent.log"));
    let (tee, captured) = Tee::captured(Some(&log)).unwrap();
    (tee, captured, log)
}

fn trace_of(captured: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&captured.lock().unwrap()).into_owned()
}

/// A ladder with second-scale rungs: wrap-up at +1s, hand-back at
/// +3s, the deadline at +5s. The wrap-up lead (4s) is LARGER than
/// the hand-back lead (2s), as the production constants are (30m vs
/// 10m): a bigger lead fires earlier.
fn fast_ladder() -> acp_session::Ladder {
    let now = Instant::now();
    acp_session::Ladder::new(
        now,
        now + Duration::from_secs(5),
        Duration::from_secs(4),
        Duration::from_secs(2),
    )
}

/// Read the record until `want` entries with method `method` are
/// present, or 2s pass: the fake records asynchronously (its stdin
/// reader thread), so the last write can trail `run_session`'s return
/// by one poll interval.
fn settled_record(
    dir: &std::path::Path,
    name: &str,
    method: &str,
    want: usize,
) -> Vec<(u64, String, serde_json::Value)> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let entries = record(dir, name);
        let have = entries.iter().filter(|(_, m, _)| m == method).count();
        if have >= want || Instant::now() >= deadline {
            return entries;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_task_turn_answering_ends_the_session_cleanly() {
    // No rung fires: the deadline is far, the task answers at once.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let mut s = fake_agent(&dir, "graceful", &["--task-seconds", "0"]);
    let (mut tee, captured, log) = tee(&dir, "graceful");
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let sigterm = AtomicBool::new(false);
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::Answered {
            stop_reason: "end_turn".to_owned()
        }
    );
    assert_eq!(outcome.exit_code(), 0);
    // Exactly one prompt reached the agent: the task. No notice, no
    // cancel.
    let entries = record(&dir, "graceful");
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 1, "{entries:?}");
    assert_eq!(prompts[0], TASK);
    assert!(
        !entries.iter().any(|(_, m, _)| m == "session/cancel"),
        "no cancel should fire: {entries:?}"
    );
    // The trace is a readable session transcript, per-event live.
    let trace = trace_of(&captured);
    assert!(
        trace.contains(&format!(
            "start: fake-acp-agent 1, {DEFAULT_MODEL}, in {CWD}"
        )),
        "{trace}"
    );
    assert!(trace.contains("» Working on the task."), "{trace}");
    assert!(
        trace.contains("▶ bash: git log --oneline -1 (ok,"),
        "{trace}"
    );
    assert!(trace.contains("done: end_turn, 1 tool calls"), "{trace}");
    // The log file carries the rendered lines AND the raw both-way
    // ndjson transcript (the acp.jsonl discipline).
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(log_text.contains("done: end_turn"), "{log_text}");
    assert!(log_text.contains("\"jsonrpc\":\"2.0\""), "{log_text}");
    assert!(
        log_text.contains("\"method\":\"session/update\""),
        "{log_text}"
    );
    assert!(
        log_text.contains("\"method\":\"session/prompt\""),
        "{log_text}"
    );
}

#[test]
fn the_ladder_fires_wrapup_then_handback_and_the_handback_answer_ends_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task hangs; the hand-back answers in 1s.
    let mut s = fake_agent(
        &dir,
        "handback",
        &["--hang-task", "--handback-seconds", "1"],
    );
    let (mut tee, captured, _log) = tee(&dir, "handback");
    let sigterm = AtomicBool::new(false);
    let start = Instant::now();
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    let elapsed = start.elapsed();
    assert_eq!(outcome, SessionOutcome::HandedBack);
    assert_eq!(outcome.exit_code(), 0);
    // The choreography, in order: the task prompt, the wrap-up notice
    // DELIVERED INTO the running turn by _session/steering (the pin
    // refuses mid-turn session/prompt — the canary's finding), the
    // cancel, the hand-back prompt (its own turn after the cancel).
    let entries = record(&dir, "handback");
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 2, "{entries:?}");
    assert_eq!(prompts[0], TASK);
    assert!(
        prompts[1].contains("The session is out of time"),
        "{prompts:?}"
    );
    assert!(
        prompts[1].contains("what is not written within"),
        "{prompts:?}"
    );
    // The wrap-up went by steering, mid-turn: one request, carrying
    // the notice text, marked as a notice in its _meta.
    let steers = steers(&entries);
    assert_eq!(steers.len(), 1, "{entries:?}");
    assert!(
        steers[0].contains("Wrap up: this session ends in"),
        "{steers:?}"
    );
    assert!(
        steers[0].contains("/outputs/safe-outputs.jsonl"),
        "{steers:?}"
    );
    let steer_meta = entries
        .iter()
        .find(|(_, m, _)| m == "_session/steering")
        .map_or(serde_json::Value::Null, |(_, _, p)| p["_meta"].clone());
    assert_eq!(steer_meta["notice"], "wrap up", "{steer_meta:?}");
    // The rungs fired at their scheduled times, RELATIVE to each
    // other (the fake's clock starts when its own main runs, which is
    // after the client built the ladder — only differences are
    // meaningful, and the wrap-up's gap shrinks by the handshake):
    // wrap-up ~1s after the task, the hand-back ~2s after the
    // wrap-up.
    let t_task = prompts_idx_t(&entries, 0);
    let t_wrapup = first_steer_t(&entries);
    let t_cancel = entries
        .iter()
        .find(|(_, m, _)| m == "session/cancel")
        .map_or(u64::MAX, |(t, _, _)| *t);
    assert!(
        (100..=2500).contains(&(t_wrapup - t_task)),
        "wrap-up ~1s after the task: {entries:?}"
    );
    assert!(
        (1200..=3500).contains(&(t_cancel - t_wrapup)),
        "hand-back ~2s after the wrap-up: {entries:?}"
    );
    assert!(
        elapsed < Duration::from_secs(7),
        "the hand-back ended it before the deadline: {elapsed:?}"
    );
    // The trace labels each rung, the steering delivery, and the
    // cancel.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ notice to the agent (wrap up):"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the wrap up notice reached the running turn (steering)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the session is out of time: cancelling the turn"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ notice to the agent (hand back):"),
        "{trace}"
    );
    assert!(trace.contains("done: end_turn"), "{trace}");
}

fn prompts_idx_t(entries: &[(u64, String, serde_json::Value)], idx: usize) -> u64 {
    entries
        .iter()
        .filter(|(_, m, _)| m == "session/prompt")
        .nth(idx)
        .map_or(u64::MAX, |(t, _, _)| *t)
}

#[test]
fn a_non_steering_agent_refuses_the_mid_turn_notice_and_the_session_survives() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The canary's finding, pinned as the honest shape on a
    // non-steering agent: opencode 2.3.x's v1 surface refuses a
    // mid-turn session/prompt outright ("Session already has an
    // active ACP prompt"), so the wrap-up notice never reaches the
    // model during the single-turn dispatch shape. The client renders
    // the refusal, the session is unharmed, and the hand-back — a
    // cancel, then a NEW turn's prompt — is still accepted: the
    // safety mechanism does not depend on the notice.
    let mut s = fake_agent(
        &dir,
        "nosteer",
        &["--hang-task", "--handback-seconds", "1", "--no-steering"],
    );
    let (mut tee, captured, _log) = tee(&dir, "nosteer");
    let sigterm = AtomicBool::new(false);
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    assert_eq!(outcome.exit_code(), 0);
    // The wrap-up went as a queued session/prompt (the only path
    // without steering) and was refused mid-turn; the hand-back
    // prompt, after the cancel ended the turn, was accepted.
    let entries = record(&dir, "nosteer");
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 3, "{entries:?}");
    assert_eq!(prompts[0], TASK);
    assert!(
        prompts[1].contains("Wrap up: this session ends in"),
        "{prompts:?}"
    );
    assert!(
        prompts[2].contains("The session is out of time"),
        "{prompts:?}"
    );
    assert!(
        steers(&entries).is_empty(),
        "no steering was attempted: {entries:?}"
    );
    // The trace names the capability gap and the rendered refusal —
    // the exact lines the canary's post-mortem needed.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ the agent does not advertise _session/steering"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the agent refused a notice: Session already has an active ACP prompt"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ notice to the agent (hand back):"),
        "{trace}"
    );
}

#[test]
fn a_prompt_required_steering_answer_falls_back_to_a_queued_prompt() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The turn-ended race, pinned server-side (--steering-prompt-
    // required: the client believed a turn was running — its answer
    // was still in flight — while the agent's had already ended, a
    // window wire-timing wide that no test can schedule from
    // outside). The promptRequired answer fires the queued
    // session/prompt fallback: the notice still goes, as a prompt
    // turn. Here that fallback lands on the still-running (hung) task
    // turn's guard and is refused, legibly — the fallback DECISION is
    // what this pins, and the session survives either way.
    let mut s = fake_agent(
        &dir,
        "preq",
        &[
            "--hang-task",
            "--handback-seconds",
            "1",
            "--steering-prompt-required",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "preq");
    let sigterm = AtomicBool::new(false);
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    assert_eq!(outcome.exit_code(), 0);
    // The steering attempt, then the queued fallback prompt carrying
    // the same notice, refused by the still-running turn's guard —
    // and the bounded go-around: the refusal is the delivery race
    // (a turn started between the steer answer and the queued send),
    // so the notice goes around again via steering, each round
    // answered promptRequired and refused, until the bound (3
    // retries) leaves the honest loss. Then the hand-back.
    let entries = record(&dir, "preq");
    let steers = steers(&entries);
    assert_eq!(steers.len(), 4, "{entries:?}");
    assert!(
        steers[0].contains("Wrap up: this session ends in"),
        "{steers:?}"
    );
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 6, "{entries:?}");
    assert!(
        prompts[1].contains("Wrap up: this session ends in"),
        "{prompts:?}"
    );
    assert!(
        prompts[5].contains("The session is out of time"),
        "{prompts:?}"
    );
    // The trace names the fallback, each refusal's retry, and the
    // bounded honest loss the go-around ends on.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ steering did not deliver the wrap up notice (no turn running)"),
        "{trace}"
    );
    assert!(
        trace.contains("— the turn it names is the one steering targets; retrying (attempt 3)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the agent refused a notice: Session already has an active ACP prompt"),
        "{trace}"
    );
}

#[test]
fn the_deadline_without_a_handback_stops_the_session_with_124() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task hangs AND the hand-back hangs: nothing answers.
    let mut s = fake_agent(&dir, "timeout", &["--hang-task", "--hang-prompts"]);
    let (mut tee, captured, log) = tee(&dir, "timeout");
    let sigterm = AtomicBool::new(false);
    let start = Instant::now();
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    let elapsed = start.elapsed();
    // Timeout without hand-back: upstream's exit 124.
    assert_eq!(outcome, SessionOutcome::StoppedAtDeadline);
    assert_eq!(outcome.exit_code(), 124);
    // It ended AT the deadline, not before: the hand-back got its
    // window.
    assert!(
        elapsed >= Duration::from_secs(4),
        "the hard stop waited for the deadline: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(9), "{elapsed:?}");
    // The record shows the whole choreography ran: the task, the
    // wrap-up notice (by steering, mid-turn), the hand-back prompt —
    // and at least the hand-back's cancel. The hard stop's own final
    // cancel is written to the wire but the kill races the fake's
    // record append (its last line may be the truncated entry), so
    // THAT half of the drain-then-kill ordering is asserted from the
    // client's own log below, where the outgoing lines are recorded
    // race-free.
    let entries = record(&dir, "timeout");
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 2, "{entries:?}");
    assert_eq!(steers(&entries).len(), 1, "{entries:?}");
    let cancels: Vec<u64> = entries
        .iter()
        .filter(|(_, m, _)| m == "session/cancel")
        .map(|(t, _, _)| *t)
        .collect();
    assert!(!cancels.is_empty(), "the hand-back's cancel: {entries:?}");
    // Drain-then-kill ordering, from the client's own wire log: the
    // hand-back prompt was sent, THEN the hard stop's cancel, THEN
    // the kill.
    let log_text = std::fs::read_to_string(&log).unwrap();
    let handback_at = log_text
        .find("\"method\":\"session/prompt\"")
        .and_then(|at| log_text[at..].find("out of time").map(|o| at + o))
        .expect("the hand-back prompt is in the wire log");
    let last_cancel_at = log_text
        .rfind("\"method\":\"session/cancel\"")
        .expect("the hard stop's cancel is in the wire log");
    assert!(
        handback_at < last_cancel_at,
        "the hard stop's cancel came after the hand-back prompt"
    );
    // The kill: the ssh-child half of the hard stop ran (the child
    // died by signal, as a killed child does on unix).
    let killed = s.killed.lock().unwrap().clone();
    assert!(killed.is_some(), "the agent child was killed");
    assert!(killed.unwrap().contains("signal"), "killed by signal");
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ deadline reached: stopping the session (no hand-back; exit 124)"),
        "{trace}"
    );
}

#[test]
fn sigterm_runs_the_compressed_drain_and_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task hangs; the drain prompt answers in 1s.
    let mut s = fake_agent(&dir, "sigterm", &["--hang-task"]);
    let (mut tee, captured, _log) = tee(&dir, "sigterm");
    let sigterm = Arc::new(AtomicBool::new(false));
    // The runner's cancellation lands mid-task (after 1s).
    let flag = sigterm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        flag.store(true, Ordering::Relaxed);
    });
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    // A 3s drain window.
    let outcome = acp_session::run_session(
        &inputs(ladder, Duration::from_secs(3)),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    // The client exits 0 from the drain; the job's own status is the
    // runner's call (§4.3).
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: true }
    );
    assert_eq!(outcome.exit_code(), 0);
    // The record: the task prompt, the cancel, the drain prompt (which
    // names the outputs path), the close-out cancel.
    let entries = settled_record(&dir, "sigterm", "session/cancel", 2);
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 2, "{entries:?}");
    assert_eq!(prompts[0], TASK);
    assert!(prompts[1].contains("being cancelled"), "{prompts:?}");
    assert!(
        prompts[1].contains("/outputs/safe-outputs.jsonl"),
        "{prompts:?}"
    );
    let cancels = entries
        .iter()
        .filter(|(_, m, _)| m == "session/cancel")
        .count();
    assert_eq!(
        cancels, 2,
        "the drain's cancel and the close-out's: {entries:?}"
    );
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ SIGTERM: the runner is cancelling the job"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ notice to the agent (cancellation):"),
        "{trace}"
    );
}

#[test]
fn permission_requests_are_answered_allow_once() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task asks permission, then answers.
    let mut s = fake_agent(&dir, "perm", &["--task-seconds", "0", "--ask-permission"]);
    let (mut tee, _captured, _log) = tee(&dir, "perm");
    let sigterm = AtomicBool::new(false);
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::Answered {
            stop_reason: "end_turn".to_owned()
        }
    );
    // The fake agent records the client's response to its permission
    // ask: the allow-once option was selected (the one-shot run's
    // posture — the seat config and the sandbox are the boundary).
    let entries = settled_record(&dir, "perm", "response", 1);
    let response = entries
        .iter()
        .find(|(_, m, _)| m == "response")
        .map(|(_, _, p)| p.clone())
        .expect("the permission response was recorded");
    assert_eq!(response["outcome"]["optionId"], "allow-once", "{response}");
}

#[test]
fn permission_requests_pick_allow_once_whatever_the_order() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The agent lists allow_always FIRST: ordering must not win a
    // session-persistent grant — the first allow_once is selected
    // wherever it sits in the list.
    let mut s = fake_agent(
        &dir,
        "perm-od",
        &[
            "--task-seconds",
            "0",
            "--permission-options",
            "allow_always,allow_once",
        ],
    );
    let (mut tee, _captured, _log) = tee(&dir, "perm-od");
    let sigterm = AtomicBool::new(false);
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::Answered {
            stop_reason: "end_turn".to_owned()
        }
    );
    let entries = settled_record(&dir, "perm-od", "response", 1);
    let response = entries
        .iter()
        .find(|(_, m, _)| m == "response")
        .map(|(_, _, p)| p.clone())
        .expect("the permission response was recorded");
    assert_eq!(response["outcome"]["optionId"], "allow-once", "{response}");
}

#[test]
fn permission_requests_with_no_one_shot_allow_are_declined() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The ask offers only a persistent allow plus a one-shot reject:
    // declined through the protocol's deny shape (reject_once), with
    // a trace line naming why.
    let mut s = fake_agent(
        &dir,
        "perm-no-1s",
        &[
            "--task-seconds",
            "0",
            "--permission-options",
            "allow_always,reject_once",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "perm-no-1s");
    let sigterm = AtomicBool::new(false);
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::Answered {
            stop_reason: "end_turn".to_owned()
        }
    );
    let entries = settled_record(&dir, "perm-no-1s", "response", 1);
    let response = entries
        .iter()
        .find(|(_, m, _)| m == "response")
        .map(|(_, _, p)| p.clone())
        .expect("the permission response was recorded");
    assert_eq!(response["outcome"]["optionId"], "reject-once", "{response}");
    let trace = trace_of(&captured);
    assert!(
        trace.contains("no allow-once option was declined"),
        "{trace}"
    );
}

#[test]
fn permission_requests_with_only_persistent_allows_answer_cancelled() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The ask offers ONLY allow_always — no one-shot allow and no
    // reject to select either: the schema's one remaining
    // non-approval outcome is cancelled (an agent must not treat it
    // as approval), and the trace still names why.
    let mut s = fake_agent(
        &dir,
        "perm-stuck",
        &[
            "--task-seconds",
            "0",
            "--permission-options",
            "allow_always",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "perm-stuck");
    let sigterm = AtomicBool::new(false);
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::Answered {
            stop_reason: "end_turn".to_owned()
        }
    );
    let entries = settled_record(&dir, "perm-stuck", "response", 1);
    let response = entries
        .iter()
        .find(|(_, m, _)| m == "response")
        .map(|(_, _, p)| p.clone())
        .expect("the permission response was recorded");
    assert_eq!(response["outcome"]["outcome"], "cancelled", "{response}");
    let trace = trace_of(&captured);
    assert!(
        trace.contains("no allow-once option was declined"),
        "{trace}"
    );
}

#[test]
fn sigterm_during_the_hand_back_protects_its_window() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task hangs; the hand-back answers 2s after it starts. The
    // signal lands BETWEEN the hand-back firing (+2s) and its answer
    // (+4s): the phase is HandBack, and the signal must not truncate
    // the race to zero — the hand-back turn keeps its window and is
    // recorded as answered when it does.
    let mut s = fake_agent(&dir, "sig-hb", &["--hang-task", "--handback-seconds", "2"]);
    let (mut tee, captured, _log) = tee(&dir, "sig-hb");
    let sigterm = Arc::new(AtomicBool::new(false));
    let flag = sigterm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2700));
        flag.store(true, Ordering::Relaxed);
    });
    // wrap-up +1s, hand-back +2s, deadline +6s; the drain window the
    // signal may wait is 3s.
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_secs(6),
        Duration::from_secs(5),
        Duration::from_secs(4),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, Duration::from_secs(3)),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    // Exit 0 with the hand-back answered under the protected window
    // (NOT CancelledByRunner{handed_back:false} at zero window).
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: true }
    );
    assert_eq!(outcome.exit_code(), 0);
    // The full choreography ran: task, wrap-up (by steering), the
    // hand-back prompt — and the hand-back prompt was answered (the
    // fake only answers it once the turn's due time passed, so an
    // answer at all proves the window outlived the signal).
    let entries = settled_record(&dir, "sig-hb", "session/cancel", 1);
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 2, "{entries:?}");
    assert_eq!(steers(&entries).len(), 1, "{entries:?}");
    assert!(
        prompts[1].contains("The session is out of time"),
        "{prompts:?}"
    );
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ SIGTERM: the runner is cancelling the job — the hand-back is already"),
        "{trace}"
    );
}

#[test]
fn sigterm_during_the_hand_back_waits_the_bounded_window_when_it_never_answers() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // Nothing ever answers. The signal lands during the hand-back
    // phase (+2.7s); the client waits the bounded window (drain=3s
    // capped by the deadline) before closing out — NOT an immediate
    // zero-window cancel.
    let mut s = fake_agent(&dir, "sig-hb2", &["--hang-task", "--hang-prompts"]);
    let (mut tee, _captured, _log) = tee(&dir, "sig-hb2");
    let sigterm = Arc::new(AtomicBool::new(false));
    let flag = sigterm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2700));
        flag.store(true, Ordering::Relaxed);
    });
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_secs(8),
        Duration::from_secs(7),
        Duration::from_secs(6),
    );
    let start = Instant::now();
    let outcome = acp_session::run_session(
        &inputs(ladder, Duration::from_secs(3)),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: false }
    );
    assert_eq!(outcome.exit_code(), 0);
    // The window was honored: the client waited past the signal
    // (2.7s) plus most of the 3s drain before closing out — and
    // never reached the 8s deadline (the drain, not the ladder, was
    // the bound).
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_secs(5),
        "the hand-back window outlived the signal: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "the drain bounded the wait before the deadline: {elapsed:?}"
    );
}

#[test]
fn sigterm_during_the_handshake_cancels_with_exit_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The signal is already set when the session starts: the
    // handshake's pump sees it before any answer, and the design's
    // §4.3 exit-0 cancellation applies even before the session
    // opened — a client failure (exit 1) would misattribute the
    // runner's cancellation to the agent.
    let mut s = fake_agent(&dir, "sig-init", &[]);
    let (mut tee, captured, _log) = tee(&dir, "sig-init");
    // Let the fake boot far enough to open its record (the client
    // gives up in milliseconds — the pre-set signal kills the child
    // before its main() would otherwise run).
    let record_path = dir.join("sig-init-record.jsonl");
    let boot = Instant::now();
    while !record_path.exists() && boot.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let sigterm = AtomicBool::new(true);
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: false }
    );
    assert_eq!(outcome.exit_code(), 0);
    // No task prompt ever reached the agent: there was no session.
    let entries = record(&dir, "sig-init");
    assert!(
        !entries.iter().any(|(_, m, _)| m == "session/prompt"),
        "{entries:?}"
    );
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ SIGTERM: the runner is cancelling the job before the session opened"),
        "{trace}"
    );
}

// --- The write bound (sol's overnight review pass 3, the deadline
// --- HIGH): a stalled agent stdin must cost the bound, never the
// --- loop — the deadline and the SIGTERM drain enforce, the kill
// --- chain completes.

#[test]
fn a_stalled_agent_stdin_fails_the_prompt_send_within_the_bound() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The wedged-VM fixture: the fake answers the three handshake
    // lines, then never drains its stdin again (--stall-stdin-after
    // 3 — the pipe stays open, just never read). The task prompt is
    // larger than any OS pipe buffer (64KiB on Linux, 16KiB on
    // macOS), so its write fills the buffer and stalls: the client
    // must fail the send within the write bound. The old code sat in
    // write_all forever — the deadline path could not even run. The
    // bound is generous (2s) because the only write that may hit it
    // is the stalled one; the healthy handshake writes ride it too
    // and must never come near it under load.
    let mut s = fake_agent_bounded(
        &dir,
        "wstall",
        &["--stall-stdin-after", "3"],
        Duration::from_secs(2),
    );
    let (mut tee, captured, _log) = tee(&dir, "wstall");
    let sigterm = AtomicBool::new(false);
    let big_task = format!("Fix the thing. {}", "x".repeat(262_144));
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_hours(1),
        Duration::from_mins(30),
        Duration::from_mins(10),
    );
    let inputs = SessionInputs {
        cwd: CWD,
        model: DEFAULT_MODEL,
        prompt: &big_task,
        ladder,
        drain: DEFAULT_DRAIN,
    };
    let start = Instant::now();
    let outcome = acp_session::run_session(&inputs, &mut s.pipe, &sigterm, &mut tee);
    let elapsed = start.elapsed();
    assert_eq!(
        outcome,
        SessionOutcome::Failed("cannot send the task prompt".to_owned()),
        "{outcome:?}"
    );
    // Within the bound (plus slack), not the deadline: the stalled
    // write is what ended the session, and the bound is what freed
    // the loop.
    assert!(
        elapsed < Duration::from_secs(5),
        "the stalled send cost the bound, not the job: {elapsed:?}"
    );
    // The trace names the stall.
    let trace = trace_of(&captured);
    assert!(trace.contains("cannot send session/prompt"), "{trace}");
    assert!(trace.contains("stalled"), "{trace}");
    // The handshake DID complete (the fixture answered three lines
    // before wedging) and the task prompt never landed.
    let entries = record(&dir, "wstall");
    assert!(
        entries.iter().any(|(_, m, _)| m == "session/new"),
        "the handshake completed before the wedge: {entries:?}"
    );
    assert!(
        !entries.iter().any(|(_, m, _)| m == "session/prompt"),
        "the stalled prompt never reached the agent: {entries:?}"
    );
    // The kill chain completes despite the stall: the writer thread
    // is abandoned (still stuck in the write), the child is killed
    // by the hard stop, and the client had already returned.
    drop(s.pipe);
    let killed = s.killed.lock().unwrap().clone();
    assert!(
        killed.is_some(),
        "the agent child was killed despite the stalled write"
    );
    assert!(killed.unwrap().contains("signal"), "killed by signal");
}

#[test]
fn the_deadline_stops_and_kills_despite_a_stalled_control_write() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task turn hangs; the pipe wedges right after the task
    // prompt's flush (the stallable writer): every later control
    // write — the wrap-up notice, the cancels, the hand-back prompt
    // — blocks forever. The deadline must still fire, the hard stop
    // must still kill, and the session must still end 124: the
    // write bound frees the loop, and the kill chain never waits on
    // the write. The old code sat in the wrap-up notice's write_all
    // and never reached the deadline at all — the review's finding,
    // verbatim.
    let mut s = fake_agent_stallable(&dir, "wstop", &["--hang-task"]);
    let (mut tee, captured, _log) = tee(&dir, "wstop");
    let sigterm = AtomicBool::new(false);
    let start = Instant::now();
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    let elapsed = start.elapsed();
    assert_eq!(outcome, SessionOutcome::StoppedAtDeadline);
    assert_eq!(outcome.exit_code(), 124);
    // The deadline still ruled: the session ran to its ladder
    // deadline (+5s) plus the bounded control writes — not forever
    // (the old hang), and not before the deadline either.
    assert!(
        elapsed >= Duration::from_secs(4),
        "the deadline was still enforced: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(16),
        "the stalled writes cost only their bounds: {elapsed:?}"
    );
    // The kill chain completed despite the stalled writer thread.
    let killed = s.killed.lock().unwrap().clone();
    assert!(
        killed.is_some(),
        "the hard stop killed the agent despite the stalled pipe"
    );
    assert!(killed.unwrap().contains("signal"), "killed by signal");
    // The trace names the deadline, the stalled sends, and the stop
    // that did not wait on them.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ deadline reached: stopping the session"),
        "{trace}"
    );
    assert!(trace.contains("cannot send"), "{trace}");
    assert!(trace.contains("stalled"), "{trace}");
    assert!(trace.contains("stopping anyway"), "{trace}");
    // Only the task prompt reached the agent: every control write
    // after the wedge was abandoned, so the fake never saw a cancel
    // or a notice.
    let entries = record(&dir, "wstop");
    let prompts = prompts(&entries);
    assert_eq!(prompts, vec![TASK.to_owned()], "{entries:?}");
    assert!(
        !entries.iter().any(|(_, m, _)| m == "session/cancel"),
        "no stalled cancel ever landed: {entries:?}"
    );
}

#[test]
fn sigterm_drains_and_closes_out_despite_a_stalled_write() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The SIGTERM path under the same wedge: the compressed drain's
    // writes (the cancel, the drain prompt, the close-out cancel)
    // all hit the bound and are abandoned — named in the trace —
    // while the drain window still waits its bounded course and the
    // client closes out exit 0. The signal path is as free of the
    // stalled channel as the deadline path.
    let mut s = fake_agent_stallable(&dir, "wsig", &["--hang-task"]);
    let (mut tee, captured, _log) = tee(&dir, "wsig");
    let sigterm = Arc::new(AtomicBool::new(false));
    // The runner's cancellation lands mid-task (after 1s).
    let flag = sigterm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        flag.store(true, Ordering::Relaxed);
    });
    // A close deadline caps the cancel grace (the fake cannot
    // answer a cancel it never receives, so the grace would
    // otherwise run its full 30s).
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_secs(4),
        Duration::from_secs(3),
        Duration::from_secs(2),
    );
    let start = Instant::now();
    let outcome = acp_session::run_session(
        &inputs(ladder, Duration::from_secs(2)),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    let elapsed = start.elapsed();
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: false }
    );
    assert_eq!(outcome.exit_code(), 0);
    // Bounded: the grace (capped by the 4s deadline) plus the
    // drain window plus each abandoned write's bound — never the
    // old forever.
    assert!(
        elapsed < Duration::from_secs(16),
        "the stalled drain cost only its bounds: {elapsed:?}"
    );
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ SIGTERM: the runner is cancelling the job"),
        "{trace}"
    );
    assert!(trace.contains("stalled"), "{trace}");
    assert!(trace.contains("closing out anyway"), "{trace}");
}

// --- The CI closing budget: the wiring's arithmetic, executed from
// --- the real .gitlab-ci.yml (the source-reading pin pattern from
#[test]
fn the_refused_queued_notice_retries_through_steering_and_delivers() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The Dec 6 demo's delivery race, scripted end to end
    // (--steering-prompt-required-once): the first steer answers
    // promptRequired, the queued fallback hits the running turn's
    // guard and is refused — and the refusal is exactly the state
    // the steering path targets, so the bounded go-around sends the
    // notice around again and the second steer delivers it
    // (`injected`). The wrap-up notice REACHES the running turn,
    // which no run had done before the retry existed.
    let mut s = fake_agent(
        &dir,
        "rrace",
        &[
            "--hang-task",
            "--handback-seconds",
            "1",
            "--steering-prompt-required-once",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "rrace");
    let sigterm = AtomicBool::new(false);
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    assert_eq!(outcome.exit_code(), 0);
    let entries = record(&dir, "rrace");
    // Two steering requests: the raced one, and the retry that
    // delivered.
    let steers = steers(&entries);
    assert_eq!(steers.len(), 2, "{entries:?}");
    // Three prompts: the task, the refused queued fallback, and the
    // hand-back.
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 3, "{entries:?}");
    // The trace names the race and the delivery.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ steering did not deliver the wrap up notice (no turn running)"),
        "{trace}"
    );
    assert!(
        trace.contains("— the turn it names is the one steering targets; retrying (attempt 1)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the wrap up notice reached the running turn (steering)"),
        "{trace}"
    );
}

#[test]
fn a_refusal_inside_the_hand_back_window_does_not_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The phase-boundary interleaving (a past review): the queued
    // wrap-up's refusal is HELD by the fake agent until the cancel,
    // so it is pumped inside the hand-back's grace window — exactly
    // where an unguarded retry would steer the wrap-up text into
    // the hand-back turn. The flush + phase guard make it the
    // honest loss instead: the refusal line, no retry, and the
    // hand-back turn answers cleanly.
    let mut s = fake_agent(
        &dir,
        "hbr",
        &[
            "--hang-task",
            "--handback-seconds",
            "1",
            "--steering-prompt-required",
            "--refuse-queued-after-cancel",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "hbr");
    let sigterm = AtomicBool::new(false);
    let outcome = acp_session::run_session(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    assert_eq!(outcome.exit_code(), 0);
    let entries = record(&dir, "hbr");
    // ONE steer only (the initial, promptRequired) — the held
    // refusal fired inside the grace pump and did NOT go around.
    let steers = steers(&entries);
    assert_eq!(steers.len(), 1, "{entries:?}");
    // Prompts: the task, the refused queued notice, the hand-back.
    let prompts = prompts(&entries);
    assert_eq!(prompts.len(), 3, "{entries:?}");
    // The trace: the fallback line, the (late) refusal as the
    // honest loss, and NO retry line.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ steering did not deliver the wrap up notice (no turn running)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the agent refused a notice: Session already has an active ACP prompt"),
        "{trace}"
    );
    assert!(
        !trace.contains("retrying"),
        "the refusal inside the hand-back window must not retry: {trace}"
    );
}

#[test]
fn a_refusal_inside_the_drain_window_does_not_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The DRAIN-window interleaving — the belt-only pin the !115
    // review asked for: sigterm_drain does NOT change the phase
    // (still Task), so the Phase::Task guard would let the retry
    // through — the STASH FLUSH is the only protection in this
    // window. The knob holds the queued notice's refusal until the
    // cancel the drain itself sends, so it is pumped inside the
    // drain's line loop with the stash already flushed: the honest
    // loss, never a retry into the drain turn.
    let mut s = fake_agent(
        &dir,
        "sig-dr",
        &[
            "--hang-task",
            "--handback-seconds",
            "1",
            "--steering-prompt-required",
            "--refuse-queued-after-cancel",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "sig-dr");
    let sigterm = Arc::new(AtomicBool::new(false));
    let flag = sigterm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        flag.store(true, Ordering::Relaxed);
    });
    // wrap-up +1s (the steer + queued refusal fire before the
    // signal), SIGTERM +1.5s (inside the task phase — the drain
    // path, not hand-back), deadline +6s, drain 3s.
    let now = Instant::now();
    let ladder = acp_session::Ladder::new(
        now,
        now + Duration::from_secs(6),
        Duration::from_secs(5),
        Duration::from_secs(4),
    );
    let outcome = acp_session::run_session(
        &inputs(ladder, Duration::from_secs(3)),
        &mut s.pipe,
        &sigterm,
        &mut tee,
    );
    assert_eq!(
        outcome,
        SessionOutcome::CancelledByRunner { handed_back: true }
    );
    assert_eq!(outcome.exit_code(), 0);
    // One steer (the initial promptRequired); no retry went around.
    let entries = record(&dir, "sig-dr");
    let steers = steers(&entries);
    assert_eq!(steers.len(), 1, "{entries:?}");
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ steering did not deliver the wrap up notice (no turn running)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the agent refused a notice: Session already has an active ACP prompt"),
        "{trace}"
    );
    assert!(
        !trace.contains("retrying"),
        "the refusal inside the drain window must not retry (the flush is the only guard): {trace}"
    );
}

// --- The steering relay (attach.md §5.4, slice 4)
//
// The HTTP read is scripted (SteerSource is the seam the unit side
// of the crate already owns); everything downstream of it — the
// selection, the bounds, the delivery through the REAL notice
// machinery, the fallback, the transcript records, the phase
// discipline — is the production loop under test.

/// The scripted notes read: answer the script's pages front to
/// back, then repeat the LAST answer forever (the live endpoint
/// answers the same newest page on every poll — the always-repeat
/// is what the cross-poll dedupe fixtures exercise; a down forge
/// repeats its failure the same way).
struct ScriptedNotes {
    answers: std::collections::VecDeque<Result<Vec<lrd::gitlab::IssueNote>, String>>,
    last: Option<Result<Vec<lrd::gitlab::IssueNote>, String>>,
}

impl ScriptedNotes {
    /// Answer with `page` on the first poll and on every poll after
    /// it (the live endpoint's shape: one newest page, every time).
    fn repeating(page: Vec<lrd::gitlab::IssueNote>) -> Self {
        Self {
            answers: [Ok(page)].into_iter().collect(),
            last: None,
        }
    }

    /// Answer `Err(why)` on the first poll and forever after: a
    /// gitlab.com that is down for the whole run.
    fn always_failing(why: &str) -> Self {
        Self {
            answers: [Err(why.to_owned())].into_iter().collect(),
            last: None,
        }
    }
}

impl lrd::acp_session::SteerSource for ScriptedNotes {
    fn notes(&mut self, _project: &str, _iid: u64) -> Result<Vec<lrd::gitlab::IssueNote>, String> {
        match self.answers.pop_front() {
            Some(answer) => {
                self.last = Some(answer.clone());
                answer
            }
            None => self.last.clone().unwrap_or_else(|| Ok(Vec::new())),
        }
    }
}

/// One fixture note: an operator comment dated safely after the
/// relay's own start (the selection boundary is unit-tested; the
/// fixtures must not race it).
fn relay_note(id: u64, body: &str) -> lrd::gitlab::IssueNote {
    lrd::gitlab::IssueNote {
        id,
        body: body.to_owned(),
        author: "op".to_owned(),
        created_at: SystemTime::now() + Duration::from_hours(1),
        system: false,
    }
}

/// An armed relay over a scripted source, at the fixture cadence
/// (CI's 45s cannot be waited on; the plan order and the dedupe are
/// unaffected by the cadence).
fn fixture_relay(source: ScriptedNotes) -> lrd::acp_session::Steering {
    lrd::acp_session::Steering::with_cadence(
        Box::new(source),
        "group/proj",
        315_570_131,
        SystemTime::now(),
        Duration::from_millis(150),
    )
}

/// The record's `_session/steering` entries carrying the issue-note
/// label (`_meta.notice`), in order.
fn issue_note_steers(entries: &[(u64, String, serde_json::Value)]) -> Vec<(u64, String)> {
    entries
        .iter()
        .filter(|(_, m, p)| m == "_session/steering" && p["_meta"]["notice"] == "issue note")
        .map(|(t, _, p)| {
            (
                *t,
                p["prompt"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

/// The record's `session/prompt` entries carrying the issue-note
/// label (the queued fallback's turns), in order.
fn issue_note_prompts(entries: &[(u64, String, serde_json::Value)]) -> Vec<String> {
    entries
        .iter()
        .filter(|(_, m, p)| m == "session/prompt" && p["_meta"]["notice"] == "issue note")
        .map(|(_, _, p)| {
            p["prompt"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[test]
fn an_issue_note_is_delivered_mid_turn_by_steering_and_dedupes_across_polls() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // The task hangs (the note must steer INTO the running turn);
    // the hand-back answers in 1s, as the ladder fixtures do.
    let mut s = fake_agent(&dir, "relay", &["--hang-task", "--handback-seconds", "1"]);
    let (mut tee, captured, log) = tee(&dir, "relay");
    let sigterm = AtomicBool::new(false);
    // EVERY poll answers the same page (the live endpoint's shape):
    // the first delivers, the rest must dedupe against the seen
    // set — one note id, one steering request, for the whole run.
    let page = vec![relay_note(4, "Take the left fork at the corral.")];
    let relay = fixture_relay(ScriptedNotes::repeating(page));
    let outcome = acp_session::run_session_with(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
        Some(relay),
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    // Wait for the wrap-up's steering request and the note's (both
    // ride _session/steering into the hung turn).
    let entries = settled_record(&dir, "relay", "_session/steering", 2);
    let steered = issue_note_steers(&entries);
    assert_eq!(steered.len(), 1, "{entries:?}");
    let (t_note, text) = &steered[0];
    assert!(
        text.starts_with("[lrd session notice] An operator posted a comment on this run's issue"),
        "{text}"
    );
    assert!(text.contains("(group/proj#315570131)"), "{text}");
    assert!(text.contains("Verbatim, from op:"), "{text}");
    assert!(
        text.ends_with("Take the left fork at the corral."),
        "{text}"
    );
    // Task-phase only: the delivery precedes the cancel that opens
    // the hand-back (both timestamps are the fake's one clock).
    let t_cancel = entries
        .iter()
        .find(|(_, m, _)| m == "session/cancel")
        .map_or(u64::MAX, |(t, _, _)| *t);
    assert!(t_note < &t_cancel, "{entries:?}");
    // No queued fallback fired for the note (the turn was running).
    assert!(issue_note_prompts(&entries).is_empty(), "{entries:?}");
    // The trace: the banner, the delivered notice line, the
    // steering verdict, and the end-of-run tally.
    let trace = trace_of(&captured);
    assert!(
        trace.contains("steering relay: watching group/proj#315570131 for operator notes"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ notice to the agent (issue note):"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ the issue note notice reached the running turn (steering)"),
        "{trace}"
    );
    assert!(
        trace.contains("steering relay: 1 operator note(s) delivered, 0 refused by a bound"),
        "{trace}"
    );
    // The transcript (the log's raw wire lines): the delivery is
    // recorded by the real steering request AND by the relay's own
    // per-note event, marker and all.
    let transcript = std::fs::read_to_string(&log).unwrap();
    assert!(
        transcript.contains("\"lrd\":\"steering\",\"event\":\"deliver\""),
        "{transcript}"
    );
    assert!(transcript.contains("\"note\":4"), "{transcript}");
    assert!(
        transcript.contains("\"marker\":\"[lrd session notice]\""),
        "{transcript}"
    );
}

#[test]
fn an_over_length_issue_note_is_refused_whole_and_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let mut s = fake_agent(
        &dir,
        "relay-long",
        &["--hang-task", "--handback-seconds", "1"],
    );
    let (mut tee, captured, log) = tee(&dir, "relay-long");
    let sigterm = AtomicBool::new(false);
    // One note at MAX+1 characters: refused whole — never truncated,
    // never delivered — and the refusal recorded in the transcript.
    let long_body = "l".repeat(lrd::acp_session::MAX_STEER_NOTE_CHARS + 1);
    let page = vec![relay_note(1, &long_body)];
    let relay = fixture_relay(ScriptedNotes::repeating(page));
    let outcome = acp_session::run_session_with(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
        Some(relay),
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    let entries = settled_record(&dir, "relay-long", "session/prompt", 2);
    assert!(issue_note_steers(&entries).is_empty(), "{entries:?}");
    assert!(issue_note_prompts(&entries).is_empty(), "{entries:?}");
    // The trace's cut line stays in the first 200 characters (the
    // full why rides the wire event below).
    let trace = trace_of(&captured);
    assert!(
        trace.contains(
            "⚠ steering relay: refusing note 1 — over the length bound: 8001 \
                        characters > 8000"
        ),
        "{trace}"
    );
    assert!(
        trace.contains("steering relay: 0 operator note(s) delivered, 1 refused by a bound"),
        "{trace}"
    );
    // The transcript's refusal event: the why states the policy.
    let transcript = std::fs::read_to_string(&log).unwrap();
    assert!(
        transcript.contains("\"lrd\":\"steering\",\"event\":\"refuse\""),
        "{transcript}"
    );
    assert!(
        transcript.contains(
            "over the length bound: 8001 characters > 8000 — refused whole, \
                             not truncated"
        ),
        "{transcript}"
    );
    assert!(
        !transcript.contains(&format!("\"body\":\"{long_body}")),
        "the refused note's text never rides any wire line: {transcript}"
    );
}

#[test]
fn three_consecutive_failed_reads_disable_the_relay_and_never_harm_the_session() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let mut s = fake_agent(
        &dir,
        "relay-down",
        &["--hang-task", "--handback-seconds", "1"],
    );
    let (mut tee, captured, _log) = tee(&dir, "relay-down");
    let sigterm = AtomicBool::new(false);
    // A gitlab.com that is down for the whole run: three reads
    // fail, the relay quiets, and the session's own end is exactly
    // what it would have been without a relay.
    let outage = "simulated gitlab.com outage";
    let source = ScriptedNotes::always_failing(outage);
    let relay = fixture_relay(source);
    let outcome = acp_session::run_session_with(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
        Some(relay),
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    let entries = settled_record(&dir, "relay-down", "session/prompt", 2);
    assert!(issue_note_steers(&entries).is_empty(), "{entries:?}");
    let trace = trace_of(&captured);
    assert!(
        trace.contains("⚠ steering relay: the issue read failed (attempt 1/3)"),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ steering relay: the issue read failed (attempt 2/3)"),
        "{trace}"
    );
    assert!(
        trace.contains(
            "3 consecutive issue reads failed — giving up for the rest of the run \
                        (simulated gitlab.com outage)"
        ),
        "{trace}"
    );
    // No fourth attempt line: after the budget, silence.
    assert!(!trace.contains("attempt 3/3"), "{trace}");
    assert!(
        trace.contains("steering relay: disabled (3 consecutive issue reads failed)"),
        "{trace}"
    );
}

#[test]
fn an_issue_note_falls_back_to_a_queued_prompt_and_never_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    // --steering-prompt-required: the fake answers promptRequired to
    // every steering request (the turn-ended race, pinned), so the
    // issue note's steering attempt falls back to the queued prompt —
    // which the fake refuses mid-turn (the pin's active-prompt
    // guard). For an issue note that is the honest LOSS, once: the
    // wrap-up's bounded retry is wrap-up's; a note is prompt data.
    let mut s = fake_agent(
        &dir,
        "relay-pq",
        &[
            "--hang-task",
            "--handback-seconds",
            "1",
            "--steering-prompt-required",
        ],
    );
    let (mut tee, captured, _log) = tee(&dir, "relay-pq");
    let sigterm = AtomicBool::new(false);
    let page = vec![relay_note(
        9,
        "Check the register ordering before you commit.",
    )];
    let relay = fixture_relay(ScriptedNotes::repeating(page));
    let outcome = acp_session::run_session_with(
        &inputs(fast_ladder(), DEFAULT_DRAIN),
        &mut s.pipe,
        &sigterm,
        &mut tee,
        Some(relay),
    );
    assert_eq!(outcome, SessionOutcome::HandedBack);
    // The queued fallback fired ONCE for the note: one steering
    // attempt, one queued prompt, no retry loop (the wrap-up's own
    // dance is its own; the dedupe keeps the note out of later
    // polls).
    let entries = settled_record(&dir, "relay-pq", "session/cancel", 1);
    let steered = issue_note_steers(&entries);
    let queued = issue_note_prompts(&entries);
    assert_eq!(steered.len(), 1, "{entries:?}");
    assert_eq!(queued.len(), 1, "{entries:?}");
    assert!(
        queued[0].contains("Check the register ordering before you commit."),
        "{queued:?}"
    );
    let trace = trace_of(&captured);
    assert!(
        trace.contains(
            "⚠ steering did not deliver the issue note notice (no turn running) — queueing it as \
             a prompt"
        ),
        "{trace}"
    );
    assert!(
        trace.contains("⚠ a request to the agent failed: Session already has an active ACP prompt"),
        "{trace}"
    );
    // The retry budget is the wrap-up's alone.
    for line in trace.lines() {
        if line.contains("retrying (attempt") {
            assert!(
                line.contains("wrap up"),
                "an issue note must not retry: {line}"
            );
        }
    }
    assert!(
        trace.contains("steering relay: 1 operator note(s) delivered, 0 refused by a bound"),
        "{trace}"
    );
}
