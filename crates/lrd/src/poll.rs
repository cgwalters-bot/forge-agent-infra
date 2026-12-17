//! The launch poller (`lrd poll`): scan the checked-in list of
//! admitted user repositories for issues asking for a launch, and
//! for a launch, and dispatch each as a run targeted back at that
//! issue — hub-caused, exactly as `agent-dispatch.sh --project …
//! --issue …` does, with the launch-default one-comment narrowing.
//!
//! Trust shape (a past review's acceptance lines, recorded on #36):
//!
//! * **Hub-side state, never issue notes as authority**: the launch
//!   record is a JSONL file this repo owns (`poll-runs.jsonl`),
//!   appended by the poller itself — anyone who can comment on a
//!   user repo can neither forge nor suppress a launch.
//! * **The scan list is the admission boundary**: a checked-in
//!   config naming the admitted repositories, their marker label,
//!   and the caps — narrower than the bounds' `users/*` globs by
//!   construction, and never group discovery.
//! * **Rate/spend bounds**: a per-issuer daily cap and a global
//!   in-flight cap, both computed from the poller's own records;
//!   the schedule period is the throughput bound.
//! * **Dry-run by default**: the dispatch (and the launched
//!   comment) is gated on the exact string `--apply`, the
//!   reconcile job's mutation-gate pattern — a scheduled pass with
//!   no flag plans and reports, never spends. **The apply leg**
//!   (wired): `POLL_DISPATCH_TOKEN` (a hub project access token,
//!   Maintainer role, api scope — issue #36's credential decision,
//!   owner-minted, scoped to the poll job's environment) creates
//!   the pipeline; the issue's text is guarded against
//!   `$`-references to the hub's MASKED variables first (the
//!   runner expands them at env-build — issue #37's credential
//!   rung; the poller is a direct API caller and bypasses
//!   agent-dispatch.sh's guard, so it carries its own); the
//!   launched-comment posts under the scan credential; and the
//!   record line appends BEFORE the comment, so a launch is
//!   recorded even if the comment fails.
//!
//! The run id derives deterministically from the target
//! (`<prefix>-<iid>`), so a re-polled issue maps to the same id and
//! the dedup is the record plus the derivation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
/// The poller's checked-in config (the CLI's `--config`, default
/// `poll-config.toml` in the repo root).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollConfig {
    /// The config's schema version (bump on breaking changes —
    /// the .ncl contract mirrors it).
    pub schema_version: u32,
    /// The admitted repositories, in scan order. THIS is the
    /// admission boundary: a repository not named here is never
    /// scanned, whatever the bounds would admit.
    pub repos: Vec<PollRepo>,
    /// The caps (a past review): per-issuer launches per day, and
    /// the global in-flight bound (launches recorded without a
    /// terminal state).
    pub caps: PollCaps,
}

/// One admitted repository.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollRepo {
    /// The full project path (as the API addresses it).
    pub project: String,
    /// The label an issue carries to ask for a launch (the marker —
    /// freeform text alone never launches).
    pub label: String,
    /// The run-id prefix for this repository (`trk` for the
    /// tracker; run ids are `<prefix>-<issue-iid>`).
    pub prefix: String,
}

/// The rate and spend bounds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollCaps {
    /// Launches per issuer (the issue's author) per UTC day.
    pub per_issuer_per_day: u32,
    /// Launches recorded without a terminal state, globally.
    pub in_flight: u32,
    /// The most launches one poll pass performs (the schedule's
    /// per-pass bound).
    pub max_per_pass: u32,
}

/// One line of the poller's own record (`poll-runs.jsonl`): the
/// hub-side state. Written only by the poller, read only by the
/// poller; the issue notes are display. Append-only: a launch is
/// one line (`terminal: false`), and the poller's second pass
/// appends the SAME run id again with `terminal: true` when it
/// observes the pipeline's terminal status — the LATEST line for a
/// run id is its state (the parse keeps them in order).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PollRun {
    /// UTC midnight of the launch day, `YYYY-MM-DD` (the cap
    /// window).
    pub day: String,
    /// The derived run id (`<prefix>-<iid>`).
    pub run_id: String,
    /// The target project path.
    pub project: String,
    /// The target issue iid.
    pub issue_iid: u64,
    /// The issue's author username (the per-issuer cap key).
    pub issuer: String,
    /// The pipeline id the launch created.
    pub pipeline_id: u64,
    /// Whether the poller observed the pipeline terminal (the
    /// second pass appends `terminal: true` lines).
    #[serde(default)]
    pub terminal: bool,
}

/// An issue the scan found, as the decision needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct PollIssue {
    /// The issue's iid (the run id's suffix).
    pub iid: u64,
    /// The author's username (the per-issuer cap key).
    pub author: String,
    /// The issue's title (the launch report line).
    pub title: String,
}

/// What the poller decided for one scanned issue: launch it, with
/// the derived run id and the issue it came from.
#[derive(Debug, Clone, PartialEq)]
pub enum PollDecision {
    /// Launch it: the derived run id and the issue it came from.
    Launch {
        /// The derived run id (`<prefix>-<iid>`).
        run_id: String,
        /// The scanned issue.
        issue: PollIssue,
    },
    /// Do not launch: the issue's iid and why (reported, never
    /// silent).
    Skip {
        /// The issue's iid.
        iid: u64,
        /// Why it was not launched.
        why: SkipWhy,
    },
}

/// Why an issue was not launched.
#[derive(Debug, Clone, PartialEq)]
pub enum SkipWhy {
    /// A run for this issue is already recorded.
    AlreadyLaunched,
    /// The issuer hit the per-day cap.
    IssuerCapped {
        /// The cap that was reached.
        cap: u32,
    },
    /// The in-flight bound is reached.
    InFlightCapped {
        /// The cap that was reached.
        cap: u32,
    },
    /// The pass bound is reached (the next pass takes it).
    PassCapped,
}

/// The run id a target issue derives: `<prefix>-<iid>`. Deterministic,
/// collision-free across repositories by the prefix.
#[must_use]
pub fn run_id_for(prefix: &str, iid: u64) -> String {
    format!("{prefix}-{iid}")
}

/// The LATEST record line per run id (append-only: a terminal
/// observation appends the same run id again; the last line wins).
#[must_use]
pub fn latest_per_run(record: &[PollRun]) -> BTreeMap<&str, &PollRun> {
    let mut out: BTreeMap<&str, &PollRun> = BTreeMap::new();
    for run in record {
        out.insert(run.run_id.as_str(), run);
    }
    out
}

/// The terminal-status observation pass (the poller's second half):
/// for each recorded run whose latest line is nonterminal, read its
/// pipeline's status and produce the terminal line to append when
/// the pipeline has finished. A pipeline still running (or a 404 —
/// a deleted pipeline) yields no line: the TTL bound paces those,
/// the reconcile job's precedent — never an error, never a guess.
///
/// # Errors
///
/// Never: failures are per-run and reported in the return (the
/// caller decides what to do with them); a pass that cannot read
/// any pipeline still returns the lines it could observe.
#[must_use]
pub fn observe_terminal(
    record: &[PollRun],
    status_of: impl Fn(u64) -> Option<String>,
) -> (Vec<PollRun>, Vec<String>) {
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    for (run_id, run) in latest_per_run(record) {
        if run.terminal {
            continue;
        }
        match status_of(run.pipeline_id) {
            Some(status) if terminal_pipeline_status(&status) => {
                let mut line = (*run).clone();
                line.terminal = true;
                lines.push(line);
            }
            Some(_) => {} // still running
            None => failures.push((*run_id).to_owned()),
        }
    }
    (lines, failures)
}

/// Whether a pipeline status is terminal (GitLab's set: success,
/// failed, canceled, cancelled, skipped — the attach watcher's
/// skipped).
#[must_use]
pub fn terminal_pipeline_status(status: &str) -> bool {
    matches!(
        status,
        "success" | "failed" | "canceled" | "cancelled" | "skipped"
    )
}

/// The mutable state one poll pass threads across its repos: the
/// per-issuer day counts (seeded from the record, updated by the
/// pass's own launches) and the pass's launch count. Threading ONE
/// state across the repo loop is what makes the caps mean what
/// their docs say — per-issuer and per-pass are GLOBAL to the
/// pass, never per-repo (the review's cap-bypass find: two repos,
/// one issuer, one pass would otherwise double every cap).
#[derive(Debug, Default)]
pub struct PassState {
    per_issuer_today: BTreeMap<String, u32>,
    launched_this_pass: u32,
}

impl PassState {
    /// Seed from the record: the issuer's DISTINCT run ids whose
    /// latest line is today's (a same-day terminal observation is a
    /// later line for the same run id — counting raw lines would
    /// double-count the launch, the review's day-count find).
    #[must_use]
    pub fn from_record(record: &[PollRun], today: &str) -> Self {
        let mut per_issuer = BTreeMap::new();
        for run in latest_per_run(record).values() {
            if run.day == today {
                *per_issuer.entry(run.issuer.clone()).or_default() += 1;
            }
        }
        Self {
            per_issuer_today: per_issuer,
            launched_this_pass: 0,
        }
    }
}

/// Decide the pass's launches for ONE repository: the scanned
/// issues (already filtered to the marker label), the poller's own
/// record, the config, today's UTC date, and the PASS state shared
/// across every repo this pass scans. In order per issue: recorded
/// runs skip (dedup, forever), the in-flight bound gates
/// everything (the record's nonterminal runs PLUS this pass's own
/// launches — the review's in-pass find), the per-issuer day cap
/// gates the issuer, the pass cap gates the pass. The order is the
/// scan order — first-come, per pass, globally.
#[must_use]
pub fn decide(
    issues: &[PollIssue],
    record: &[PollRun],
    config: &PollConfig,
    repo: &PollRepo,
    pass: &mut PassState,
) -> Vec<PollDecision> {
    let in_flight_baseline: u32 = latest_per_run(record)
        .values()
        .filter(|r| !r.terminal)
        .count()
        .try_into()
        .unwrap_or(u32::MAX);
    let recorded: Vec<&str> = record.iter().map(|r| r.run_id.as_str()).collect();
    issues
        .iter()
        .map(|issue| {
            let run_id = run_id_for(&repo.prefix, issue.iid);
            if recorded.contains(&run_id.as_str()) {
                return PollDecision::Skip {
                    iid: issue.iid,
                    why: SkipWhy::AlreadyLaunched,
                };
            }
            if in_flight_baseline.saturating_add(pass.launched_this_pass) >= config.caps.in_flight {
                return PollDecision::Skip {
                    iid: issue.iid,
                    why: SkipWhy::InFlightCapped {
                        cap: config.caps.in_flight,
                    },
                };
            }
            let issuer_count = pass
                .per_issuer_today
                .get(issue.author.as_str())
                .copied()
                .unwrap_or(0);
            if issuer_count >= config.caps.per_issuer_per_day {
                return PollDecision::Skip {
                    iid: issue.iid,
                    why: SkipWhy::IssuerCapped {
                        cap: config.caps.per_issuer_per_day,
                    },
                };
            }
            if pass.launched_this_pass >= config.caps.max_per_pass {
                return PollDecision::Skip {
                    iid: issue.iid,
                    why: SkipWhy::PassCapped,
                };
            }
            pass.launched_this_pass += 1;
            pass.per_issuer_today
                .entry(issue.author.clone())
                .and_modify(|c| *c += 1)
                .or_insert(1);
            PollDecision::Launch {
                run_id,
                issue: issue.clone(),
            }
        })
        .collect()
}

/// Parse the record's [`PollRun`] JSONL (one per line; blank lines and
/// comments skipped — the file is hand-reviewable).
///
/// # Errors
///
/// The first line that parses as neither (reported with its line
/// number) — a corrupt record refuses the pass, never guesses.
pub fn parse_record(text: &str) -> Result<Vec<PollRun>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let run: PollRun =
            serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        out.push(run);
    }
    Ok(out)
}

/// Evaluate a Nickel config file to the [`PollConfig`] (the
/// environment-spec precedent: the vendored interpreter is this
/// repo's config language where the format is ours). The file's
/// own contracts — types, the slug/prefix rules, the caps — are
/// checked by Nickel at load; this adds the cross-field rules
/// Nickel cannot express (prefix uniqueness) and the serde shape.
///
/// # Errors
///
/// The Nickel error rendered (config path named by the caller), a
/// shape mismatch, or a cross-field validation failure.
pub fn eval_config(path: &std::path::Path) -> Result<PollConfig, String> {
    use nickel_lang_core::{
        error::{Error as NickelError, report::report_as_str},
        eval::cache::CacheImpl,
        program::{Program, ProgramBuilder},
        serialize::{self, ExportFormat},
    };

    fn render(program: &Program<CacheImpl>, error: NickelError) -> String {
        let mut files = program.files();
        report_as_str(&mut files, error, colorchoice::ColorChoice::Never).clone()
    }

    let mut program: Program<CacheImpl> = ProgramBuilder::new()
        .add_paths([path])
        .build()
        .map_err(|e| e.to_string())?;
    let value = program
        .eval_full_for_export()
        .map_err(|e| render(&program, e))?;
    serialize::validate(ExportFormat::Json, &value).map_err(|e| {
        render(
            &program,
            NickelError::export_error(program.pos_table().clone(), e),
        )
    })?;
    let mut buf = Vec::new();
    serialize::to_writer(&mut buf, ExportFormat::Json, &value).map_err(|e| {
        render(
            &program,
            NickelError::export_error(program.pos_table().clone(), e),
        )
    })?;
    let config: PollConfig = serde_json::from_slice(&buf)
        .map_err(|e| format!("the evaluated config does not match the poll schema: {e}"))?;
    validate_config(&config)?;
    Ok(config)
}

/// Validate the parsed config beyond the types: the labels must be
/// URL-safe slugs (they ride the scan query verbatim), and the
/// run-id prefixes must be unique (two repos sharing a prefix
/// collide the run-id space — the derivation would dedup an issue
/// of one repo against a launch of the other).
fn validate_config(config: &PollConfig) -> Result<(), String> {
    let mut prefixes = std::collections::BTreeSet::new();
    for repo in &config.repos {
        if !repo
            .label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || repo.label.starts_with('-')
        {
            return Err(format!(
                "repo {}'s label {:?} is not a URL-safe slug (lowercase letters, digits, hyphens)",
                repo.project, repo.label
            ));
        }
        if !repo
            .prefix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(format!(
                "repo {}'s prefix {:?} must be lowercase letters and digits only (run ids are {}-<iid>)",
                repo.project, repo.prefix, repo.prefix
            ));
        }
        if !prefixes.insert(repo.prefix.as_str()) {
            return Err(format!(
                "two repos share the run-id prefix {:?} — the run-id space would collide",
                repo.prefix
            ));
        }
    }
    Ok(())
}

/// Whether a task text `$`-references the named (masked) CI
/// variable — the poller's launch-path twin of
/// `task_masked_var_refs` (scripts/dispatch-guards.sh, CI-tested
/// in rust-lint): GitLab's runner expands `$VAR`/`${VAR}` inside
/// pipeline-variable VALUES at env-build, so an issue body that
/// carries the reference delivers the raw secret into the run.
/// Semantics are the bash twin's EXACTLY (the review's finding A:
/// a stronger Rust guard is a divergence, not an improvement):
/// `$NAME` matches when followed by a non-word byte or end;
/// `${NAME}` matches when the closing brace is present (the brace
/// terminates the reference — `${NAME}b` is the secret followed
/// by a literal, exactly what a re-parsing shell delivers);
/// `${NAME` unterminated matches on the same boundary rule as the
/// unbraced form (the bash `\}?` is optional). Lookalikes
/// (`$GH_TOKENS`, `$XGH_TOKEN`, `$(printenv GH_TOKEN)`, bare
/// `GH_TOKEN`) do not match.
#[must_use]
fn refs_var(task: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let task = task.as_bytes();
    let name = name.as_bytes();
    let mut from = 0;
    while let Some(rel) = task[from..].iter().position(|b| *b == b'$') {
        let dollar = from + rel;
        from = dollar + 1;
        let mut i = dollar + 1;
        let brace = i < task.len() && task[i] == b'{';
        if brace {
            i += 1;
        }
        if !task.get(i..).is_some_and(|rest| rest.starts_with(name)) {
            continue;
        }
        i += name.len();
        if brace && i < task.len() && task[i] == b'}' {
            // The brace terminates the reference: everything after
            // it is a literal the expansion would prefix — MATCH.
            return true;
        }
        // Unterminated brace or unbraced: the bash twin's optional
        // `\}?` matched empty, so the WORD BOUNDARY rule decides —
        // the next byte is not [A-Za-z0-9_] (a longer variable
        // name), or the text ends here.
        if i >= task.len() || !(task[i].is_ascii_alphanumeric() || task[i] == b'_') {
            return true;
        }
    }
    false
}

/// The masked names a task text `$`-references (see [`refs_var`]),
/// in the order given — the launch guard's answer set.
#[must_use]
fn task_masked_refs(task: &str, names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|name| refs_var(task, name))
        .cloned()
        .collect()
}

/// The launch's task text from an issue: title, blank line, body.
/// A bodyless issue is its title alone.
#[must_use]
fn launch_task_text(title: &str, body: &str) -> String {
    if body.trim().is_empty() {
        title.to_string()
    } else {
        format!("{title}\n\n{body}")
    }
}

/// One launch's outcome: launched, or skipped because the stateless
/// dedup found the run id already in the pipeline list (a SKIP is
/// the steady state on a fresh workspace — the record file is
/// per-invocation, so every pass re-plans already-launched issues
/// and the pipeline scan is what refuses them; a skip must not
/// fail the pass, or a scheduled apply pass would be permanently
/// red, masking real failures — the review's N2).
enum LaunchOutcome {
    Launched,
    AlreadyLaunched,
}

/// One launch, end to end (the apply leg): fetch the issue's task
/// text, enforce the runner-expansion guard on it, create the
/// dispatch pipeline in the hub (the one-comment
/// `tracker-launch.ncl` narrowing), append the record line, and
/// post the launched-comment on the issue. Any failure is an
/// error — the caller counts it loudly and never silently skips.
fn launch_one(
    scan: &crate::gitlab::GitLabClient,
    dispatch: Option<&crate::gitlab::GitLabClient>,
    masked_names: &[String],
    repo: &PollRepo,
    run_id: &str,
    issue: &PollIssue,
    record_path: &str,
) -> Result<LaunchOutcome, String> {
    use std::io::Write;
    let dispatch = dispatch.ok_or_else(|| {
        "no dispatch credential (POLL_DISPATCH_TOKEN) — the apply pass requires it".to_string()
    })?;
    // THE STATELESS DEDUP (the review's finding B stand-in): the
    // workspace record does not survive the job, so the durable
    // launch record is the pipeline list itself — the same
    // already-running/already-run derivation agent-dispatch.sh's
    // check_dupe performs. A run id that ANY recent api pipeline
    // already carries (live or terminal) is already launched: the
    // re-launch loop the non-durable record would enable dies
    // here. Fail-closed: an unreadable pipeline list refuses the
    // launch, never skips the check.
    let existing = dispatch
        .recent_api_run_ids()
        .map_err(|e| format!("the pre-launch pipeline scan failed (refusing to launch): {e}"))?;
    if existing.contains(&run_id.to_string()) {
        // A SKIP, not a failure (the review's N2): on a fresh
        // workspace every already-launched issue re-plans, and the
        // pipeline scan is the refusal — failing the pass here
        // would make a scheduled apply pass permanently red in the
        // steady state.
        println!(
            "poll: skip {run_id}: already launched (the pipeline scan is the durable record; \
             the workspace record missed it, as expected on a fresh workspace)"
        );
        return Ok(LaunchOutcome::AlreadyLaunched);
    }
    let (title, body) = scan
        .issue_title_body(&repo.project, issue.iid)
        .map_err(|e| format!("reading issue #{} failed: {e}", issue.iid))?;
    let task = launch_task_text(&title, &body);
    // The runner-expansion guard, on the ISSUE's bytes: the issuer
    // authored them, and the runner would expand any $-reference a
    // masked variable names. The remedy is the same one the
    // dispatch script's guard prints — rewrite the issue to name
    // the variable bare.
    let hits = task_masked_refs(&task, masked_names);
    if !hits.is_empty() {
        return Err(format!(
            "the issue's text $-references masked CI variables ({}): the runner would \
             expand them into the raw values at env-build — rewrite the issue to name the \
             variable without the dollar sign, or use $(printenv VAR)",
            hits.join(", ")
        ));
    }
    // The variable set: the dispatch script's catalog, retargeted.
    // AGENT_SPEC is the one-comment narrowing spec — the
    // narrowing spec — the launched-comment's "at most one comment"
    // promise is the policy, not a hope.
    let variables: Vec<(String, String)> = vec![
        ("AGENT_TASK".to_string(), task),
        ("AGENT_RUN_ID".to_string(), run_id.to_string()),
        ("AGENT_TARGET_PROJECT".to_string(), repo.project.clone()),
        ("AGENT_TARGET_ISSUE".to_string(), issue.iid.to_string()),
        (
            "AGENT_SPEC".to_string(),
            "environments/tracker-launch.ncl".to_string(),
        ),
        ("LRD_PROVISION".to_string(), "true".to_string()),
    ];
    let (pipeline_id, web_url) = dispatch
        .create_dispatch_pipeline(&variables)
        .map_err(|e| format!("creating the dispatch pipeline failed: {e}"))?;
    // The record line — hub-side state, never the issue notes as
    // authority (the poller's own contract). Append-only.
    let line = PollRun {
        day: chrono_today(),
        run_id: run_id.to_string(),
        project: repo.project.clone(),
        issue_iid: issue.iid,
        issuer: issue.author.clone(),
        pipeline_id,
        terminal: false,
    };
    let serialized = serde_json::to_string(&line)
        .map_err(|e| format!("the record line did not serialize: {e}"))?;
    // APPEND, never overwrite: the record is the poller's own
    // append-only state (a same-run-id re-observation appends the
    // terminal line later).
    let mut record = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(record_path)
        .map_err(|e| format!("opening the record {record_path} for append failed: {e}"))?;
    record
        .write_all(format!("{serialized}\n").as_bytes())
        .map_err(|e| format!("appending the record to {record_path} failed: {e}"))?;
    println!("poll: launched {run_id} — pipeline {pipeline_id}");
    // The launched-comment (best-effort by contract — the pipeline
    // is the launch; the comment is the UX): the walkthrough's
    // exact wording.
    let note = format!(
        "launched — [pipeline {pipeline_id}]({web_url}), run id `{run_id}`; output will land \
         here as at most one comment."
    );
    match scan.post_issue_note(&repo.project, issue.iid, &note) {
        Ok(()) => Ok(LaunchOutcome::Launched),
        Err(e) => Err(format!(
            "the launch succeeded (pipeline {pipeline_id}) but the launched-comment failed: \
             {e} — the run is live; the record carries it"
        )),
    }
}

///
/// # Errors
///
/// Never panics; the run reports to stderr and the exit code.
#[allow(
    clippy::must_use_candidate,
    clippy::too_many_lines,
    reason = "a CLI entry point: its return is the process exit, and its length is the arg surface"
)]
/// The poll pass's CLI surface (the reconcile pattern: parse,
/// print help on request, run; the dry-run default with the
/// exact-string --apply gate).
///
/// # Errors
///
/// Never panics; the run reports to stderr and the exit code.
pub fn run_poll(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let mut config_path = "poll-config.ncl".to_owned();
    let mut apply = false;
    let mut record_path = "poll-runs.jsonl".to_owned();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                let Some(v) = it.next() else {
                    eprintln!("lrd poll: --config needs a path");
                    return ExitCode::from(2);
                };
                config_path.clone_from(v);
            }
            "--record" => {
                let Some(v) = it.next() else {
                    eprintln!("lrd poll: --record needs a path");
                    return ExitCode::from(2);
                };
                record_path.clone_from(v);
            }
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            "-h" | "--help" => {
                print_poll_help();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("lrd poll: unknown argument {other}");
                print_poll_help();
                return ExitCode::from(2);
            }
        }
    }
    let config = match eval_config(std::path::Path::new(&config_path)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lrd poll: {config_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let record = match std::fs::read_to_string(&record_path) {
        Ok(t) => match parse_record(&t) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("lrd poll: {record_path}: {e}");
                return ExitCode::from(2);
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            eprintln!("lrd poll: reading {record_path} failed: {e}");
            return ExitCode::from(2);
        }
    };
    let today = chrono_today();
    let gitlab = match crate::gitlab::GitLabClient::from_env() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("lrd poll: {e}");
            return ExitCode::from(2);
        }
    };
    // The dispatch leg's setup, apply-only: the launch credential
    // and the masked-variable inventory. The credential
    // (POLL_DISPATCH_TOKEN — the #36 decision: a project access
    // token on the hub, role Maintainer, scope api, the same
    // pipeline-with-variables authority the operator's dispatch
    // PAT holds; minted by the owner, scoped to this job's
    // environment) fails LOUD when absent: an apply pass without
    // it is a misconfigured schedule, never a silent skip. The
    // masked inventory is the runner-expansion guard's list (sol
    // pass on the night batch: direct API callers bypass
    // agent-dispatch.sh's guard, and the poller is one — an issue
    // body that $-references a masked variable would deliver the
    // raw secret into the run at env-build), read with the
    // dispatch credential (Maintainer can read the hub's
    // variables; the scan token cannot).
    let mut dispatch_client = None;
    let mut masked_names: Vec<String> = Vec::new();
    if apply {
        let token = std::env::var("POLL_DISPATCH_TOKEN").unwrap_or_default();
        if token.trim().is_empty() {
            eprintln!(
                "lrd poll: POLL_DISPATCH_TOKEN is unset — the poller's dispatch credential \
                 (a hub project access token, Maintainer role, api scope; issue #36's \
                 decision) is required for --apply; mint it and scope it to the poll job's \
                 environment"
            );
            return ExitCode::from(2);
        }
        let client = crate::gitlab::GitLabClient::with_token(token.trim().to_string());
        masked_names = match client.masked_variable_names() {
            Ok(names) => names,
            Err(e) => {
                eprintln!("lrd poll: could not read the hub's masked variables: {e}");
                return ExitCode::from(2);
            }
        };
        if masked_names.is_empty() {
            eprintln!(
                "lrd poll: the hub carries no masked variables — implausible (the launch \
                 guard would be inert); refusing rather than trusting a broken view"
            );
            return ExitCode::from(2);
        }
        dispatch_client = Some(client);
    }

    // The terminal-observation pass (the second half, before the
    // scan): read each nonterminal run's pipeline status and
    // produce the terminal lines to append. **The observation
    // client is the DISPATCH credential on apply passes** (the
    // review's finding G: the scan token is tracker-scoped and
    // 404s on the HUB's pipeline reads — every observation would
    // fail forever); the scan credential observes on dry passes
    // (a dry pass is report-only, and a 404 there degrades to the
    // TTL pointer, not a wrong answer). A dry pass never writes —
    // the lines print for the operator; an APPLY pass appends them
    // to the record (the in-flight bound can only ever CLOSE).
    let (terminal_lines, observation_failures) = observe_terminal(&record, |id| {
        let client = dispatch_client.as_ref().unwrap_or(&gitlab);
        client.pipeline_status(id).ok().filter(|s| !s.is_empty())
    });
    for line in &terminal_lines {
        println!(
            "poll: OBSERVED TERMINAL {} (pipeline {} finished)",
            line.run_id, line.pipeline_id
        );
    }
    if apply && !terminal_lines.is_empty() {
        use std::io::Write;
        let append = (|| {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&record_path)
                .map_err(|e| format!("opening the record {record_path} for append failed: {e}"))?;
            for line in &terminal_lines {
                let serialized = serde_json::to_string(line)
                    .map_err(|e| format!("a terminal line did not serialize: {e}"))?;
                writeln!(file, "{serialized}")
                    .map_err(|e| format!("appending to {record_path} failed: {e}"))?;
            }
            Ok::<(), String>(())
        })();
        if let Err(e) = append {
            eprintln!("lrd poll: {e}");
            return ExitCode::from(1);
        }
    }
    for run_id in &observation_failures {
        println!("poll: could not read {run_id}'s pipeline status — the TTL bound paces it");
    }

    let mut pass = PassState::from_record(&record, &today);
    let mut failures = 0;
    let mut planned = 0;
    let mut launched = 0;
    for repo in &config.repos {
        println!("poll: scanning {} (label {})", repo.project, repo.label);
        let issues = match gitlab.labeled_issues(&repo.project, &repo.label) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("poll: scanning {} failed: {e}", repo.project);
                failures += 1;
                continue;
            }
        };
        let issues: Vec<PollIssue> = issues
            .into_iter()
            .map(|(iid, author, title)| PollIssue { iid, author, title })
            .collect();
        for decision in decide(&issues, &record, &config, repo, &mut pass) {
            match decision {
                PollDecision::Launch { run_id, issue } => {
                    planned += 1;
                    println!(
                        "poll: LAUNCH {} for #{} \"{}\" by {}",
                        run_id, issue.iid, issue.title, issue.author
                    );
                    if apply {
                        launched += 1;
                        match launch_one(
                            &gitlab,
                            dispatch_client.as_ref(),
                            &masked_names,
                            repo,
                            &run_id,
                            &issue,
                            &record_path,
                        ) {
                            Ok(LaunchOutcome::Launched) => {}
                            Ok(LaunchOutcome::AlreadyLaunched) => {
                                // The pipeline scan refused the
                                // re-launch — not a failure (N2)
                                // and not a launch.
                                launched -= 1;
                            }
                            Err(e) => {
                                failures += 1;
                                launched -= 1;
                                eprintln!("poll: launch {run_id} failed: {e}");
                            }
                        }
                    }
                }
                PollDecision::Skip { iid, why } => {
                    println!("poll: skip #{iid}: {why:?}");
                }
            }
        }
    }
    println!(
        "poll: pass complete — {planned} launch(es) planned, {launched} launched, {} recorded, \
         dry run: {}",
        record.len(),
        !apply
    );
    if failures > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Days since 0000-03-01 to the civil date (Howard Hinnant's
/// `civil_from_days`, the standard closed form).
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m.try_into().unwrap_or(12), d.try_into().unwrap_or(28))
}

/// UTC today as `YYYY-MM-DD` (the cap window).
#[must_use]
fn chrono_today() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn print_poll_help() {
    println!("  lrd poll [--config F.ncl] [--record F] [--apply | --dry-run]");
    println!();
    println!("  The launch poller: scan the checked-in list of admitted user repositories");
    println!("  for issues asking for a launch (the config's marker label), and");
    println!("  plan each unlaunched one as a dispatch targeted back at its");
    println!("  issue — hub-caused, one comment of output, the run id derived");
    println!("  from the issue (<prefix>-<iid>). The state is the poller's own");
    println!("  record (poll-runs.jsonl, hub-side, never the issue notes); the");
    println!("  caps (per-issuer/day, in-flight, per-pass) bound rate and");
    println!("  spend. DRY RUN by default; --apply gates the dispatch leg");
    println!("  (POLL_DISPATCH_TOKEN — the hub project access token — must be in");
    println!("  the environment, and the issue bodies must not $-reference");
    println!("  masked CI variables; both fail closed).");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixtures")]

    use super::*;

    #[test]
    fn refs_var_is_name_exact() {
        // The launch guard's predicate, the bash legs' twin
        // (dispatch-guards.sh's task_masked_var_refs, CI-tested in
        // rust-lint): the reference forms match, the lookalikes
        // and the sanctioned escapes do not.
        assert!(refs_var("use $GH_TOKEN here", "GH_TOKEN"));
        assert!(refs_var(
            "use ${GH_TOKEN} and $SAFE_OUTPUTS_TOKEN",
            "GH_TOKEN"
        ));
        assert!(refs_var(
            "use ${GH_TOKEN} and $SAFE_OUTPUTS_TOKEN",
            "SAFE_OUTPUTS_TOKEN"
        ));
        // A longer variable name is a DIFFERENT variable.
        assert!(!refs_var("$GH_TOKENS", "GH_TOKEN"));
        assert!(!refs_var("$XGH_TOKEN", "GH_TOKEN"));
        assert!(!refs_var("$GH_TOKEN_", "GH_TOKEN"));
        // The brace forms (the review's finding A: these must match
        // exactly as the bash twin does).
        assert!(
            refs_var("${GH_TOKEN}b", "GH_TOKEN"),
            "brace + literal must match"
        );
        assert!(refs_var("${GH_TOKEN}8", "GH_TOKEN"));
        assert!(
            refs_var("${GH_TOKEN x}", "GH_TOKEN"),
            "unterminated brace + boundary must match"
        );
        assert!(
            refs_var("trailing ${GH_TOKEN", "GH_TOKEN"),
            "unterminated brace at EOL must match"
        );
        assert!(
            !refs_var("${GH_TOKENS", "GH_TOKEN"),
            "brace + longer name must not match"
        );
        // The sanctioned escape hatches.
        assert!(!refs_var("$(printenv GH_TOKEN)", "GH_TOKEN"));
        assert!(!refs_var("the GH_TOKEN in your login shell", "GH_TOKEN"));
        // Clean text, empty task, empty name, word-boundary at end.
        assert!(!refs_var("no references at all", "GH_TOKEN"));
        assert!(!refs_var("", "GH_TOKEN"));
        assert!(!refs_var("$GH_TOKEN", ""));
        assert!(refs_var("trailing $GH_TOKEN", "GH_TOKEN"));
        // Multibyte text around the reference must not panic.
        assert!(refs_var("héllo — $GH_TOKEN — wörld", "GH_TOKEN"));
        assert!(!refs_var("héllo — GH_TOKEN — wörld", "GH_TOKEN"));
    }

    #[test]
    fn task_masked_refs_collects_the_hits() {
        let names = ["GH_TOKEN".to_string(), "SAFE_OUTPUTS_TOKEN".to_string()];
        let hits = task_masked_refs(
            "uses $GH_TOKEN and ${SAFE_OUTPUTS_TOKEN} but not GH_TOKEN bare",
            &names,
        );
        assert_eq!(hits, vec!["GH_TOKEN", "SAFE_OUTPUTS_TOKEN"]);
        assert_eq!(
            task_masked_refs("clean issue body", &names),
            Vec::<String>::new()
        );
    }

    #[test]
    fn launch_task_text_is_title_plus_body() {
        // The walkthrough's Option-A shape: title, blank line,
        // body; a bodyless issue is its title alone.
        assert_eq!(
            launch_task_text("Digest the open items", "please"),
            "Digest the open items\n\nplease"
        );
        assert_eq!(
            launch_task_text("Digest the open items", ""),
            "Digest the open items"
        );
        assert_eq!(
            launch_task_text("Digest the open items", "  \n"),
            "Digest the open items"
        );
    }

    #[test]
    fn poll_run_serializes_round_trip() {
        // The record line is the poller's own state contract — the
        // apply leg writes it, the parse reads it; both directions
        // must hold for a same-run-id re-observation to append its
        // terminal line.
        let line = PollRun {
            day: "2026-12-08".to_string(),
            run_id: "trk-42".to_string(),
            project: "REPLACE_ME_GROUP/users/example-user/tracker".to_string(),
            issue_iid: 42,
            issuer: "example-user".to_string(),
            pipeline_id: 3_167_432_037,
            terminal: false,
        };
        let serialized = serde_json::to_string(&line).unwrap();
        let back: PollRun = serde_json::from_str(&serialized).unwrap();
        assert_eq!(back, line);
        assert!(!back.terminal);
    }

    fn config() -> PollConfig {
        PollConfig {
            schema_version: 0,
            repos: vec![PollRepo {
                project: "REPLACE_ME_GROUP/users/example-user/tracker".to_owned(),
                label: "agent-launch".to_owned(),
                prefix: "trk".to_owned(),
            }],
            caps: PollCaps {
                per_issuer_per_day: 2,
                in_flight: 3,
                max_per_pass: 2,
            },
        }
    }

    fn issue(iid: u64, author: &str) -> PollIssue {
        PollIssue {
            iid,
            author: author.to_owned(),
            title: format!("Digest the open items {iid}"),
        }
    }

    fn run(day: &str, run_id: &str, issuer: &str, pipeline_id: u64) -> PollRun {
        PollRun {
            day: day.to_owned(),
            run_id: run_id.to_owned(),
            project: "REPLACE_ME_GROUP/users/example-user/tracker".to_owned(),
            issue_iid: run_id.rsplit('-').next().unwrap().parse().unwrap(),
            issuer: issuer.to_owned(),
            pipeline_id,
            terminal: false,
        }
    }

    #[test]
    fn the_caps_hold_across_repos_in_one_pass() {
        // The review's cap-bypass find: per-issuer and per-pass are
        // GLOBAL to the pass. One issuer, two repos, cap 1/day and
        // 1/pass: the first repo's issue launches, the second
        // repo's issue by the SAME issuer skips on the issuer cap
        // — a fresh decide() per repo with a shared PassState.
        let c = PollConfig {
            schema_version: 0,
            repos: vec![
                PollRepo {
                    project: "redhat/a/tracker".to_owned(),
                    label: "agent-launch".to_owned(),
                    prefix: "trk".to_owned(),
                },
                PollRepo {
                    project: "redhat/b/tracker".to_owned(),
                    label: "agent-launch".to_owned(),
                    prefix: "btk".to_owned(),
                },
            ],
            caps: PollCaps {
                per_issuer_per_day: 1,
                in_flight: 5,
                max_per_pass: 5,
            },
        };
        let record: Vec<PollRun> = Vec::new();
        let mut pass = PassState::from_record(&record, "2026-12-07");
        let first = decide(&[issue(1, "alice")], &record, &c, &c.repos[0], &mut pass);
        assert!(matches!(first[0], PollDecision::Launch { .. }));
        let second = decide(&[issue(1, "alice")], &record, &c, &c.repos[1], &mut pass);
        assert_eq!(
            second[0],
            PollDecision::Skip {
                iid: 1,
                why: SkipWhy::IssuerCapped { cap: 1 }
            }
        );
    }

    #[test]
    fn the_in_flight_bound_counts_this_passs_launches() {
        // The review's in-pass find: in-flight is the record's
        // nonterminal runs PLUS the pass's own launches. In-flight
        // cap 2, one nonterminal recorded, max_per_pass 3: exactly
        // one launch this pass, the second fresh issue skips.
        let c = PollConfig {
            schema_version: 0,
            repos: vec![PollRepo {
                project: "redhat/a/tracker".to_owned(),
                label: "agent-launch".to_owned(),
                prefix: "trk".to_owned(),
            }],
            caps: PollCaps {
                per_issuer_per_day: 5,
                in_flight: 2,
                max_per_pass: 3,
            },
        };
        let record = vec![run("2026-12-07", "trk-9", "zoe", 100)];
        let decisions = decide(
            &[issue(1, "a"), issue(2, "b")],
            &record,
            &c,
            &c.repos[0],
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert!(matches!(decisions[0], PollDecision::Launch { .. }));
        assert_eq!(
            decisions[1],
            PollDecision::Skip {
                iid: 2,
                why: SkipWhy::InFlightCapped { cap: 2 }
            }
        );
    }

    #[test]
    fn a_same_day_terminal_line_does_not_double_count_the_issuer() {
        // The review's day-count find: a launch whose pipeline
        // finished the same day appends a terminal line for the
        // same run id — the issuer counts ONCE (distinct run ids,
        // latest line's day), so the second issue still launches.
        let c = config();
        let repo = &c.repos[0];
        let mut record = vec![run("2026-12-07", "trk-1", "alice", 100)];
        let mut terminal_line = record[0].clone();
        terminal_line.terminal = true;
        record.push(terminal_line);
        let decisions = decide(
            &[issue(2, "alice")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert!(
            matches!(decisions[0], PollDecision::Launch { .. }),
            "{decisions:?}"
        );
    }

    #[test]
    fn civil_from_days_matches_the_calendar() {
        // Verified against Python's datetime: the epoch, the leap
        // boundaries 2020-2028, today's window, pre-epoch.
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(18_017), (2019, 5, 1));
        assert_eq!(civil_from_days(18_298), (2020, 2, 6));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29)); // leap day
        assert_eq!(civil_from_days(19_783), (2024, 3, 1));
        assert_eq!(civil_from_days(20_089), (2025, 1, 1));
        assert_eq!(civil_from_days(21_243), (2028, 2, 29)); // leap day
        assert_eq!(civil_from_days(20_794), (2026, 12, 7)); // today
        assert_eq!(civil_from_days(-1), (1969, 12, 31)); // pre-epoch
    }

    #[test]
    fn terminal_status_covers_gitlabs_set() {
        for s in ["success", "failed", "canceled", "cancelled", "skipped"] {
            assert!(terminal_pipeline_status(s), "{s}");
        }
        for s in ["running", "pending", "created", "manual", ""] {
            assert!(!terminal_pipeline_status(s), "{s}");
        }
    }

    #[test]
    fn the_observation_pass_appends_only_finished_runs() {
        // Two nonterminal runs (pipelines 100, 101) and one already
        // terminal: the pass reads the statuses, appends a terminal
        // line ONLY for the finished pipeline, and names the
        // unreadable one (the TTL bound paces it — never an error).
        let record = vec![
            run("2026-12-06", "trk-1", "a", 100),
            run("2026-12-06", "trk-2", "b", 101),
        ];
        let mut already = run("2026-12-06", "trk-3", "c", 102);
        already.terminal = true;
        let record = [record, vec![already]].concat();
        let statuses: std::collections::BTreeMap<u64, &str> =
            [(100u64, "success"), (101, "running")]
                .into_iter()
                .collect();
        let (lines, failures) = observe_terminal(&record, |id| {
            statuses.get(&id).map(std::string::ToString::to_string)
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].run_id, "trk-1");
        assert!(lines[0].terminal);
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    fn an_unreadable_pipeline_is_a_reported_failure_not_an_error() {
        let record = vec![run("2026-12-06", "trk-1", "a", 100)];
        let (lines, failures) = observe_terminal(&record, |_| None);
        assert!(lines.is_empty(), "nothing observed");
        assert_eq!(failures, vec!["trk-1".to_owned()]);
    }

    #[test]
    fn the_run_id_derives_from_the_prefix_and_iid() {
        assert_eq!(run_id_for("trk", 42), "trk-42");
        assert_eq!(run_id_for("lrd", 7), "lrd-7");
    }

    #[test]
    fn a_fresh_issue_launches_and_a_recorded_one_skips() {
        let c = config();
        let repo = &c.repos[0];
        let record = vec![run("2026-12-07", "trk-1", "alice", 100)];
        let decisions = decide(
            &[issue(1, "alice"), issue(2, "bob")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert_eq!(
            decisions[0],
            PollDecision::Skip {
                iid: 1,
                why: SkipWhy::AlreadyLaunched
            }
        );
        assert_eq!(
            decisions[1],
            PollDecision::Launch {
                run_id: "trk-2".to_owned(),
                issue: issue(2, "bob")
            }
        );
    }

    #[test]
    fn the_per_issuer_day_cap_gates_within_the_day_only() {
        let c = config();
        let repo = &c.repos[0];
        // alice already launched twice TODAY; yesterday does not
        // count. The older runs are terminal (their pipelines
        // finished), so the in-flight bound (3) does not fire first.
        let mut record = vec![
            run("2026-12-07", "trk-1", "alice", 100),
            run("2026-12-07", "trk-2", "alice", 101),
            run("2026-12-06", "trk-3", "alice", 102),
        ];
        let mut yesterday = record.pop().unwrap();
        yesterday.terminal = true;
        record.push(yesterday);
        let decisions = decide(
            &[issue(4, "alice"), issue(5, "bob")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert_eq!(
            decisions[0],
            PollDecision::Skip {
                iid: 4,
                why: SkipWhy::IssuerCapped { cap: 2 }
            }
        );
        assert!(matches!(decisions[1], PollDecision::Launch { .. }));
    }

    #[test]
    fn the_per_issuer_cap_counts_this_passs_launches_too() {
        let c = config();
        let repo = &c.repos[0];
        // alice has ONE recorded launch today (cap 2): the first
        // in-pass issue launches (her second of the day), and every
        // further alice issue skips — the pass counts its own
        // launches against the cap.
        let record = vec![run("2026-12-07", "trk-1", "alice", 100)];
        let decisions = decide(
            &[issue(2, "alice"), issue(3, "alice"), issue(4, "alice")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert!(matches!(decisions[0], PollDecision::Launch { .. }));
        assert_eq!(
            decisions[1],
            PollDecision::Skip {
                iid: 3,
                why: SkipWhy::IssuerCapped { cap: 2 }
            }
        );
        assert_eq!(
            decisions[2],
            PollDecision::Skip {
                iid: 4,
                why: SkipWhy::IssuerCapped { cap: 2 }
            }
        );
    }

    #[test]
    fn the_in_flight_bound_gates_everything_and_a_terminal_line_frees_it() {
        let c = config();
        let repo = &c.repos[0];
        // Three nonterminal runs — the bound is 3.
        let record = vec![
            run("2026-12-06", "trk-1", "a", 100),
            run("2026-12-06", "trk-2", "b", 101),
            run("2026-12-07", "trk-3", "c", 102),
        ];
        let decisions = decide(
            &[issue(9, "d")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert_eq!(
            decisions[0],
            PollDecision::Skip {
                iid: 9,
                why: SkipWhy::InFlightCapped { cap: 3 }
            }
        );
        // The second pass observed trk-1 terminal (the appended
        // line wins): two in flight, the launch goes.
        let mut freed = record.clone();
        let mut terminal_line = run("2026-12-06", "trk-1", "a", 100);
        terminal_line.terminal = true;
        freed.push(terminal_line);
        let decisions = decide(
            &[issue(9, "d")],
            &freed,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert!(matches!(decisions[0], PollDecision::Launch { .. }));
        // The latest-per-run view is what counts: trk-1's earlier
        // nonterminal line does not double-count it.
        assert_eq!(latest_per_run(&freed).len(), 3);
    }

    #[test]
    fn the_pass_cap_defers_to_the_next_pass() {
        let c = config();
        let repo = &c.repos[0];
        let record: Vec<PollRun> = Vec::new();
        let decisions = decide(
            &[issue(1, "a"), issue(2, "b"), issue(3, "c")],
            &record,
            &c,
            repo,
            &mut PassState::from_record(&record, "2026-12-07"),
        );
        assert!(matches!(decisions[0], PollDecision::Launch { .. }));
        assert!(matches!(decisions[1], PollDecision::Launch { .. }));
        assert_eq!(
            decisions[2],
            PollDecision::Skip {
                iid: 3,
                why: SkipWhy::PassCapped
            }
        );
    }

    #[test]
    fn the_record_parses_with_comments_and_refuses_corruption() {
        let text = "# the poller's record\n\
                    {\"day\":\"2026-12-07\",\"run_id\":\"trk-1\",\"project\":\"p\",\"issue_iid\":1,\"issuer\":\"a\",\"pipeline_id\":100}\n\
                    \n\
                    {\"day\":\"2026-12-07\",\"run_id\":\"trk-2\",\"project\":\"p\",\"issue_iid\":2,\"issuer\":\"b\",\"pipeline_id\":0}\n";
        let record = parse_record(text).unwrap();
        assert_eq!(record.len(), 2);
        assert_eq!(record[0].run_id, "trk-1");
        let err = parse_record("not json").unwrap_err();
        assert!(err.contains("line 1"), "{err}");
    }
}
