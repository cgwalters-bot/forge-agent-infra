//! The run registry: the trusted run-generation record the lifecycle
//! binding's decisions bind to (work item #20; the design is
//! docs/research/lifecycle-binding.md, whose build list this module
//! starts). What exists before it — the teardown-time reaper, the
//! namespace discipline, the in-process teardowns — all assumes some
//! path eventually runs with the CI pipeline healthy. The registry is
//! the layer that answers the question nothing else can: for any
//! `lrd-*` resource in the project, which run owns it, is that run
//! live or terminal, and when does a live run's claim expire?
//!
//! This module is the registry's PROTOCOL CORE — the record shapes,
//! the storage surface, the lease operations (acquire, release,
//! reclaim) and the classification decision table — landed as pure
//! data plus a subprocess adapter, before the wiring that will call
//! it: the lease in `lrd run` and the release in the teardown paths
//! (build-list item 2), and `lrd reconcile`'s listing/delete/report
//! composition around [`classify`] and [`reclaim`] (item 3). Nothing
//! here is wired into the CLI yet, by design: every decision is
//! offline-testable data first, the same contract the reaper
//! ([`crate::reap`]) established.
//!
//! # The protocol
//!
//! Active lease — `runs/<run-id>/lease`, created by precondition-0
//! create, deleted when the run ends. Terminal record —
//! `runs/<run-id>/records/<generation>.json`, append-only history.
//! The two object families are deliberately separate
//! (run-records §1's ruling): the LEASE exists only while the run is
//! live and its delete is what frees the id for the next
//! precondition-0 create; history accumulates per generation and can
//! never block a reclaim. Sol's lease-protocol corrections
//! (lifecycle-binding, roadmap 1i) are the load-bearing rules here:
//!
//! - **Object-generation preconditions, not logical-generation
//!   comparison.** The lease is created with
//!   `--if-generation-match=0` (GCS's create-if-absent; HTTP 412 is
//!   the fence); every later delete carries the GCS object
//!   generation number the actor read. GCS serializes the writers;
//!   the 412 is the fence.
//! - **Generation receipts for stale actors.** A release actor acts
//!   only under the generation token it holds: the lease BODY must
//!   name the actor's generation before anything is written or
//!   deleted. A replacement run that re-created the lease in between
//!   fails the receipt and the stale actor refuses loudly — the
//!   cross-runner form of the fence the local `run.lock`'s
//!   `generation=` key already provides.
//! - **Record-first release order.** A completed teardown writes the
//!   terminal record for its generation FIRST, then deletes the
//!   lease. A crash between the two leaves a stale lease beside a
//!   record of its OWN generation — classified dead (the record
//!   wins) and finished off by the reclaim step. Lease-first would
//!   leave a dead run with neither lease nor record:
//!   never-registered, its stragglers kept and reported forever.
//!
//! # The storage surface
//!
//! One GCS bucket, object-per-run, driven through `gcloud storage`
//! subprocesses — the same "shells gcloud for every cloud effect"
//! posture as the reaper's `GcloudCompute`. The argv builders
//! ([`gcloud_create_argv`] and siblings) carry the bucket URL
//! explicitly (storage operations are URL-scoped, so unlike the
//! compute argv there is no `--project` to carry); the precondition
//! flags are the documented `gcloud storage` surface
//! (`cp --if-generation-match=0`, `rm --if-generation-match=<gen>`).
//! Failed preconditions are classified by STATE, not by gcloud's
//! error text — the reaper's discipline (its not-found tolerance
//! re-lists rather than greps stderr): a failed create re-reads the
//! key (present means the 412 fence fired), a failed delete re-reads
//! the object's generation (a mismatch or an absent object means the
//! precondition fenced it; an UNCHANGED object means a real failure).
//!
//! # The classification table
//!
//! [`classify`] is the design's decision table as a pure function —
//! first match wins, the fast-path row first. Its inputs are the
//! loaded registry, the pipeline-status verdicts (the fast path's
//! forge oracle, precomputed by the caller so the table stays pure),
//! and the wall clock. The never-registered rule is the ownership
//! boundary: a name whose resolved owner has NO registry entry is
//! kept and reported as drift, never auto-deleted — that is what
//! protects the runner control VM (`lrd-runner-vm` parses as run
//! `runner`), the legacy `ssh-poc` stack, and any foreign stack. The
//! owner resolution for ambiguous names (run `foo` vs `foo-t`) is
//! the reaper's rule transposed to the registry: the tf-shape parse
//! is structural (reap's guard 2), then the LONGEST match against
//! the registry's live set (reap's guard 3, keyed on leases instead
//! of the instance listing), then the longest registry-known
//! candidate, then the shape parses for drift.
//!
//! # Residuals, stated honestly
//!
//! - The exact `gcloud storage` CLI surface — the precondition flag
//!   spelling on every gcloud version in use, `ls --recursive`'s
//!   exit behavior on an EMPTY prefix, and `cat`'s not-found
//!   discrimination — is verified in the first live proving run (the
//!   design's own residual; the API supports the preconditions, and
//!   the documented REST form is the fallback). A failed listing is
//!   a load failure (fail-closed), never silently empty.
//! - The registry's trust is the bucket's IAM (the design's IAM
//!   shape): an attacker who can write leases can forge liveness —
//!   but that attacker already holds provisioner-grade cloud access.
//!   The registry binds the sweep; it does not contain the provider.
//! - `expires_at` is policy, not proof: a run killed at minute one
//!   can wait out its TTL when the fast path is blind (the forge
//!   unreachable, no token). Classification then degrades to the TTL
//!   bound — paced, never blocked, never forge-dependent.
//! - The drift REPORT (set-change dedup via a `reports/drift`
//!   object, per-run issue notes) is the design's report step, built
//!   with `lrd reconcile` (item 3); this module only produces the
//!   never-registered SET ([`Classification::drift_run_ids`]).
//! - Timestamps are RFC3339 UTC second-precision (`...Z`) exactly as
//!   the design's record shapes show; anything else is unparseable,
//!   which classifies conservatively (an unparseable `expires_at`
//!   keeps the run live and flags it loudly) rather than expiring a
//!   lease nobody can prove is dead.

use std::collections::{BTreeMap, BTreeSet};

use crate::reap::{ListedResource, tf_shape_run_id};
use crate::resolve;

/// Unix seconds since the epoch — the wall-clock currency of expiry
/// decisions (parsed from the records' RFC3339 UTC timestamps).
pub type UnixSeconds = i64;

/// The prefix every registry object lives under (`runs/<run-id>/...`).
/// The bucket's lifecycle rule ages the records out under this
/// prefix; the drift report's `reports/` prefix is a sibling.
pub const RUNS_PREFIX: &str = "runs/";

/// The active lease's object key: `runs/<run-id>/lease`. The object
/// exists ONLY while the run is live; its delete frees the id.
#[must_use]
pub fn lease_key(run_id: &str) -> String {
    format!("{RUNS_PREFIX}{run_id}/lease")
}

/// One run's whole key space (`runs/<run-id>/`) — the lease and
/// every generation's terminal record. The scoped-listing form
/// single-run readers use (attach's lease resolution disambiguating
/// an absent lease from an unreadable bucket), where [`RUNS_PREFIX`]
/// is the whole-registry form.
#[must_use]
pub fn run_prefix(run_id: &str) -> String {
    format!("{RUNS_PREFIX}{run_id}/")
}

/// A terminal record's object key:
/// `runs/<run-id>/records/<generation>.json` — append-only history,
/// one object per generation.
#[must_use]
pub fn record_key(run_id: &str, generation: &str) -> String {
    format!("{RUNS_PREFIX}{run_id}/records/{generation}.json")
}

/// One parsed registry object key: either a run's lease or one
/// generation's terminal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectKey {
    /// `runs/<run-id>/lease` for a valid run id.
    Lease {
        /// The run the lease belongs to.
        run_id: String,
    },
    /// `runs/<run-id>/records/<generation>.json` for a valid run id
    /// and a generation with no path separators.
    Record {
        /// The run the record belongs to.
        run_id: String,
        /// The generation the record is keyed by.
        generation: String,
    },
}

/// Whether a record-key generation token is key-safe: nonempty with
/// no path separator (the token's own format is
/// [`crate::run::new_generation_token`]'s business, not the
/// registry's — the key only round-trips it).
#[must_use]
fn valid_generation_token(generation: &str) -> bool {
    !generation.is_empty() && !generation.contains('/')
}

/// Parse a registry object key into its shape. `None` for anything
/// that is not `runs/<valid run-id>/lease` or
/// `runs/<valid run-id>/records/<generation>.json` — the loader
/// reports those loudly rather than guessing (an unknown key shape
/// is drift or format change, never a silently skipped record).
#[must_use]
pub fn parse_object_key(key: &str) -> Option<ObjectKey> {
    let rest = key.strip_prefix(RUNS_PREFIX)?;
    if let Some(run_id) = rest.strip_suffix("/lease") {
        if resolve::is_valid_run_id(run_id) {
            return Some(ObjectKey::Lease {
                run_id: run_id.to_string(),
            });
        }
        return None;
    }
    let record = rest.strip_suffix(".json")?;
    let (run_id, generation) = record.split_once("/records/")?;
    if resolve::is_valid_run_id(run_id) && valid_generation_token(generation) {
        Some(ObjectKey::Record {
            run_id: run_id.to_string(),
            generation: generation.to_string(),
        })
    } else {
        None
    }
}

/// The `gs://` URL for one object key (the argv builders' target).
#[must_use]
pub fn object_url(bucket: &str, key: &str) -> String {
    format!("gs://{bucket}/{key}")
}

// --- timestamps ---

/// Parse the registry's timestamp format — RFC3339 UTC,
/// second-precision, `Z`-suffixed (`2026-12-05T09:00:00Z`, exactly
/// the shape the design's record bodies show) — into unix seconds.
/// `None` for anything else: the writers produce this shape, so a
/// body carrying anything else (an offset, fractional seconds, a
/// format drift) is treated as UNPARSEABLE, which every consumer
/// handles conservatively (an unparseable `expires_at` keeps the run
/// live) rather than guessing a chronology.
#[must_use]
pub fn parse_rfc3339_utc(timestamp: &str) -> Option<UnixSeconds> {
    let bytes = timestamp.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'Z'),
    ];
    if !separators
        .iter()
        .all(|(idx, sep)| bytes.get(*idx) == Some(sep))
    {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let mut value: i64 = 0;
        for byte in bytes.get(range)? {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + i64::from(*byte - b'0');
        }
        Some(value)
    };
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
        return None;
    }
    // Day-of-month validity against the month length (leap-year
    // rule included): 2026-02-30 must not parse.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_len = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > month_len {
        return None;
    }
    // Howard Hinnant's days_from_civil: days between 1970-01-01 and
    // year-month-day, valid over the whole proleptic range.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Format unix seconds as the registry's timestamp format — the dual
/// of [`parse_rfc3339_utc`]: RFC3339 UTC, second-precision,
/// `Z`-suffixed. The writers ([`crate::run`]'s lease construction and
/// release timestamps) produce this shape so the readers' parser
/// round-trips it; the pair is pinned by test in both directions.
#[must_use]
pub fn format_rfc3339_utc(unix: UnixSeconds) -> String {
    let days = unix.div_euclid(86_400);
    let secs_of_day = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60,
    );
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's `civil_from_days`: the (year, month, day) of a
/// day count since 1970-01-01, valid over the whole proleptic range
/// — the exact inverse of the `days_from_civil` embedded in
/// [`parse_rfc3339_utc`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

// --- the record shapes ---

/// The state field of a record body: leases are `live`, terminal
/// records are `terminal`. A body whose state does not match its
/// object shape is malformed and the loader reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordState {
    /// The lease's state.
    Live,
    /// A terminal record's state.
    Terminal,
}

/// How a run ended: the tri-state the teardown already knows, plus
/// `orphaned-swept` for runs the reconciliation loop reclaims (the
/// design's `teardown_outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TeardownOutcome {
    /// The destroy completed.
    Destroyed,
    /// The teardown ran but the destroy failed.
    Failed,
    /// The reconciliation loop reclaimed the run.
    OrphanedSwept,
}

/// The reporting pointer a lease carries so the sweep's note finds
/// the run's home (best-effort, never blocking).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IssuePointer {
    /// The issue's project path.
    pub project: String,
    /// The issue's iid.
    pub iid: u64,
}

/// The active lease body (the design's record shape verbatim).
/// `project`, `zone`, `vm`, and `prefix` are derivable but recorded
/// anyway — routing and sweeping must not have to guess;
/// `pipeline_id` is load-bearing (the fast path's router, `None` for
/// operator runs with no dispatch pipeline behind them).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeaseRecord {
    /// The run id (reusable label; [`resolve::is_valid_run_id`]).
    pub run_id: String,
    /// The unique incarnation token `lrd run` mints per acquisition.
    pub generation: String,
    /// Always [`RecordState::Live`] for a lease.
    pub state: RecordState,
    /// When the lease was acquired (RFC3339 UTC).
    pub created: String,
    /// The wall-clock bound: the run is dead by construction once
    /// this passes, whatever the forge says.
    pub expires_at: String,
    /// The dispatch pipeline behind the run, when there is one.
    pub pipeline_id: Option<u64>,
    /// The GCP project the environment lives in.
    pub project: String,
    /// The zone the dev VM runs in.
    pub zone: String,
    /// The dev VM's name.
    pub vm: String,
    /// The run's resource prefix (`lrd-<run-id>-`).
    pub prefix: String,
    /// Where the run reports to humans.
    pub issue: Option<IssuePointer>,
}

impl LeaseRecord {
    /// The expiry decision for a wall clock: `Expired` once `now` has
    /// reached `expires_at` (the lease covers `[created,
    /// expires_at)`), `Unparseable` when `expires_at` is not the
    /// registry's timestamp format — which consumers treat as
    /// UNEXPIRED (a lease nobody can prove dead stays live) while
    /// reporting it loudly.
    #[must_use]
    pub fn expiry(&self, now: UnixSeconds) -> Expiry {
        match parse_rfc3339_utc(&self.expires_at) {
            Some(expires) if now >= expires => Expiry::Expired,
            Some(_) => Expiry::Unexpired,
            None => Expiry::Unparseable,
        }
    }
}

/// The expiry decision for a lease at a wall clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// `now` is at or past `expires_at`.
    Expired,
    /// `now` is before `expires_at`.
    Unexpired,
    /// `expires_at` does not parse — conservatively live, flagged.
    Unparseable,
}

/// A terminal record body (the design's record shape verbatim):
/// append-only history, one per generation, keyed by the generation
/// it records.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TerminalRecord {
    /// The run id.
    pub run_id: String,
    /// The generation this record is the terminal state of.
    pub generation: String,
    /// Always [`RecordState::Terminal`].
    pub state: RecordState,
    /// How the run ended.
    pub teardown_outcome: TeardownOutcome,
    /// When the lease was acquired (copied from the lease).
    pub created: String,
    /// When the run ended (RFC3339 UTC).
    pub finished: String,
    /// The reclaiming pass, for `orphaned-swept` records; `None` for
    /// teardown-written records.
    pub swept_by: Option<String>,
}

/// Parse a lease body, cross-checking it against the object key it
/// was read under: the body must name the key's run id and carry
/// `state: "live"`.
///
/// # Errors
///
/// A message (not a panic) naming the mismatch — the loader reports
/// the pair loudly and classifies the run as if the object were not
/// there (conservative).
pub fn parse_lease_body(key_run_id: &str, body: &str) -> Result<LeaseRecord, String> {
    let lease: LeaseRecord =
        serde_json::from_str(body).map_err(|e| format!("not a valid lease body: {e}"))?;
    if lease.run_id != key_run_id {
        return Err(format!(
            "the body names run {:?} but the key names {key_run_id:?}",
            lease.run_id
        ));
    }
    if lease.state != RecordState::Live {
        return Err(format!(
            "a lease body must carry state \"live\", not {:?}",
            lease.state
        ));
    }
    // Belt and braces against a foreign-written body: the generation
    // becomes part of a record key in release/reclaim, so a
    // separator-bearing token would path-traverse it. (The writer
    // validates at acquire; this guards the read side.)
    if !valid_generation_token(&lease.generation) {
        return Err(format!(
            "the lease's generation token {:?} is not key-safe",
            lease.generation
        ));
    }
    Ok(lease)
}

/// Parse a terminal-record body, cross-checking it against the
/// object key: the body must name the key's run id AND generation
/// and carry `state: "terminal"`.
///
/// # Errors
///
/// A message naming the mismatch; the loader reports it loudly.
pub fn parse_record_body(
    key_run_id: &str,
    key_generation: &str,
    body: &str,
) -> Result<TerminalRecord, String> {
    let record: TerminalRecord =
        serde_json::from_str(body).map_err(|e| format!("not a valid record body: {e}"))?;
    if record.run_id != key_run_id || record.generation != key_generation {
        return Err(format!(
            "the body names run {:?} generation {:?} but the key names \
             run {key_run_id:?} generation {key_generation:?}",
            record.run_id, record.generation
        ));
    }
    if record.state != RecordState::Terminal {
        return Err(format!(
            "a record body must carry state \"terminal\", not {:?}",
            record.state
        ));
    }
    Ok(record)
}

// --- the storage surface ---

/// A registry failure: the step that failed plus a specific message,
/// mirroring [`crate::reap::ReapError`]'s shape. Constructible from
/// outside the crate so [`RegistryStore`] fakes in the tests can
/// produce failures.
#[derive(Debug)]
pub struct RegistryError {
    /// Name of the failed step, e.g. `list`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl RegistryError {
    /// Build a step-named failure.
    #[must_use]
    pub fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

/// One stored object as the registry needs it: the body plus the
/// GCS object generation number — the delete-precondition token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    /// The object's body (a serialized record).
    pub body: String,
    /// The object's GCS generation number.
    pub generation: u64,
}

/// What a precondition-0 create found: created, or fenced because
/// the object already exists (the 412).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateOutcome {
    /// The object did not exist and was created.
    Created,
    /// The object already existed; nothing was written.
    AlreadyExists,
}

/// What a preconditioned delete found: deleted, or fenced because
/// the object's current state did not match the precondition (a
/// concurrent writer won the race, or the object is gone) — the
/// benign shape for both the release and the reclaim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The object was deleted under the given generation.
    Deleted,
    /// The precondition fenced the delete; nothing was removed.
    Fenced,
}

/// The object-storage surface the registry drives (the design's
/// GCS registry adapter, in the [`crate::reap::GceCompute`] style):
/// the real implementation ([`GcloudStorage`]) shells out to gcloud
/// storage; the tests provide fakes so the lease protocol — the
/// fences, the receipts, the record-first order — is pinned without
/// subprocesses.
pub trait RegistryStore {
    /// Create the object only if absent (GCS precondition 0): the
    /// lease's atomic create-if-not-exists.
    ///
    /// # Errors
    ///
    /// A [`RegistryError`] when the command could not run or failed
    /// with the object absent (a real failure); the 412 fence is
    /// [`CreateOutcome::AlreadyExists`], not an error.
    fn create_if_absent(&mut self, key: &str, body: &str) -> Result<CreateOutcome, RegistryError>;

    /// Read one object's body. `None` when the object is absent.
    ///
    /// # Errors
    ///
    /// A [`RegistryError`] when the read could not complete.
    fn get(&mut self, key: &str) -> Result<Option<String>, RegistryError>;

    /// Read one object's body AND its GCS object generation — two
    /// reads where the generation is needed (the lease paths: the
    /// generation is the delete-precondition token), one where it is
    /// not (record bodies).
    ///
    /// # Errors
    ///
    /// A [`RegistryError`] when the read could not complete.
    fn get_with_generation(&mut self, key: &str) -> Result<Option<StoredObject>, RegistryError>;

    /// List the keys under a prefix, in listing order.
    ///
    /// # Errors
    ///
    /// A [`RegistryError`] when the listing could not complete — a
    /// failed listing is a load failure (fail-closed), never a
    /// silently empty registry.
    fn list(&mut self, prefix: &str) -> Result<Vec<String>, RegistryError>;

    /// Delete the object under the object-generation precondition.
    ///
    /// # Errors
    ///
    /// A [`RegistryError`] when the command could not run or failed
    /// with the object UNCHANGED (a real failure); the 412 fence is
    /// [`DeleteOutcome::Fenced`], not an error.
    fn delete_if_generation(
        &mut self,
        key: &str,
        if_generation_match: u64,
    ) -> Result<DeleteOutcome, RegistryError>;
}

// --- the gcloud storage argv family ---

/// The create argv (including argv[0]): `cp` from stdin (`-`, so no
/// temp file) under the precondition-0 fence — GCS's atomic
/// create-if-not-exists, HTTP 412 as the fence. The bucket URL
/// carries the target (storage is URL-scoped; there is no
/// `--project` to pin, unlike the compute argv family).
#[must_use]
pub fn gcloud_create_argv(bucket: &str, key: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "storage".to_string(),
        "cp".to_string(),
        "-".to_string(),
        object_url(bucket, key),
        "--if-generation-match=0".to_string(),
    ]
}

/// The body-read argv (including argv[0]).
#[must_use]
pub fn gcloud_cat_argv(bucket: &str, key: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "storage".to_string(),
        "cat".to_string(),
        object_url(bucket, key),
    ]
}

/// The metadata-read argv (including argv[0]): `objects describe`
/// with JSON output, the source of an object's GCS generation
/// number (the delete-precondition token).
#[must_use]
pub fn gcloud_describe_argv(bucket: &str, key: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "storage".to_string(),
        "objects".to_string(),
        "describe".to_string(),
        object_url(bucket, key),
        "--format=json".to_string(),
    ]
}

/// The prefix-listing argv (including argv[0]): recursive, so the
/// nested records keys (`runs/<id>/records/...`) are enumerated in
/// the one cheap call the design requires.
#[must_use]
pub fn gcloud_list_argv(bucket: &str, prefix: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "storage".to_string(),
        "ls".to_string(),
        "--recursive".to_string(),
        object_url(bucket, prefix),
    ]
}

/// The preconditioned-delete argv (including argv[0]): the lease
/// delete's fence, `rm` under the object generation the actor read.
#[must_use]
pub fn gcloud_delete_argv(bucket: &str, key: &str, if_generation_match: u64) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "storage".to_string(),
        "rm".to_string(),
        object_url(bucket, key),
        format!("--if-generation-match={if_generation_match}"),
    ]
}

/// Parse `gcloud storage ls --recursive` output into object keys:
/// one `gs://<bucket>/<key>` URL per line. Lines that do not carry
/// the bucket's URL prefix count as malformed (a format change must
/// never become a silently empty registry).
#[must_use]
pub fn parse_ls_output(bucket: &str, stdout: &str) -> (Vec<String>, usize) {
    let url_prefix = format!("gs://{bucket}/");
    let mut keys = Vec::new();
    let mut malformed = 0;
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        match line.strip_prefix(&url_prefix) {
            Some(key) if !key.is_empty() => keys.push(key.to_string()),
            _ => malformed += 1,
        }
    }
    (keys, malformed)
}

/// Parse `gcloud storage objects describe --format=json` output for
/// the object's generation number. The Storage API reports the
/// generation as a digit STRING; a number is accepted too (belt and
/// braces against a CLI format change). `None` when the document
/// does not parse or carries no generation — a real failure for the
/// caller, never a guess.
#[must_use]
pub fn parse_describe_generation(stdout: &str) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(stdout).ok()?;
    match value.get("generation")? {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// The gcloud-backed [`RegistryStore`]: every operation is a real
/// `gcloud storage` subprocess, authenticated by whatever ambient
/// credential gcloud resolves (the reaper's `GcloudCompute`
/// delegation posture — the registry never handles a credential
/// itself). `path` is the `PATH` for the children, injected so tests
/// can substitute a fake `gcloud` the iap-ssh way.
///
/// Failed preconditions are classified by STATE, not gcloud's error
/// text: a failed create re-reads the key, a failed delete re-reads
/// the generation (see the module docs). The not-found shape for
/// `cat` is verified by a follow-up `ls` of the exact URL — one
/// extra subprocess on the absent path only.
pub struct GcloudStorage<'a> {
    bucket: &'a str,
    path: &'a str,
}

impl<'a> GcloudStorage<'a> {
    /// Build the adapter for one bucket, spawning children out of
    /// `path`.
    #[must_use]
    pub fn new(bucket: &'a str, path: &'a str) -> Self {
        Self { bucket, path }
    }

    /// Run one argv, returning (success, stdout, stderr). `step`
    /// names the failing operation in errors (the trait method the
    /// argv belongs to).
    fn run(
        &self,
        step: &'static str,
        argv: &[String],
        stdin: Option<&str>,
    ) -> Result<(bool, String, String), RegistryError> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .env("PATH", self.path)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| RegistryError::new(step, format!("failed to run gcloud: {e}")))?;
        if let Some(body) = stdin {
            // A broken pipe here is not an error to report: a fenced
            // cp (the 412) can exit before reading stdin, and the
            // exit status below is the truth either way.
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(body.as_bytes());
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|e| RegistryError::new(step, format!("gcloud did not finish: {e}")))?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }

    /// Whether the exact object URL lists (the not-found oracle for
    /// a failed `cat` — state, not error text).
    fn exists(&self, key: &str) -> Result<bool, RegistryError> {
        let argv = vec![
            "gcloud".to_string(),
            "storage".to_string(),
            "ls".to_string(),
            object_url(self.bucket, key),
        ];
        let (ok, _, _) = self.run("list", &argv, None)?;
        Ok(ok)
    }
}

impl RegistryStore for GcloudStorage<'_> {
    fn create_if_absent(&mut self, key: &str, body: &str) -> Result<CreateOutcome, RegistryError> {
        let argv = gcloud_create_argv(self.bucket, key);
        let (ok, _, stderr) = self.run("create", &argv, Some(body))?;
        if ok {
            return Ok(CreateOutcome::Created);
        }
        // State-verify the fence: a 412 means the object exists; an
        // object that is (now) absent means the create really failed.
        match self.get(key) {
            Ok(Some(_)) => Ok(CreateOutcome::AlreadyExists),
            Ok(None) => Err(RegistryError::new(
                "create",
                format!(
                    "gcloud storage cp exited failing and {} is absent — \
                     the create did not happen ({})",
                    object_url(self.bucket, key),
                    stderr.trim()
                ),
            )),
            Err(e) => Err(RegistryError::new(
                "create",
                format!("the create failed and its state check failed too: {e}"),
            )),
        }
    }

    fn get(&mut self, key: &str) -> Result<Option<String>, RegistryError> {
        let argv = gcloud_cat_argv(self.bucket, key);
        let (ok, stdout, stderr) = self.run("get", &argv, None)?;
        if ok {
            return Ok(Some(stdout));
        }
        if self.exists(key)? {
            Err(RegistryError::new(
                "get",
                format!(
                    "gcloud storage cat failed on a present object: {}",
                    stderr.trim()
                ),
            ))
        } else {
            Ok(None)
        }
    }

    fn get_with_generation(&mut self, key: &str) -> Result<Option<StoredObject>, RegistryError> {
        let Some(body) = self.get(key)? else {
            return Ok(None);
        };
        let argv = gcloud_describe_argv(self.bucket, key);
        let (ok, stdout, stderr) = self.run("describe", &argv, None)?;
        if !ok {
            return Err(RegistryError::new(
                "get",
                format!(
                    "gcloud storage objects describe failed on a present object: {}",
                    stderr.trim()
                ),
            ));
        }
        let generation = parse_describe_generation(&stdout).ok_or_else(|| {
            RegistryError::new(
                "get",
                format!(
                    "the describe output for {} carries no generation number",
                    object_url(self.bucket, key)
                ),
            )
        })?;
        Ok(Some(StoredObject { body, generation }))
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<String>, RegistryError> {
        let argv = gcloud_list_argv(self.bucket, prefix);
        let (ok, stdout, stderr) = self.run("list", &argv, None)?;
        if !ok {
            return Err(RegistryError::new(
                "list",
                format!(
                    "gcloud storage ls exited failing: {} (an empty registry must \
                     list clean, never error — this is a real failure)",
                    stderr.trim()
                ),
            ));
        }
        let (keys, malformed) = parse_ls_output(self.bucket, &stdout);
        if malformed > 0 {
            return Err(RegistryError::new(
                "list",
                format!(
                    "{malformed} listing line(s) did not carry the bucket URL \
                     prefix (a gcloud format change?) — refusing to treat that \
                     as an empty registry"
                ),
            ));
        }
        Ok(keys)
    }

    fn delete_if_generation(
        &mut self,
        key: &str,
        if_generation_match: u64,
    ) -> Result<DeleteOutcome, RegistryError> {
        let argv = gcloud_delete_argv(self.bucket, key, if_generation_match);
        let (ok, _, stderr) = self.run("delete", &argv, None)?;
        if ok {
            return Ok(DeleteOutcome::Deleted);
        }
        // State-verify the fence: the object's current generation
        // against the precondition. A mismatch or an absent object
        // is the 412 (concurrent writer won); UNCHANGED is real.
        match self.get_with_generation(key) {
            Ok(Some(current)) if current.generation == if_generation_match => {
                Err(RegistryError::new(
                    "delete",
                    format!(
                        "gcloud storage rm exited failing with the object \
                         unchanged at generation {if_generation_match}: {}",
                        stderr.trim()
                    ),
                ))
            }
            Ok(_) => Ok(DeleteOutcome::Fenced),
            Err(e) => Err(RegistryError::new(
                "delete",
                format!("the delete failed and its state check failed too: {e}"),
            )),
        }
    }
}

// --- the loaded registry ---

/// A lease as the pass read it: the body plus the object's GCS
/// generation — the delete-precondition token the reclaim keys to
/// (the object generation THE PASS READ, never a fresh one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSnapshot {
    /// The lease body.
    pub lease: LeaseRecord,
    /// The object's GCS generation number as read.
    pub object_generation: u64,
}

/// One run's registry entry: its lease (when live) and every
/// generation's terminal records (history).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunEntry {
    /// The active lease, when the run has one.
    pub lease: Option<LeaseSnapshot>,
    /// The terminal records, keyed by generation.
    pub records: Vec<TerminalRecord>,
}

impl RunEntry {
    /// The terminal record for one generation, when present.
    #[must_use]
    pub fn record_for(&self, generation: &str) -> Option<&TerminalRecord> {
        self.records
            .iter()
            .find(|record| record.generation == generation)
    }
}

/// The whole registry as one pass loaded it: the runs the registry
/// knows (lease and/or records), plus the loud debris list — keys
/// that did not parse as registry objects, and bodies that failed
/// their cross-checks. Debris never silently disappears: the caller
/// reports it (a registry that cannot explain its own objects is a
/// format change or tampering, and classification stays
/// conservative about anything it could not read).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistrySnapshot {
    /// The known runs, keyed by run id (sorted).
    pub runs: BTreeMap<String, RunEntry>,
    /// Keys under `runs/` that are not lease/record shapes, or whose
    /// bodies failed cross-checks, with the reason.
    pub unparseable_objects: Vec<String>,
}

impl RegistrySnapshot {
    /// One run's entry.
    #[must_use]
    pub fn run(&self, run_id: &str) -> Option<&RunEntry> {
        self.runs.get(run_id)
    }

    /// Whether the registry knows the run id at all (lease or
    /// records) — the never-registered boundary's lookup.
    #[must_use]
    pub fn knows(&self, run_id: &str) -> bool {
        self.runs.contains_key(run_id)
    }
}

/// Load the registry: one prefix listing of `runs/`, then the lease
/// bodies (with their object generations — the reclaim's
/// precondition tokens) and the record bodies. Every listed key is
/// accounted: shape-unknown keys and cross-check failures land in
/// [`RegistrySnapshot::unparseable_objects`] (loud, conservative),
/// while a FAILED READ of a listed object is a hard error — the
/// snapshot would be incomplete, and an incomplete snapshot must
/// never drive deletions (the reaper's fail-closed listing rule).
///
/// # Errors
///
/// A [`RegistryError`] when the listing or any listed object's read
/// failed.
pub fn load(store: &mut dyn RegistryStore) -> Result<RegistrySnapshot, RegistryError> {
    let keys = store.list(RUNS_PREFIX)?;
    let mut snapshot = RegistrySnapshot::default();
    for key in keys {
        match parse_object_key(&key) {
            Some(ObjectKey::Lease { run_id }) => match store.get_with_generation(&key) {
                Ok(Some(object)) => match parse_lease_body(&run_id, &object.body) {
                    Ok(lease) => {
                        snapshot.runs.entry(run_id).or_default().lease = Some(LeaseSnapshot {
                            lease,
                            object_generation: object.generation,
                        });
                    }
                    Err(reason) => snapshot
                        .unparseable_objects
                        .push(format!("{key}: {reason}")),
                },
                Ok(None) => snapshot
                    .unparseable_objects
                    .push(format!("{key}: listed but unreadable (vanished mid-load)")),
                Err(e) => return Err(e),
            },
            Some(ObjectKey::Record { run_id, generation }) => match store.get(&key) {
                Ok(Some(body)) => match parse_record_body(&run_id, &generation, &body) {
                    Ok(record) => {
                        snapshot
                            .runs
                            .entry(run_id)
                            .or_default()
                            .records
                            .push(record);
                    }
                    Err(reason) => snapshot
                        .unparseable_objects
                        .push(format!("{key}: {reason}")),
                },
                Ok(None) => snapshot
                    .unparseable_objects
                    .push(format!("{key}: listed but unreadable (vanished mid-load)")),
                Err(e) => return Err(e),
            },
            None => snapshot
                .unparseable_objects
                .push(format!("{key}: not a registry object shape")),
        }
    }
    for entry in snapshot.runs.values_mut() {
        // Listing order is the bucket's; the decision tables and the
        // tests want deterministic history.
        entry
            .records
            .sort_by(|a, b| a.generation.cmp(&b.generation));
    }
    Ok(snapshot)
}

// --- the fast path's forge oracle, as data ---

/// What the fast path could establish about a leased run's
/// pipeline: the design's strictly-an-accelerator rule — `Unknown`
/// (forge unreachable, no token, or no pipeline behind an operator
/// run) degrades to the TTL bound and the run WAITS; cleanup is
/// paced, never blocked, never forge-dependent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineVerdict {
    /// The pipeline ended: success, failed, or canceled.
    Terminal,
    /// The pipeline was reached and has not ended.
    NotTerminal,
    /// No verdict could be established.
    Unknown,
}

/// Map a pipeline-status GET's answer (the status string, `None`
/// when the GET itself failed or was not attempted) to a verdict.
/// Terminal is exactly success/failed/canceled — the design's
/// wording; the British spelling is tolerated as input (cheap), and
/// every other reached status (running, pending, manual, ...) is
/// `NotTerminal`.
#[must_use]
pub fn pipeline_status_verdict(status: Option<&str>) -> PipelineVerdict {
    match status {
        None => PipelineVerdict::Unknown,
        Some("success" | "failed" | "canceled" | "cancelled") => PipelineVerdict::Terminal,
        Some(_) => PipelineVerdict::NotTerminal,
    }
}

/// The fast path's precomputed verdicts, keyed by pipeline id —
/// data, so the classification table stays a pure function of its
/// inputs. Absent pipelines read as [`PipelineVerdict::Unknown`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipelineStatuses {
    verdicts: BTreeMap<u64, PipelineVerdict>,
}

impl PipelineStatuses {
    /// An empty table (every pipeline `Unknown` — the forge-blind
    /// pass).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one pipeline's verdict (builder style, for tests and the
    /// pass's GET loop alike).
    #[must_use]
    pub fn with(mut self, pipeline_id: u64, verdict: PipelineVerdict) -> Self {
        self.verdicts.insert(pipeline_id, verdict);
        self
    }

    /// One pipeline's verdict: the table's entry, `Unknown` for an
    /// absent id or a lease with no pipeline at all.
    #[must_use]
    pub fn verdict(&self, pipeline_id: Option<u64>) -> PipelineVerdict {
        match pipeline_id {
            Some(id) => self
                .verdicts
                .get(&id)
                .copied()
                .unwrap_or(PipelineVerdict::Unknown),
            None => PipelineVerdict::Unknown,
        }
    }
}

// --- the classification table ---

/// What the pass should do with one listed resource. The table's
/// verdicts: DELETE for a dead run's stragglers (however its death
/// was established), KEEP for everything else — live runs,
/// never-registered drift, reserved ids, unparsable names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Delete the resource (the pass's apply still gates this).
    Delete(DeleteReason),
    /// Keep the resource.
    Keep(KeepReason),
}

/// Why a resource's run is dead — the DELETE rows, in the table's
/// first-match order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteReason {
    /// The fast path: the lease's pipeline is terminal and no record
    /// of that generation exists — the teardown never finished. The
    /// cancel residual is the canonical case; a successful pipeline
    /// whose release failed to record is the same shape.
    FastPath,
    /// The wall-clock bound: the lease expired. Loud, and
    /// forge-independent by construction.
    ExpiredLease,
    /// A terminal record exists and no lease: the run ended; these
    /// are its stragglers.
    TerminalRecord,
    /// A terminal record of the LEASE'S OWN generation exists: the
    /// record wins — the lease is an interrupted release the reclaim
    /// step finishes.
    InterruptedRelease,
}

/// Why a resource is kept — the KEEP rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepReason {
    /// An unexpired lease no record shadows: the run is live. The
    /// lease also wins over EARLIER generations' records (id reuse:
    /// those stragglers wait out the live run).
    LiveLease,
    /// The resolved owner has no registry entry: drift — reported,
    /// never auto-deleted (the ownership boundary).
    NeverRegistered,
    /// The resolved owner is the reserved legacy stack id.
    Reserved,
    /// The name does not parse to any run.
    Unparsable,
}

/// How a name's owner was resolved — reporting data for the pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerRoute {
    /// The tf-shape parse named the owner (`lrd-<X>-<tf-suffix>`):
    /// structural, before any liveness — the reaper's guard 2
    /// transposed.
    TfShape,
    /// The longest match against the registry's live set named the
    /// owner: the reaper's guard 3, keyed on leases instead of the
    /// instance listing.
    LivePrefix,
    /// The name sits inside the resolved owner's subject namespace
    /// `lrd-<X>-t-` — emitted for a registry-known owner (the
    /// longest known candidate, no live one existing) and for an
    /// unknown drift owner alike.
    SubjectNamespace,
    /// A bare-prefix parse named the owner — the name is under
    /// `lrd-<X>-` but not under its subject namespace: emitted for a
    /// registry-known owner and for an unknown drift owner alike.
    BarePrefix,
}

/// One listed resource's owner resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerResolution {
    /// The run id the name resolved to.
    pub run_id: String,
    /// How it was resolved.
    pub route: OwnerRoute,
}

/// One classified resource: the listing entry, its owner, and the
/// table's verdict for that owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedEntry {
    /// The listed resource.
    pub resource: ListedResource,
    /// The resolved owner.
    pub owner: Option<OwnerResolution>,
    /// The verdict.
    pub verdict: Verdict,
}

/// The classification of one whole listing: per-resource entries,
/// the drift set (never-registered owner ids, deduplicated — the
/// drift report's input), the live set the resolution used, and the
/// leases whose `expires_at` did not parse (kept live
/// conservatively, reported loudly).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Classification {
    /// One entry per listed resource, in listing order.
    pub entries: Vec<ClassifiedEntry>,
    /// The never-registered owner run ids (sorted, deduplicated).
    pub drift_run_ids: Vec<String>,
    /// The registry's live set the owner resolution used (sorted).
    pub live_run_ids: Vec<String>,
    /// Run ids whose lease `expires_at` did not parse (deduplicated,
    /// sorted).
    pub unparseable_expiry_leases: Vec<String>,
}

/// The registry's live set: runs with an unexpired lease that no
/// record of its own generation shadows and whose pipeline the fast
/// path has not established terminal. This is the set the hyphen
/// ambiguity resolves against (the design's rule: the longest match
/// against the LIVE set, keyed on the registry rather than the
/// listing) — so a fast-path-dead run's prefix stops protecting
/// names exactly when its death is provable, and an expired run's
/// prefix stops immediately.
#[must_use]
pub fn live_run_ids(
    registry: &RegistrySnapshot,
    pipelines: &PipelineStatuses,
    now: UnixSeconds,
) -> Vec<String> {
    registry
        .runs
        .iter()
        .filter(|(_, entry)| matches!(deadness(entry, pipelines, now), Deadness::Live))
        .map(|(run_id, _)| run_id.clone())
        .collect()
}

/// One run's deadness — the decision table's first-match order over
/// its registry entry. The KEEP shape is [`Deadness::Live`]; every
/// DELETE row maps to a reason. Row order (the design's table, first
/// match wins): the fast path (which requires no record of the
/// lease's generation) precedes the unexpired-lease KEEP it
/// overrides; expiry precedes the record-wins row; a record with no
/// lease is terminal by history alone.
fn deadness(entry: &RunEntry, pipelines: &PipelineStatuses, now: UnixSeconds) -> Deadness {
    let Some(lease) = &entry.lease else {
        // No lease: dead iff history says the run ended. (An entry
        // with neither lease nor records cannot come out of `load`;
        // treat it as live — conservative.)
        if entry.records.is_empty() {
            return Deadness::Live;
        }
        return Deadness::Dead(DeleteReason::TerminalRecord);
    };
    let shadowed = entry.record_for(&lease.lease.generation).is_some();
    if !shadowed && pipelines.verdict(lease.lease.pipeline_id) == PipelineVerdict::Terminal {
        return Deadness::Dead(DeleteReason::FastPath);
    }
    if !shadowed && lease.lease.expiry(now) != Expiry::Expired {
        return Deadness::Live;
    }
    if lease.lease.expiry(now) == Expiry::Expired {
        return Deadness::Dead(DeleteReason::ExpiredLease);
    }
    Deadness::Dead(DeleteReason::InterruptedRelease)
}

/// The internal shape of the table's first column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deadness {
    /// The unexpired, unshadowed, not-provably-gone lease: KEEP.
    Live,
    /// Dead, with the DELETE row that matched.
    Dead(DeleteReason),
}

/// The valid run ids `X` such that `name` sits inside `lrd-<X>-`:
/// every hyphen-bounded prefix of the name's middle that is a valid
/// run id (the name must continue past `X` with a hyphen, so the
/// final segment alone is never a candidate). These are the
/// plausible owners — trio names, subjects, and bare stragglers all
/// resolve out of this set.
fn prefix_candidates(name: &str) -> Vec<&str> {
    let Some(middle) = name.strip_prefix("lrd-") else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for (idx, ch) in middle.char_indices() {
        if ch == '-' {
            let candidate = &middle[..idx];
            if resolve::is_valid_run_id(candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

/// The valid run ids `X` such that `name` sits inside run `X`'s
/// SUBJECT namespace `lrd-<X>-t-`: the middle must continue with
/// `t-` right after `X`'s hyphen boundary.
fn subject_candidates(name: &str) -> Vec<&str> {
    let Some(middle) = name.strip_prefix("lrd-") else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for (idx, ch) in middle.char_indices() {
        if ch == '-' && middle[idx + 1..].starts_with("t-") {
            let candidate = &middle[..idx];
            if resolve::is_valid_run_id(candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

/// Resolve one name's owner against the live set and the registry,
/// in the reaper's guard order transposed to the whole project:
///
/// 1. The tf-shape parse (`lrd-<X>-<tf-suffix>`, `X` a valid run
///    id) is STRUCTURAL — it names the owner regardless of
///    liveness or registration (the reaper's guard 2, the
///    load-bearing cross-run guard: `lrd-foo-t-vm` is run `foo-t`'s
///    dev VM, never run `foo`'s subject, however it came to exist).
/// 2. Otherwise the LONGEST candidate in the registry's live set
///    (the reaper's guard 3): a live run's whole prefix is excluded,
///    conservatively in both hyphen directions.
/// 3. Otherwise the LONGEST registry-KNOWN candidate (no live
///    candidate exists, so every candidate is dead or unknown; the
///    longest known one is the dead run whose stragglers these are).
/// 4. Otherwise (nothing known) the shape parses name the drift:
///    the longest subject-boundary candidate, else the longest bare
///    candidate — a fresh environment's own names would parse to
///    itself most specifically.
#[must_use]
fn resolve_owner(
    name: &str,
    live: &BTreeSet<String>,
    registry: &RegistrySnapshot,
) -> Option<OwnerResolution> {
    // 1. The structural tf-shape parse.
    if let Some(shaped) = tf_shape_run_id(name)
        && resolve::is_valid_run_id(shaped)
    {
        return Some(OwnerResolution {
            run_id: shaped.to_string(),
            route: OwnerRoute::TfShape,
        });
    }
    let candidates = prefix_candidates(name);
    // 2. The longest live candidate.
    if let Some(owner) = candidates
        .iter()
        .copied()
        .filter(|candidate| live.contains(*candidate))
        .max_by_key(|candidate| candidate.len())
    {
        return Some(OwnerResolution {
            run_id: owner.to_string(),
            route: OwnerRoute::LivePrefix,
        });
    }
    // 3. The longest known candidate.
    if let Some(owner) = candidates
        .iter()
        .copied()
        .filter(|candidate| registry.knows(candidate))
        .max_by_key(|candidate| candidate.len())
    {
        let route = if name.starts_with(&crate::reap::subject_prefix(owner)) {
            OwnerRoute::SubjectNamespace
        } else {
            OwnerRoute::BarePrefix
        };
        return Some(OwnerResolution {
            run_id: owner.to_string(),
            route,
        });
    }
    // 4. Drift: the shape parses, most specific first.
    let subjects = subject_candidates(name);
    if let Some(owner) = subjects
        .iter()
        .copied()
        .max_by_key(|candidate| candidate.len())
    {
        return Some(OwnerResolution {
            run_id: owner.to_string(),
            route: OwnerRoute::SubjectNamespace,
        });
    }
    let owner = candidates
        .iter()
        .copied()
        .max_by_key(|candidate| candidate.len())?;
    Some(OwnerResolution {
        run_id: owner.to_string(),
        route: OwnerRoute::BarePrefix,
    })
}

/// Classify a listing against the registry: the design's decision
/// table, first match wins, applied per resource through its
/// resolved owner. Pure — the pass supplies the registry snapshot,
/// the precomputed pipeline verdicts, and the wall clock.
///
/// The never-registered row is the ownership boundary: a name whose
/// resolved owner has no registry entry is KEPT and collected into
/// the drift set, never auto-deleted. Reserved and unparsable names
/// are kept outright.
#[must_use]
pub fn classify(
    resources: &[ListedResource],
    registry: &RegistrySnapshot,
    pipelines: &PipelineStatuses,
    now: UnixSeconds,
) -> Classification {
    let live: BTreeSet<String> = live_run_ids(registry, pipelines, now).into_iter().collect();
    let mut classification = Classification {
        live_run_ids: live.iter().cloned().collect(),
        ..Classification::default()
    };
    let mut drift: BTreeSet<String> = BTreeSet::new();
    let mut unparseable_expiry: BTreeSet<String> = BTreeSet::new();
    for resource in resources {
        let owner = resolve_owner(&resource.name, &live, registry);
        let verdict = match &owner {
            // Unparsable: no `lrd-` prefix, or no candidate at all.
            None => Verdict::Keep(KeepReason::Unparsable),
            Some(owner) if owner.run_id == crate::run::RESERVED_RUN_ID => {
                Verdict::Keep(KeepReason::Reserved)
            }
            Some(owner) => match registry.run(&owner.run_id) {
                None => {
                    drift.insert(owner.run_id.clone());
                    Verdict::Keep(KeepReason::NeverRegistered)
                }
                Some(entry) => {
                    if let Some(lease) = &entry.lease
                        && lease.lease.expiry(now) == Expiry::Unparseable
                    {
                        unparseable_expiry.insert(owner.run_id.clone());
                    }
                    match deadness(entry, pipelines, now) {
                        Deadness::Live => Verdict::Keep(KeepReason::LiveLease),
                        Deadness::Dead(reason) => Verdict::Delete(reason),
                    }
                }
            },
        };
        classification.entries.push(ClassifiedEntry {
            resource: resource.clone(),
            owner,
            verdict,
        });
    }
    classification.drift_run_ids = drift.into_iter().collect();
    // Deduplicated like the drift set: one entry per run however
    // many of its resources the listing carried — slice 3's report
    // consumes the set, not a per-resource tally.
    classification.unparseable_expiry_leases = unparseable_expiry.into_iter().collect();
    classification
}

// --- reclaim eligibility ---

/// Why a lease is reclaimable — the three shapes the design's
/// reclaim step finishes: the run is dead (by TTL, by the fast path,
/// or by its own record) and its release never completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimReason {
    /// The lease expired (the wall-clock bound).
    ExpiredLease,
    /// The fast path established the dispatch gone.
    FastPath,
    /// A record of the lease's own generation shadows it (an
    /// interrupted release).
    InterruptedRelease,
}

/// Whether a run's lease is reclaimable this pass: the table must
/// have established the run dead WHILE a lease still exists. A live
/// run's unexpired lease is NEVER touched; a run with no lease has
/// nothing to reclaim.
#[must_use]
pub fn reclaim_reason(
    entry: &RunEntry,
    pipelines: &PipelineStatuses,
    now: UnixSeconds,
) -> Option<ReclaimReason> {
    entry.lease.as_ref()?;
    match deadness(entry, pipelines, now) {
        Deadness::Dead(DeleteReason::FastPath) => Some(ReclaimReason::FastPath),
        Deadness::Dead(DeleteReason::ExpiredLease) => Some(ReclaimReason::ExpiredLease),
        Deadness::Dead(DeleteReason::InterruptedRelease) => Some(ReclaimReason::InterruptedRelease),
        // Live, or (unreachable with a lease present — the row
        // requires no lease) a history-only entry: nothing to finish.
        Deadness::Live | Deadness::Dead(DeleteReason::TerminalRecord) => None,
    }
}

// --- the lease operations ---

/// Why an acquire failed. [`AcquireError::Held`] is the 412 made
/// useful: it carries the winner's facts so `lrd run`'s fail-fast
/// message can name them.
#[derive(Debug)]
pub enum AcquireError {
    /// The run id is reserved for the legacy stack (the refusal
    /// message, from [`crate::run::run_id_reservation_refusal`]).
    Reserved(String),
    /// The run id is not a safe name component.
    InvalidRunId(String),
    /// The lease body is not acquirable (state, prefix, generation,
    /// or `expires_at` does not parse — a garbage TTL would make the
    /// run undeletable by the wall-clock bound, so it is refused at
    /// the door).
    InvalidLease(String),
    /// The precondition-0 create was fenced: the id is held. The
    /// current lease's facts when they were readable (boxed: the
    /// record body is large and this variant is the error path, not
    /// the hot one).
    Held {
        /// The run id that was being acquired.
        run_id: String,
        /// The holding lease, when the winner's body could be read.
        current: Option<Box<LeaseRecord>>,
    },
    /// The storage surface failed.
    Store(RegistryError),
}

impl std::fmt::Display for AcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reserved(message) | Self::InvalidRunId(message) | Self::InvalidLease(message) => {
                write!(f, "{message}")
            }
            Self::Held { run_id, current } => match current {
                Some(lease) => write!(
                    f,
                    "run id {run_id:?} is already leased by pipeline {} (created {}, \
                     expires {}, generation {:?}) — wait out the lease (the reconcile \
                     sweep frees the id once the run is dead), cancel that pipeline, \
                     or pick a new run id",
                    lease
                        .pipeline_id
                        .map_or_else(|| "none (an operator run)".to_string(), |id| id.to_string()),
                    lease.created,
                    lease.expires_at,
                    lease.generation
                ),
                None => write!(
                    f,
                    "run id {run_id:?} is already leased (the holding lease's body \
                     could not be read) — see the registry bucket, or pick a new run id"
                ),
            },
            Self::Store(e) => write!(f, "registry: {e}"),
        }
    }
}

/// Acquire a run's lease: the precondition-0 create, the design's
/// FIRST cloud effect for `lrd run`. Exactly one of two racers
/// wins; the loser fails fast with the winner's facts
/// ([`AcquireError::Held`]). The lease body is validated before any
/// storage call — a reserved or invalid run id, a wrong prefix, or
/// an unparseable `expires_at` never reaches the bucket.
///
/// # Errors
///
/// [`AcquireError::Held`] on the 412 fence; the other variants for
/// validation refusals and storage failures.
pub fn acquire(store: &mut dyn RegistryStore, lease: &LeaseRecord) -> Result<(), AcquireError> {
    if let Some(message) = crate::run::run_id_reservation_refusal(&lease.run_id) {
        return Err(AcquireError::Reserved(message));
    }
    if !resolve::is_valid_run_id(&lease.run_id) {
        return Err(AcquireError::InvalidRunId(format!(
            "invalid run id {:?}: must be 1-{} characters of lowercase letters, \
             digits, or interior hyphens",
            lease.run_id,
            resolve::MAX_RUN_ID_LEN
        )));
    }
    if lease.prefix != resolve::resource_prefix(&lease.run_id) {
        return Err(AcquireError::InvalidLease(format!(
            "the lease's prefix field is {:?} but run {:?}'s prefix is {:?}",
            lease.prefix,
            lease.run_id,
            resolve::resource_prefix(&lease.run_id)
        )));
    }
    if !valid_generation_token(&lease.generation) {
        return Err(AcquireError::InvalidLease(format!(
            "the lease's generation token {:?} is not key-safe",
            lease.generation
        )));
    }
    if parse_rfc3339_utc(&lease.expires_at).is_none() {
        return Err(AcquireError::InvalidLease(format!(
            "the lease's expires_at {:?} is not an RFC3339 UTC timestamp \
             (YYYY-MM-DDTHH:MM:SSZ) — an unparseable TTL would make the run \
             undeletable by the wall-clock bound",
            lease.expires_at
        )));
    }
    let body = serde_json::to_string(lease)
        .map_err(|e| AcquireError::Store(RegistryError::new("serialize", e.to_string())))?;
    let key = lease_key(&lease.run_id);
    match store.create_if_absent(&key, &body) {
        Ok(CreateOutcome::Created) => Ok(()),
        Ok(CreateOutcome::AlreadyExists) => {
            let current = store
                .get(&key)
                .map_err(AcquireError::Store)?
                .and_then(|body| parse_lease_body(&lease.run_id, &body).ok())
                .map(Box::new);
            Err(AcquireError::Held {
                run_id: lease.run_id.clone(),
                current,
            })
        }
        Err(e) => Err(AcquireError::Store(e)),
    }
}

/// What a release did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// The terminal record was written and the lease deleted.
    Released,
    /// No lease existed (never registered, or someone else's
    /// release won first) — nothing to do.
    NoLease,
    /// The record was written but the lease delete was fenced: a
    /// concurrent writer won the race (the benign 412 — nothing of
    /// the winner's was deleted).
    ConcurrentRelease,
}

/// Why a release refused.
#[derive(Debug)]
pub enum ReleaseError {
    /// The generation receipt failed: the lease body names a
    /// different generation than the actor holds — the run id was
    /// freed and re-acquired by a replacement run, and this stale
    /// actor must touch nothing (the cross-runner form of the local
    /// `run.lock` fence).
    StaleGeneration {
        /// The run id being released.
        run_id: String,
        /// The generation this actor holds.
        actor_generation: String,
        /// The generation the lease names.
        lease_generation: String,
    },
    /// The storage surface failed. A failed release leaves the lease
    /// held — the TTL reclaims it, slower, still correct.
    Store(RegistryError),
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleGeneration {
                run_id,
                actor_generation,
                lease_generation,
            } => write!(
                f,
                "the lease for run {run_id:?} names generation {lease_generation:?} but \
                 this teardown belongs to generation {actor_generation:?} — the run id \
                 was freed and re-acquired by a replacement run; refusing to release"
            ),
            Self::Store(e) => write!(f, "registry: {e}"),
        }
    }
}

/// Release a run's lease — every teardown path that completes a
/// destroy, in the record-first order: verify the generation
/// receipt, write the terminal record for the actor's generation
/// (create-if-absent: a crashed prior release's record is kept as
/// is), THEN delete the lease under the object-generation
/// precondition of the read that verified the receipt. A crash
/// between the two leaves the record-wins shape the classifier and
/// reclaim finish; lease-first would leave a dead run with neither.
///
/// # Errors
///
/// [`ReleaseError::StaleGeneration`] when the receipt fails (loud,
/// nothing written or deleted); [`ReleaseError::Store`] for storage
/// failures.
pub fn release(
    store: &mut dyn RegistryStore,
    run_id: &str,
    actor_generation: &str,
    outcome: TeardownOutcome,
    finished_at: &str,
) -> Result<ReleaseOutcome, ReleaseError> {
    if !resolve::is_valid_run_id(run_id) {
        return Err(ReleaseError::Store(RegistryError::new(
            "release",
            format!("invalid run id {run_id:?}"),
        )));
    }
    let key = lease_key(run_id);
    let Some(current) = store
        .get_with_generation(&key)
        .map_err(ReleaseError::Store)?
    else {
        return Ok(ReleaseOutcome::NoLease);
    };
    let lease = parse_lease_body(run_id, &current.body).map_err(|reason| {
        ReleaseError::Store(RegistryError::new(
            "release",
            format!("the lease body no longer parses: {reason}"),
        ))
    })?;
    // The generation receipt, BEFORE any write: a stale actor must
    // not even append history for a run it no longer is.
    if lease.generation != actor_generation {
        return Err(ReleaseError::StaleGeneration {
            run_id: run_id.to_string(),
            actor_generation: actor_generation.to_string(),
            lease_generation: lease.generation,
        });
    }
    let record = TerminalRecord {
        run_id: run_id.to_string(),
        generation: actor_generation.to_string(),
        state: RecordState::Terminal,
        teardown_outcome: outcome,
        created: lease.created.clone(),
        finished: finished_at.to_string(),
        swept_by: None,
    };
    write_terminal_record(store, &record).map_err(ReleaseError::Store)?;
    match store.delete_if_generation(&key, current.generation) {
        Ok(DeleteOutcome::Deleted) => Ok(ReleaseOutcome::Released),
        Ok(DeleteOutcome::Fenced) => Ok(ReleaseOutcome::ConcurrentRelease),
        Err(e) => Err(ReleaseError::Store(e)),
    }
}

/// What a reclaim did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimOutcome {
    /// The terminal record was written and the lease deleted under
    /// the pass-read generation.
    Reclaimed,
    /// The lease was already gone (a concurrent release won) —
    /// nothing to do.
    AlreadyReleased,
    /// The record was written but the lease delete was fenced —
    /// the benign 412.
    Fenced,
}

/// Why a reclaim refused.
#[derive(Debug)]
pub enum ReclaimError {
    /// The generation receipt failed: the lease body no longer names
    /// the generation being reclaimed — a replacement lease appeared
    /// between the pass's read and its delete. Refused LOUDLY;
    /// nothing was written or deleted. (The replacement body is
    /// boxed: it is the error path, not the hot one.)
    ReplacementLease {
        /// The run id being reclaimed.
        run_id: String,
        /// The generation the pass established dead and is
        /// reclaiming.
        reclaimed_generation: String,
        /// The replacement lease now holding the id.
        current: Box<LeaseRecord>,
    },
    /// The storage surface failed.
    Store(RegistryError),
}

impl std::fmt::Display for ReclaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReplacementLease {
                run_id,
                reclaimed_generation,
                current,
            } => write!(
                f,
                "the lease for run {run_id:?} now names generation {:?}, not the \
                 reclaimed {reclaimed_generation:?} — a replacement run acquired the \
                 id mid-pass; refusing to reclaim (nothing was deleted)",
                current.generation
            ),
            Self::Store(e) => write!(f, "registry: {e}"),
        }
    }
}

/// Finish a dead run's release — the registry half of the pass, for
/// a lease the classification table established dead (see
/// [`reclaim_reason`]). The record-first order, with the reclaim's
/// own two fences:
///
/// - The GENERATION RECEIPT: the lease body must STILL name the
///   generation being reclaimed (a fresh read — a replacement lease
///   that appeared since the pass's snapshot fails it and is
///   refused loudly, never deleted).
/// - The OBJECT-GENERATION PRECONDITION keyed to the generation the
///   PASS read (the snapshot's [`LeaseSnapshot::object_generation`],
///   never re-read fresh): a concurrent release winning the race
///   leaves the benign 412.
///
/// The terminal record is `orphaned-swept`, naming this pass.
///
/// # Errors
///
/// [`ReclaimError::ReplacementLease`] when the receipt fails;
/// [`ReclaimError::Store`] for storage failures.
pub fn reclaim(
    store: &mut dyn RegistryStore,
    run_id: &str,
    lease: &LeaseSnapshot,
    pass_id: &str,
    finished_at: &str,
) -> Result<ReclaimOutcome, ReclaimError> {
    if !resolve::is_valid_run_id(run_id) {
        return Err(ReclaimError::Store(RegistryError::new(
            "reclaim",
            format!("invalid run id {run_id:?}"),
        )));
    }
    let key = lease_key(run_id);
    // The receipt: a fresh body read, compared against the
    // generation this reclaim is for.
    let Some(current_body) = store.get(&key).map_err(ReclaimError::Store)? else {
        return Ok(ReclaimOutcome::AlreadyReleased);
    };
    let current = parse_lease_body(run_id, &current_body).map_err(|reason| {
        ReclaimError::Store(RegistryError::new(
            "reclaim",
            format!("the lease body no longer parses: {reason}"),
        ))
    })?;
    if current.generation != lease.lease.generation {
        return Err(ReclaimError::ReplacementLease {
            run_id: run_id.to_string(),
            reclaimed_generation: lease.lease.generation.clone(),
            current: Box::new(current),
        });
    }
    let record = TerminalRecord {
        run_id: run_id.to_string(),
        generation: lease.lease.generation.clone(),
        state: RecordState::Terminal,
        teardown_outcome: TeardownOutcome::OrphanedSwept,
        created: lease.lease.created.clone(),
        finished: finished_at.to_string(),
        swept_by: Some(pass_id.to_string()),
    };
    write_terminal_record(store, &record).map_err(ReclaimError::Store)?;
    match store.delete_if_generation(&key, lease.object_generation) {
        Ok(DeleteOutcome::Deleted) => Ok(ReclaimOutcome::Reclaimed),
        Ok(DeleteOutcome::Fenced) => Ok(ReclaimOutcome::Fenced),
        Err(e) => Err(ReclaimError::Store(e)),
    }
}

/// Write one terminal record, create-if-absent: append-only history
/// — a record that already exists for the generation (a crashed
/// prior release wrote it) is kept exactly as it is.
fn write_terminal_record(
    store: &mut dyn RegistryStore,
    record: &TerminalRecord,
) -> Result<(), RegistryError> {
    let body = serde_json::to_string(record)
        .map_err(|e| RegistryError::new("serialize", e.to_string()))?;
    match store.create_if_absent(&record_key(&record.run_id, &record.generation), &body)? {
        CreateOutcome::Created | CreateOutcome::AlreadyExists => Ok(()),
    }
}
