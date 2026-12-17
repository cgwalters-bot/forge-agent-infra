//! The `reconcile` subcommand: the lifecycle binding's periodic
//! reconciliation pass (work item #20, build-list item 3 of
//! docs/research/lifecycle-binding.md). The reaper runs in the
//! teardown; this is the sweeper that runs when the teardown never
//! did — a canceled pipeline skipping the `when: always` teardown
//! job, a teardown that died mid-destroy, a release that could not
//! record. The pass composes what slice 1 landed (the registry's
//! [`classify`] table and [`reclaim`] primitive, the
//! [`RegistryStore`] adapter) with what the reaper already owned
//! (the listing layer, the not-found tolerance, the
//! instances-before-disks ordering) around a NEW classifier input:
//! the trusted generation lease instead of the listing-derived live
//! set (a past review's HIGH — destructive sweeps need complete
//! inventory or a trusted record; this pass has the record).
//!
//! # The algorithm (the design's step numbering)
//!
//! 1. **List** instances (the reaper's listing layer: project-wide,
//!    no name filter, filtering in tested Rust). The listing-derived
//!    live set survives as the DRIFT CROSS-CHECK — a
//!    never-registered run with live tf-shaped instances is an
//!    environment the registry never saw, not a stray disk.
//! 2. Owner parsing is [`classify`]'s (slice 1): the tf-shape parse
//!    structural, then the longest match against the registry's
//!    live set, then the longest known candidate, then drift.
//! 3. **Load the registry** — one `runs/` listing, fail-closed: a
//!    registry that cannot load classifies nothing, and nothing may
//!    be deleted blind.
//! 4. **Classify** after precomputing the fast path's verdicts: ONE
//!    plain pipeline-status GET per leased run carrying a dispatch
//!    pipeline (the lease's `pipeline_id` is the router — pointedly
//!    NOT the `lrd status` scan, whose per-pipeline variables walk
//!    is a Maintainer-gated endpoint above every credential this
//!    loop holds and whose 30-pipeline window would bound it). The
//!    GET is strictly an accelerator: no token, an unreachable
//!    forge, or a failed GET degrades that run to the TTL bound —
//!    paced (a warning), never blocked, never forge-dependent.
//! 5. **Delete** in the reaper's order with the reaper's tolerance:
//!    instances strictly before disks (the disk phase lists fresh,
//!    after the instance deletions, so auto-delete boot disks no
//!    longer appear), not-found tolerated by re-listing,
//!    per-resource failures recorded without aborting the pass,
//!    malformed listing entries a loud nonzero. Within a dead run's
//!    instances THE DEV VM GOES FIRST — it is the credential holder
//!    (the metadata server mints the launcher SA's tokens to its
//!    processes), so deleting `lrd-<run-id>-vm` is what stops a
//!    straggler agent process from creating more subjects
//!    mid-sweep.
//! 6. **Reclaim** — the registry half: for every lease whose run
//!    the table established dead (expired, fast-path terminal, or
//!    shadowed by a record of its own generation) AND that holds no
//!    remaining listed resources, finish the release via the merged
//!    [`reclaim`] primitive (record-first, the pass-read object
//!    generation, the fresh-body receipt that refuses a replacement
//!    lease). The zero-remaining gate is only as good as the
//!    listing: a failed or malformed enumeration defers every
//!    reclaim to the next tick rather than free an id over
//!    resources it could not see.
//! 7. **Report**: the job log always (the rendered report); a
//!    best-effort note on each swept run's target issue (the
//!    lease's `issue` pointer; deliberately NOT the retired
//!    teardown's note credential — the teardown routes its token per target
//!    now, while this sweep rides `SAFE_OUTPUTS_TOKEN` alone, so a
//!    swept run whose target that token cannot reach — e.g. the
//!    confidential cross-project one — degrades loudly instead of
//!    posting), posted AFTER the deletions and never
//!    blocking them; and the drift report, deduplicated by the
//!    `reports/drift` registry object under the object-generation
//!    precondition — the permanently never-registered runner
//!    control VM drifts once, not every tick. A failed NOTE is a
//!    loud failure (the teardown funnel's lesson: reporting losses
//!    stay visible) but never stops the cleanup, which already
//!    happened; a failed fast-path GET is only a warning (pacing,
//!    not loss — the TTL still bounds the run).
//!
//! Dry-run is the default and `--apply` is the explicit gate (the
//! reap convention); `--dry-run` exists as the explicit no-op for
//! the CI job's non-apply legs. A dry run MUTATES NOTHING: no
//! compute deletes, no terminal records, no lease deletes, no drift
//! object writes, no notes — the bootstrap fallback (running
//! dry under the provisioner WIF while the registry module's apply
//! is pending) depends on exactly that.
//!
//! # Composition from reap.rs, honestly
//!
//! Composes as-is: the listing layer ([`GceCompute`], argv, zone
//! parsing, malformed accounting), the not-found tolerance
//! ([`reap::delete_with_tolerance`], now taking the failure list
//! directly so this pass shares the identical wording), the
//! listing-derived live set ([`reap::derived_live_runs`], the drift
//! cross-check), and the outcome vocabulary ([`SweepOutcome`]).
//! Does NOT compose: `run_sweep` (keyed on one run's subject
//! namespace; this pass is keyed on the registry and the whole
//! project) and its `sweep_decision` guard stack — the classifier
//! here is the registry table. The design's composition note also
//! named `sweep_kind` and `collision_relevant_live` as expected
//! `pub(crate)` bumps; the honest implementation needs neither (the
//! delete loop's classification is the registry's, and the hyphen
//! boundary already lives inside [`classify`]'s owner resolution),
//! so they stay private — no wider visibility than consumption.
//!
//! # Testing contract
//!
//! The pass driver is pure orchestration over three traits
//! ([`GceCompute`], [`RegistryStore`], [`Forge`]) with the wall
//! clock injected, so every contract row — each classification
//! verdict driving a real delete-or-keep decision, the dev-VM-first
//! and instances-before-disks ordering, the same-pass release
//! finish, the failed-destroy lease retention, the drift
//! dedup-once, the fast-path-versus-blind pacing contrast, the
//! per-resource failure isolation — is pinned over fakes
//! (tests/reconcile.rs). The real subprocess/HTTP adapters follow
//! the repo's rule: their live behavior is verified by the design's
//! proving run (build item 5), never faked here.
//!
//! # Residuals, stated honestly
//!
//! - The CI job and schedule (build item 4) are NOT this slice: the
//!   flags they will drive (`--apply`/`--dry-run`, `--pass-id`,
//!   `--drift-issue`, `--project`, `--bucket`) are.
//! - The drift note needs `--drift-issue`; without it the drift set
//!   is log-only (a warning each pass it changes) and the dedup
//!   object is not advanced.
//! - A failed drift-note post does not write the dedup object, so
//!   the next tick retries the note; a successful post whose object
//!   write failed re-posts once (a duplicate note, benign).
//! - The note endpoints try `issues` then `work_items` (the
//!   teardown note's a past run's lesson: dispatch targets are work
//!   items, and a work-item id 404s on the issues path).
//! - Scope is instances and disks only (the reaper's [`ResourceKind`]
//!   set); the network layer and per-run SAs are the design's
//!   stated residual.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::time::UNIX_EPOCH;

use crate::cli;
use crate::reap::{self, GceCompute, ListedResource, ResourceKind, SweepOutcome};
use crate::registry::{self, IssuePointer, RegistryStore, UnixSeconds};
use crate::resolve;

/// The registry bucket's default name (infra/lrd-run-registry's
/// `bucket_name` variable — the module's output of the same name).
pub const DEFAULT_BUCKET: &str = "lrd-run-registry";

/// The drift dedup object's key: the last-REPORTED never-registered
/// set, a sibling of `runs/` the registry loader never enumerates.
pub const DRIFT_KEY: &str = "reports/drift";

// --- the forge surface (the fast path's oracle + the notes) ---

/// A forge failure for the pass's read/report operations, mirroring
/// [`crate::reap::ReapError`]'s shape. Constructible from outside
/// the crate so [`Forge`] fakes in the tests can produce failures.
#[derive(Debug)]
pub struct ForgeError {
    /// Name of the failed step, e.g. `pipeline status`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl ForgeError {
    /// Build a step-named failure.
    #[must_use]
    pub fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ForgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

/// The forge surface the pass drives: the fast path's ONE
/// pipeline-status GET per leased run, and the best-effort notes.
/// One trait because one credential backs both — the notes
/// credential the reconcile job holds (`SAFE_OUTPUTS_TOKEN`
/// exported as `GITLAB_COM_TOKEN` in CI, glab's config on an
/// operator machine), which the trust model expects to reach a
/// single-pipeline GET (Reporter-grade, far below the variables
/// endpoint's Maintainer gate). The real implementation
/// ([`GitLabForge`]) wraps [`crate::gitlab::GitLabClient`]; the
/// tests provide fakes so the pacing and ordering contracts are
/// pinned without the API.
pub trait Forge {
    /// One pipeline's status string (`success`, `running`, ...).
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the GET could not complete — the
    /// caller degrades that run to the TTL bound (a warning, never
    /// a failure: the fast path is strictly an accelerator).
    fn pipeline_status(&mut self, pipeline_id: u64) -> Result<String, ForgeError>;

    /// Post one note to an issue (or work item).
    ///
    /// # Errors
    ///
    /// A [`ForgeError`] when the post could not complete — the
    /// caller records a loud failure (a lost report) that never
    /// blocks the deletions, which already happened.
    fn post_note(&mut self, issue: &IssuePointer, body: &str) -> Result<(), ForgeError>;
}

/// The real [`Forge`] over [`crate::gitlab::GitLabClient`].
pub struct GitLabForge {
    client: crate::gitlab::GitLabClient,
}

impl GitLabForge {
    /// Wrap a client.
    #[must_use]
    pub fn new(client: crate::gitlab::GitLabClient) -> Self {
        Self { client }
    }
}

impl Forge for GitLabForge {
    fn pipeline_status(&mut self, pipeline_id: u64) -> Result<String, ForgeError> {
        self.client
            .pipeline_status(pipeline_id)
            .map_err(|e| ForgeError::new("pipeline status", e.to_string()))
    }

    fn post_note(&mut self, issue: &IssuePointer, body: &str) -> Result<(), ForgeError> {
        self.client
            .post_issue_note(&issue.project, issue.iid, body)
            .map_err(|e| ForgeError::new("note", e.to_string()))
    }
}

// --- the pass report ---

/// One listed resource in the pass: its classification and what the
/// pass did about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassEntry {
    /// The classification (resource, resolved owner, verdict).
    pub classified: registry::ClassifiedEntry,
    /// What the pass did.
    pub outcome: SweepOutcome,
}

/// What the reclaim step did with one dead run's lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReclaimResult {
    /// Dry run: the release would have been finished.
    WouldReclaim,
    /// Not attempted this pass — the stated gate held it (resources
    /// remain, or the enumeration could not verify zero-remaining).
    /// The lease stays held; the next pass retries.
    Deferred(String),
    /// The record was written and the lease deleted.
    Reclaimed,
    /// The lease was already gone (a concurrent release won).
    AlreadyReleased,
    /// The lease delete was fenced — the benign 412.
    Fenced,
    /// The reclaim REFUSED (a replacement lease failed the
    /// generation receipt, or the store failed); nothing of the
    /// replacement's was deleted. A loud failure.
    Refused(String),
}

/// One reclaim step record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimEntry {
    /// The run whose lease was (or would be) reclaimed.
    pub run_id: String,
    /// Why the run is dead (the table row that established it).
    pub reason: registry::ReclaimReason,
    /// What the step did.
    pub result: ReclaimResult,
}

/// One per-run sweep note record (apply mode only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunNote {
    /// The run the note reported.
    pub run_id: String,
    /// The issue it targeted (the lease's pointer).
    pub issue: IssuePointer,
    /// Whether the note was posted.
    pub posted: bool,
    /// Why a post failed, when it did.
    pub error: Option<String>,
}

/// What the drift note step did (present only when the set changed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftNoteStatus {
    /// Dry run: nothing posted, nothing recorded.
    DryRun,
    /// No ops issue configured (`--drift-issue`): log-only, the set
    /// is not recorded.
    NoIssue,
    /// No forge token resolved: not posted, not recorded.
    NoForge,
    /// The note was posted and the set recorded.
    Posted,
    /// The post failed (a loud failure): not recorded, so the next
    /// tick retries.
    Failed(String),
    /// The note was posted but the dedup write failed: the next
    /// tick re-posts (a duplicate note, benign).
    PostedNotRecorded(String),
}

/// The drift report section: the never-registered set, the
/// cross-check against the listing-derived live set, and the
/// dedup'd note outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftReport {
    /// The never-registered run ids this pass (sorted, deduplicated).
    pub run_ids: Vec<String>,
    /// The drift runs that are LISTING-derived-live (live tf-shaped
    /// instances — an environment the registry never saw, e.g. the
    /// runner control VM), the cross-check the design keeps from
    /// the reaper.
    pub live_run_ids: Vec<String>,
    /// Whether the set changed against the last-reported one.
    pub changed: bool,
    /// What the note step did (None when unchanged).
    pub note_status: Option<DriftNoteStatus>,
    /// Whether the dedup object was written this pass.
    pub dedup_written: bool,
}

/// The full pass result. Nonempty `failures` (or a set
/// `apply_refused`) means the caller must exit nonzero — the
/// reaper's exit discipline, extended with the registry halves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Every listed resource in pass order (instances in deletion
    /// order, then disks in listing order), with its verdict.
    pub entries: Vec<PassEntry>,
    /// Human-readable failures: the caller exits nonzero.
    pub failures: Vec<String>,
    /// Degraded-not-failed conditions (a fast-path GET that could
    /// not complete, a drift channel that is not configured): loud
    /// in the log, never the exit code.
    pub warnings: Vec<String>,
    /// Total listing entries skipped as malformed (both kinds).
    pub malformed_skipped: usize,
    /// Why a requested `--apply` was refused (nothing was deleted).
    pub apply_refused: Option<String>,
    /// The registry's live set (reporting).
    pub live_run_ids: Vec<String>,
    /// How the fast path fared (reporting): one line per source.
    pub pipeline_sources: Vec<String>,
    /// The reclaim step's records.
    pub reclaims: Vec<ReclaimEntry>,
    /// The per-run notes (apply mode only).
    pub notes: Vec<RunNote>,
    /// The drift section.
    pub drift: DriftReport,
}

impl PassReport {
    /// Whether the pass succeeded completely (no failures, no
    /// refused apply) — the caller's exit-code decision.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.failures.is_empty() && self.apply_refused.is_none()
    }
}

// --- the pass driver ---

/// Drive one reconciliation pass over the project and the registry:
/// the design's algorithm, pure orchestration over the traits with
/// the wall clock injected (every decision underneath is tested
/// data). See the module docs for the step numbering; the order of
/// the steps is the design's, with two fail-closed rules of its
/// own:
///
/// - a registry that cannot load refuses everything (no
///   classification, no deletion, no reclaim — a past review's HIGH);
/// - a failed or malformed listing defers every reclaim (the
///   zero-remaining gate is only as good as the enumeration).
///
/// Per-resource delete failures never abort the pass; reporting
/// failures (notes) are loud but happen after the deletions.
pub fn run_pass(
    gce: &mut dyn GceCompute,
    store: &mut dyn RegistryStore,
    forge: &mut Option<Box<dyn Forge>>,
    now: UnixSeconds,
    pass_id: &str,
    drift_issue: Option<&IssuePointer>,
    apply: bool,
) -> PassReport {
    let mut report = PassReport::default();

    // Step 1: the instance listing (before any deletion — the
    // drift cross-check derives the listing-live set from it). A
    // failed INSTANCE listing refuses the apply outright: the pass
    // cannot enumerate the project.
    let (instances_ok, instances) = list_kind(gce, ResourceKind::Instance, apply, &mut report);
    let listing_live = reap::derived_live_runs(&instances);

    // Step 3: load the registry, fail-closed.
    let registry_snapshot = match registry::load(store) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            report
                .failures
                .push(format!("the registry did not load: {e}"));
            if apply {
                report.apply_refused = Some(format!(
                    "the registry did not load: {e} — without the trusted record \
                     nothing may be deleted"
                ));
            }
            return report;
        }
    };
    for debris in &registry_snapshot.unparseable_objects {
        report.failures.push(format!(
            "registry debris: {debris} (a format change or tampering)"
        ));
    }

    // Step 4's oracle: one pipeline-status GET per leased run that
    // carries a dispatch pipeline. Strictly an accelerator: no
    // token, or a failed GET, leaves that run's verdict Unknown and
    // the TTL bound decides.
    let pipelines = fast_path_verdicts(forge, &registry_snapshot, &mut report);

    // Steps 4-5, instance phase: classify, then delete in the
    // reaper's order — the dev VM first within each dead run.
    let classification = registry::classify(&instances, &registry_snapshot, &pipelines, now);
    report.live_run_ids.clone_from(&classification.live_run_ids);
    let deleting = apply && report.apply_refused.is_none();
    for classified in deletion_order(classification.entries, ResourceKind::Instance) {
        let outcome = verdict_outcome(gce, &classified, deleting, apply, &mut report);
        report.entries.push(PassEntry {
            classified,
            outcome,
        });
    }

    // The disk phase, listed FRESH after the instance deletions
    // (auto-delete boot disks no longer appear). A failed disk
    // listing only fails loudly — the instance deletions already
    // stand under their own complete enumeration.
    let (disks_ok, disks) = list_kind(gce, ResourceKind::Disk, false, &mut report);
    let disk_classification = registry::classify(&disks, &registry_snapshot, &pipelines, now);
    for classified in deletion_order(disk_classification.entries, ResourceKind::Disk) {
        let outcome = verdict_outcome(gce, &classified, deleting, apply, &mut report);
        report.entries.push(PassEntry {
            classified,
            outcome,
        });
    }

    // The drift set spans both kinds; the live set and the
    // unparseable-expiry flags are identical across the two calls
    // (same registry, verdicts, clock).
    let mut drift: BTreeSet<String> = classification.drift_run_ids.into_iter().collect();
    drift.extend(disk_classification.drift_run_ids);
    let drift_run_ids: Vec<String> = drift.into_iter().collect();
    let mut unparseable_expiry: BTreeSet<String> = classification
        .unparseable_expiry_leases
        .into_iter()
        .collect();
    unparseable_expiry.extend(disk_classification.unparseable_expiry_leases);
    for run_id in unparseable_expiry {
        report.failures.push(format!(
            "run {run_id}: its lease's expires_at does not parse — the run is kept \
             live (conservative) and can never expire by the wall-clock bound; fix \
             or release the lease"
        ));
    }

    // Step 6: the reclaim. Eligibility comes from the merged
    // reclaim_reason (the table established the run dead while a
    // lease still exists); the gates are the pass's own.
    let enumeration_clean = instances_ok && disks_ok && report.malformed_skipped == 0;
    let ctx = PassContext {
        now,
        pass_id,
        apply,
    };
    run_reclaims(
        store,
        &registry_snapshot,
        &pipelines,
        &ctx,
        enumeration_clean,
        &mut report,
    );

    // Step 7: the reports. The per-run notes first — posted AFTER
    // the deletions and the reclaim (the note says what already
    // happened), best-effort but loud on failure, never blocking.
    if apply {
        post_sweep_notes(forge, &registry_snapshot, &ctx, &mut report);
    }

    // The drift report: the dedup read, the set comparison, then
    // (apply mode, on change) the note and the preconditioned
    // replace.
    run_drift_step(
        store,
        forge,
        drift_issue,
        &ctx,
        &drift_run_ids,
        &listing_live,
        &mut report,
    );

    report
}

/// List one kind with the reaper's malformed accounting, returning
/// (the listing succeeded, the resources). A failed listing is a
/// loud failure; when it is the INSTANCE listing in an apply pass,
/// the apply is refused outright (nothing can be enumerated).
fn list_kind(
    gce: &mut dyn GceCompute,
    kind: ResourceKind,
    apply: bool,
    report: &mut PassReport,
) -> (bool, Vec<ListedResource>) {
    match gce.list(kind) {
        Ok(listing) => {
            account_malformed(kind, listing.malformed_skipped, report);
            (true, listing.resources)
        }
        Err(e) => {
            report
                .failures
                .push(format!("{} listing failed: {e}", kind.as_str()));
            if apply && kind == ResourceKind::Instance {
                report.apply_refused = Some(format!(
                    "the instance listing failed: {e} — the pass cannot enumerate \
                     the project, so it will not delete"
                ));
            }
            (false, Vec::new())
        }
    }
}

/// What one pass fixes at entry: the wall clock (expiry decisions
/// and record timestamps), the pass id (the `swept_by` name), and
/// the mode (dry run or apply).
struct PassContext<'a> {
    now: UnixSeconds,
    pass_id: &'a str,
    apply: bool,
}

/// The fast path's precomputed verdicts (step 4's oracle): one
/// pipeline-status GET per leased run carrying a dispatch pipeline,
/// mapped through the registry's pure verdict function. A failed
/// GET is a WARNING (the run paces on its TTL bound — pacing, not
/// loss), never a pass failure; no forge token leaves every verdict
/// Unknown by construction.
fn fast_path_verdicts(
    forge: &mut Option<Box<dyn Forge>>,
    registry_snapshot: &registry::RegistrySnapshot,
    report: &mut PassReport,
) -> registry::PipelineStatuses {
    let mut pipelines = registry::PipelineStatuses::new();
    let Some(forge) = forge.as_deref_mut() else {
        report
            .pipeline_sources
            .push("no forge token (every verdict Unknown — the TTL bound paces)".to_string());
        return pipelines;
    };
    let mut gets = 0usize;
    let mut unread = 0usize;
    for (run_id, entry) in &registry_snapshot.runs {
        let Some(pipeline_id) = entry.lease.as_ref().and_then(|l| l.lease.pipeline_id) else {
            continue;
        };
        gets += 1;
        match forge.pipeline_status(pipeline_id) {
            Ok(status) => {
                pipelines = pipelines.with(
                    pipeline_id,
                    registry::pipeline_status_verdict(Some(&status)),
                );
            }
            Err(e) => {
                unread += 1;
                report.warnings.push(format!(
                    "fast path: the status of pipeline {pipeline_id} (run {run_id}) \
                     could not be read: {e} — the run paces on its TTL bound"
                ));
            }
        }
    }
    report.pipeline_sources.push(if gets == 0 {
        "no leased run carries a dispatch pipeline".to_string()
    } else {
        format!("{gets} pipeline-status GET(s), {unread} unread")
    });
    pipelines
}

/// Step 6, the reclaim loop: for every lease whose run the table
/// established dead, apply the pass's gates (dry run; the
/// enumeration-clean rule; the zero-remaining rule) and finish the
/// release via the merged [`registry::reclaim`] primitive. Refusals
/// are loud failures; deferrals keep the lease held for the next
/// pass.
fn run_reclaims(
    store: &mut dyn RegistryStore,
    registry_snapshot: &registry::RegistrySnapshot,
    pipelines: &registry::PipelineStatuses,
    ctx: &PassContext<'_>,
    enumeration_clean: bool,
    report: &mut PassReport,
) {
    let PassContext {
        now,
        pass_id,
        apply,
    } = *ctx;
    let reclaim_candidates: Vec<(String, registry::LeaseSnapshot, registry::ReclaimReason)> =
        registry_snapshot
            .runs
            .iter()
            .filter_map(|(run_id, entry)| {
                let lease = entry.lease.clone()?;
                registry::reclaim_reason(entry, pipelines, now)
                    .map(|reason| (run_id.clone(), lease, reason))
            })
            .collect();
    let finished_at = pass_timestamp(now);
    for (run_id, lease, reason) in reclaim_candidates {
        if !apply {
            report.reclaims.push(ReclaimEntry {
                run_id,
                reason,
                result: ReclaimResult::WouldReclaim,
            });
            continue;
        }
        if !enumeration_clean {
            report.reclaims.push(ReclaimEntry {
                run_id,
                reason,
                result: ReclaimResult::Deferred(
                    "the listing was failed or malformed — the pass cannot verify \
                     the run holds nothing"
                        .to_string(),
                ),
            });
            continue;
        }
        let remaining = report
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .classified
                    .owner
                    .as_ref()
                    .is_some_and(|o| o.run_id == run_id)
                    && matches!(entry.outcome, SweepOutcome::Failed | SweepOutcome::Refused)
            })
            .count();
        if remaining > 0 {
            report.reclaims.push(ReclaimEntry {
                run_id,
                reason,
                result: ReclaimResult::Deferred(format!(
                    "{remaining} resource(s) of this run remain — the lease stays \
                     held; the next pass retries"
                )),
            });
            continue;
        }
        let result = match registry::reclaim(store, &run_id, &lease, pass_id, &finished_at) {
            Ok(registry::ReclaimOutcome::Reclaimed) => ReclaimResult::Reclaimed,
            Ok(registry::ReclaimOutcome::AlreadyReleased) => ReclaimResult::AlreadyReleased,
            Ok(registry::ReclaimOutcome::Fenced) => ReclaimResult::Fenced,
            Err(e) => {
                report
                    .failures
                    .push(format!("the reclaim of run {run_id} refused: {e}"));
                ReclaimResult::Refused(e.to_string())
            }
        };
        report.reclaims.push(ReclaimEntry {
            run_id,
            reason,
            result,
        });
    }
}

/// Step 7's per-run notes: one best-effort note per swept or
/// reclaimed run, on the LEASE's issue pointer (captured from the
/// pass-read snapshot — the reclaim may have deleted the lease),
/// posted after the deletions, loud on failure, never blocking.
fn post_sweep_notes(
    forge: &mut Option<Box<dyn Forge>>,
    registry_snapshot: &registry::RegistrySnapshot,
    ctx: &PassContext<'_>,
    report: &mut PassReport,
) {
    let pass_id = ctx.pass_id;
    let swept = swept_runs(report);
    for (run_id, facts) in swept {
        let Some(issue) = registry_snapshot
            .runs
            .get(&run_id)
            .and_then(|entry| entry.lease.as_ref())
            .and_then(|lease| lease.lease.issue.clone())
        else {
            // No lease or no pointer: nowhere to post. A run with
            // only terminal records never carried one.
            continue;
        };
        let body = format_run_note_body(pass_id, &run_id, &facts);
        let mut note = RunNote {
            run_id: run_id.clone(),
            issue,
            posted: false,
            error: None,
        };
        if let Some(forge) = forge.as_deref_mut() {
            match forge.post_note(&note.issue, &body) {
                Ok(()) => note.posted = true,
                Err(e) => {
                    report.failures.push(format!(
                        "the sweep note for run {run_id} could not be posted: {e}"
                    ));
                    note.error = Some(e.to_string());
                }
            }
        }
        report.notes.push(note);
    }
}

/// Step 7's drift half: read the `reports/drift` dedup object,
/// compare the never-registered set against the last-reported one,
/// and on change (apply mode, with an ops issue and a forge) post
/// the note then record the set under the object-generation
/// precondition. The drift cross-check against the listing-derived
/// live set rides along in the report.
fn run_drift_step(
    store: &mut dyn RegistryStore,
    forge: &mut Option<Box<dyn Forge>>,
    drift_issue: Option<&IssuePointer>,
    ctx: &PassContext<'_>,
    drift_run_ids: &[String],
    listing_live: &[String],
    report: &mut PassReport,
) {
    let apply = ctx.apply;
    let drift_object = match store.get_with_generation(DRIFT_KEY) {
        Ok(object) => object,
        Err(e) => {
            report
                .failures
                .push(format!("the drift dedup object could not be read: {e}"));
            None
        }
    };
    let (last_reported, drift_generation) = match &drift_object {
        None => (None, None),
        Some(object) => match serde_json::from_str::<Vec<String>>(&object.body) {
            Ok(set) => (Some(set), Some(object.generation)),
            Err(e) => {
                report.failures.push(format!(
                    "the drift dedup object {DRIFT_KEY} does not parse ({e}) — \
                     treating it as never-reported; a non-empty current set will \
                     rewrite it"
                ));
                (None, Some(object.generation))
            }
        },
    };
    let changed = match &last_reported {
        None => !drift_run_ids.is_empty(),
        Some(last) => last != drift_run_ids,
    };
    report.drift = DriftReport {
        run_ids: drift_run_ids.to_vec(),
        live_run_ids: listing_live
            .iter()
            .filter(|id| drift_run_ids.contains(id))
            .cloned()
            .collect(),
        changed,
        note_status: None,
        dedup_written: false,
    };
    if !changed {
        return;
    }
    match (drift_issue, forge.as_deref_mut()) {
        _ if !apply => {
            report.drift.note_status = Some(DriftNoteStatus::DryRun);
        }
        (None, _) => {
            report.drift.note_status = Some(DriftNoteStatus::NoIssue);
            report.warnings.push(
                "the never-registered set changed but no ops issue is configured \
                 (--drift-issue) — the drift is log-only this pass"
                    .to_string(),
            );
        }
        (Some(_), None) => {
            report.drift.note_status = Some(DriftNoteStatus::NoForge);
            report.warnings.push(
                "the never-registered set changed but no forge token resolved — \
                 the drift note was not posted and the set is not recorded"
                    .to_string(),
            );
        }
        (Some(issue), Some(forge)) => {
            let body = format_drift_note_body(
                drift_run_ids,
                last_reported.as_deref(),
                &report.drift.live_run_ids,
                &drift_resources(&report.entries),
            );
            match forge.post_note(issue, &body) {
                Ok(()) => {
                    let written = write_drift_set(store, drift_run_ids, drift_generation, report);
                    report.drift.dedup_written = written;
                    report.drift.note_status = Some(if written {
                        DriftNoteStatus::Posted
                    } else {
                        DriftNoteStatus::PostedNotRecorded(
                            "the dedup object write failed — the next pass re-posts \
                             (a duplicate note, benign)"
                                .to_string(),
                        )
                    });
                }
                Err(e) => {
                    report.drift.note_status = Some(DriftNoteStatus::Failed(e.to_string()));
                    report.failures.push(format!(
                        "the drift note could not be posted to {}#{}: {e}",
                        issue.project, issue.iid
                    ));
                }
            }
        }
    }
}

/// One classified entry's outcome: DELETE verdicts delete (with the
/// reaper's tolerance) in apply mode, would-delete in dry run, and
/// Refused when an apply was requested but refused; KEEP verdicts
/// are untouched. The `sweep_kind` shape, keyed on the registry's
/// verdict instead of the one-run guard stack.
fn verdict_outcome(
    gce: &mut dyn GceCompute,
    classified: &registry::ClassifiedEntry,
    deleting: bool,
    apply_requested: bool,
    report: &mut PassReport,
) -> SweepOutcome {
    match &classified.verdict {
        registry::Verdict::Delete(_) => {
            if deleting {
                reap::delete_with_tolerance(gce, &classified.resource, &mut report.failures)
            } else if apply_requested && report.apply_refused.is_some() {
                SweepOutcome::Refused
            } else {
                SweepOutcome::WouldDelete
            }
        }
        registry::Verdict::Keep(_) => SweepOutcome::Untouched,
    }
}

/// Account one listing's malformed entries: a loud failure, never a
/// silent no-op (the reaper's `account_malformed` wording — a gcloud
/// format change must not become an empty pass). Malformed entries
/// also defer every reclaim this pass (the zero-remaining gate
/// cannot see an unidentifiable entry).
fn account_malformed(kind: ResourceKind, skipped: usize, report: &mut PassReport) {
    if skipped > 0 {
        report.malformed_skipped += skipped;
        report.failures.push(format!(
            "{} listing skipped {} malformed entr{} (a gcloud format change?) — \
             refusing to treat that as an empty project",
            kind.as_str(),
            skipped,
            if skipped == 1 { "y" } else { "ies" }
        ));
    }
}

/// The deletion order for one phase's classified entries. Disks
/// keep listing order; instances are grouped by owner run in
/// first-sighting order with THE DEV VM FIRST within each group —
/// the credential holder dies before anything else of the run, so a
/// straggler agent process cannot create more subjects mid-sweep.
/// KEEP verdicts ride along (the report reads in action order).
fn deletion_order(
    entries: Vec<registry::ClassifiedEntry>,
    kind: ResourceKind,
) -> Vec<registry::ClassifiedEntry> {
    if kind != ResourceKind::Instance {
        return entries;
    }
    let mut groups: Vec<(String, Vec<registry::ClassifiedEntry>)> = Vec::new();
    for entry in entries {
        let owner = entry
            .owner
            .as_ref()
            .map_or_else(String::new, |owner| owner.run_id.clone());
        match groups.iter_mut().find(|(id, _)| *id == owner) {
            Some((_, group)) => group.push(entry),
            None => groups.push((owner, vec![entry])),
        }
    }
    let mut ordered = Vec::new();
    for (run_id, mut group) in groups {
        if resolve::is_valid_run_id(&run_id) {
            let vm = format!("{}vm", resolve::resource_prefix(&run_id));
            // Stable sort: the dev VM first, everything else in
            // listing order.
            group.sort_by_key(|entry| entry.resource.name != vm);
        }
        ordered.append(&mut group);
    }
    ordered
}

/// What one swept run's note renders: the deletion counts, the
/// first DELETE reason seen, and whether the pass finished the
/// release.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweptRun {
    /// Instances deleted (or already gone).
    pub instances: usize,
    /// Disks deleted (or already gone).
    pub disks: usize,
    /// The first DELETE reason seen for the run.
    pub reason: Option<registry::DeleteReason>,
    /// Whether the pass finished the run's release.
    pub reclaimed: bool,
}

/// The runs the pass swept (resources deleted or already gone) or
/// reclaimed, with the facts the note renders — keyed by run id,
/// with the first DELETE reason seen and whether the release was
/// finished this pass.
fn swept_runs(report: &PassReport) -> std::collections::BTreeMap<String, SweptRun> {
    let mut swept: std::collections::BTreeMap<String, SweptRun> = std::collections::BTreeMap::new();
    for entry in &report.entries {
        let Some(owner) = entry.classified.owner.as_ref() else {
            continue;
        };
        if !matches!(
            entry.outcome,
            SweepOutcome::Deleted | SweepOutcome::AlreadyGone
        ) {
            continue;
        }
        let facts = swept.entry(owner.run_id.clone()).or_default();
        if entry.classified.resource.kind == ResourceKind::Instance {
            facts.instances += 1;
        } else {
            facts.disks += 1;
        }
        if let registry::Verdict::Delete(reason) = entry.classified.verdict {
            facts.reason = Some(reason);
        }
    }
    for reclaim in &report.reclaims {
        if reclaim.result == ReclaimResult::Reclaimed {
            swept.entry(reclaim.run_id.clone()).or_default().reclaimed = true;
        }
    }
    swept
}

/// The drift resources for the note body: (run id, kind, name) per
/// never-registered entry, in pass order.
fn drift_resources(entries: &[PassEntry]) -> Vec<(String, ResourceKind, String)> {
    entries
        .iter()
        .filter_map(|entry| {
            let owner = entry.classified.owner.as_ref()?;
            if entry.classified.verdict
                != registry::Verdict::Keep(registry::KeepReason::NeverRegistered)
            {
                return None;
            }
            Some((
                owner.run_id.clone(),
                entry.classified.resource.kind,
                entry.classified.resource.name.clone(),
            ))
        })
        .collect()
}

/// Write the drift dedup object under the object-generation
/// precondition: delete the read generation (a fence is benign — a
/// concurrent pass's set stands, and the create below 412s), then
/// create the new set precondition-0. The caller has already posted
/// the note, so a failed write only means one duplicate note next
/// tick.
fn write_drift_set(
    store: &mut dyn RegistryStore,
    run_ids: &[String],
    generation: Option<u64>,
    report: &mut PassReport,
) -> bool {
    if let Some(generation) = generation
        && let Err(e) = store.delete_if_generation(DRIFT_KEY, generation)
    {
        // A real failure (the object unchanged at the read
        // generation); the create is still worth attempting — the
        // delete may have half-happened, and create-if-absent is
        // safe either way.
        report
            .failures
            .push(format!("the drift dedup object's delete failed: {e}"));
    }
    let body = serde_json::to_string(run_ids).unwrap_or_else(|_| "[]".to_string());
    match store.create_if_absent(DRIFT_KEY, &body) {
        // AlreadyExists: a concurrent pass recorded a set of its own
        // — the dedup advanced either way.
        Ok(_) => true,
        Err(e) => {
            report
                .failures
                .push(format!("the drift dedup object could not be written: {e}"));
            false
        }
    }
}

// --- pure rendering (pinned by tests) ---

/// The DELETE reasons as report/note wording.
#[must_use]
pub fn delete_reason_str(reason: registry::DeleteReason) -> &'static str {
    match reason {
        registry::DeleteReason::FastPath => {
            "the dispatch pipeline is terminal with no completed release (the fast path)"
        }
        registry::DeleteReason::ExpiredLease => "the lease expired (the wall-clock bound)",
        registry::DeleteReason::TerminalRecord => {
            "a terminal record already exists (these are its stragglers)"
        }
        registry::DeleteReason::InterruptedRelease => {
            "the run's release was interrupted (the record wins)"
        }
    }
}

/// The pass's wall-clock timestamp for terminal records: the
/// registry's own format dual ([`registry::format_rfc3339_utc`],
/// landed with the lease wiring) — the writers and readers of
/// record timestamps share the one pinned pair.
#[must_use]
pub fn pass_timestamp(now: UnixSeconds) -> String {
    registry::format_rfc3339_utc(now)
}

/// The default pass id (naming `swept_by`): the pass clock,
/// compacted — `reconcile-20261205T220500Z`.
#[must_use]
pub fn default_pass_id(now: UnixSeconds) -> String {
    format!("reconcile-{}", pass_timestamp(now).replace(['-', ':'], ""))
}

/// The set changes for the drift note: (added, removed) — current
/// against last-reported.
#[must_use]
pub fn set_changes(current: &[String], last: Option<&[String]>) -> (Vec<String>, Vec<String>) {
    let last: BTreeSet<&String> = last.unwrap_or_default().iter().collect();
    let current_set: BTreeSet<&String> = current.iter().collect();
    let added = current_set
        .difference(&last)
        .map(|id| (*id).clone())
        .collect();
    let removed = last
        .difference(&current_set)
        .map(|id| (*id).clone())
        .collect();
    (added, removed)
}

/// The per-run sweep note body (posted to the lease's issue
/// pointer, after the deletions).
#[must_use]
pub fn format_run_note_body(pass_id: &str, run_id: &str, facts: &SweptRun) -> String {
    let reason = facts.reason.map_or_else(
        || "the run is dead in the registry".to_string(),
        |reason| delete_reason_str(reason).to_string(),
    );
    let reclaim = if facts.reclaimed {
        " The run's lease was reclaimed (its terminal record reads orphaned-swept, \
         naming this pass)."
    } else {
        ""
    };
    format!(
        "🧹 lrd reconcile pass {pass_id}: swept run {run_id}'s orphaned resources — \
         {reason}. Deleted {} instance(s) and {} disk(s).{reclaim} This is the \
         lifecycle backstop doing the teardown's work \
         (docs/research/lifecycle-binding.md); no action is needed.",
        facts.instances, facts.disks
    )
}

/// The drift note body (posted to the ops issue on set change).
#[must_use]
pub fn format_drift_note_body(
    current: &[String],
    last: Option<&[String]>,
    live_among: &[String],
    resources: &[(String, ResourceKind, String)],
) -> String {
    let (added, removed) = set_changes(current, last);
    let mut lines = vec![
        "🧹 lrd reconcile: the never-registered lrd-* resource set changed.".to_string(),
        String::new(),
        "Never-registered (KEPT, never auto-deleted — a manual decision is needed):".to_string(),
    ];
    for run_id in current {
        let owned: Vec<String> = resources
            .iter()
            .filter(|(id, _, _)| id == run_id)
            .map(|(_, kind, name)| format!("{} {}", kind.as_str(), name))
            .collect();
        let live = if live_among.contains(run_id) {
            " [live tf-shaped instances — an environment the registry never saw]"
        } else {
            ""
        };
        lines.push(format!("- {run_id}{live}: {}", owned.join(", ")));
    }
    lines.push(String::new());
    lines.push(format!(
        "Added since the last report: {}",
        if added.is_empty() {
            "(none)".to_string()
        } else {
            added.join(", ")
        }
    ));
    lines.push(format!(
        "Removed since the last report: {}",
        if removed.is_empty() {
            "(none)".to_string()
        } else {
            removed.join(", ")
        }
    ));
    lines.push(
        "These resources parse to run ids the registry never leased (pre-registry \
         orphans, out-of-band creates, or foreign stacks like the runner control \
         VM). The ownership boundary keeps them; clean them up by hand or register \
         their runs. The job log lists the full set every pass."
            .to_string(),
    );
    lines.join("\n")
}

/// One report line per listed resource: kind, name, zone, creation
/// timestamp, the classification verdict with its reason, and what
/// the pass did.
fn format_entry_line(entry: &PassEntry) -> String {
    let resource = &entry.classified.resource;
    let created = resource.creation_timestamp.as_deref().unwrap_or("?");
    let verdict = match &entry.classified.verdict {
        registry::Verdict::Delete(reason) => format!("DELETE ({})", delete_reason_str(*reason)),
        registry::Verdict::Keep(reason) => format!(
            "KEEP ({})",
            match reason {
                registry::KeepReason::LiveLease => "live lease",
                registry::KeepReason::NeverRegistered => "never-registered drift",
                registry::KeepReason::Reserved => "reserved id",
                registry::KeepReason::Unparsable => "unparsable name",
            }
        ),
    };
    let outcome = match entry.outcome {
        SweepOutcome::WouldDelete => "would delete",
        SweepOutcome::Deleted => "deleted",
        SweepOutcome::AlreadyGone => "already gone (deleted concurrently; tolerated)",
        SweepOutcome::Failed => "DELETE FAILED",
        SweepOutcome::Refused => "NOT DELETED (apply refused)",
        SweepOutcome::Untouched => "kept",
    };
    format!(
        "  {} {} ({}, created {created}): {verdict} — {outcome}",
        resource.kind.as_str(),
        resource.name,
        resource.zone
    )
}

/// Render the operator-facing report lines (stdout material): the
/// header naming the pass, project, registry bucket, and MODE (the
/// dry-run marker is part of the safety story), the live set with
/// the fast path's source, one line per listed resource with its
/// verdict and outcome, the drift and reclaim sections, and a
/// summary footer. Pure so the wording is pinned by tests; the
/// caller prints.
#[must_use]
pub fn format_report_lines(
    project: &str,
    bucket: &str,
    pass_id: &str,
    apply: bool,
    report: &PassReport,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mode = if apply {
        "APPLY".to_string()
    } else {
        "DRY RUN (mutation requires --apply)".to_string()
    };
    lines.push(format!(
        "reconcile: pass {pass_id} over project {project}, registry gs://{bucket} — {mode}"
    ));
    let live = if report.live_run_ids.is_empty() {
        "none".to_string()
    } else {
        report.live_run_ids.join(", ")
    };
    let sources = if report.pipeline_sources.is_empty() {
        "not reached (the registry did not load)".to_string()
    } else {
        report.pipeline_sources.join("; ")
    };
    lines.push(format!("registry live runs: {live} (fast path: {sources})"));
    if let Some(reason) = &report.apply_refused {
        lines.push(format!(
            "reconcile: APPLY REFUSED — nothing is deleted: {reason}"
        ));
    }
    for entry in &report.entries {
        lines.push(format_entry_line(entry));
    }
    // The drift section: the full set every pass (the job log is
    // the always-on channel), the note state when it changed.
    lines.extend(format_drift_lines(report));
    for reclaim in &report.reclaims {
        let result = match &reclaim.result {
            ReclaimResult::WouldReclaim => "would reclaim".to_string(),
            ReclaimResult::Deferred(reason) => format!("deferred: {reason}"),
            ReclaimResult::Reclaimed => {
                "reclaimed (terminal record orphaned-swept; the id is free)".to_string()
            }
            ReclaimResult::AlreadyReleased => {
                "already released (a concurrent release won)".to_string()
            }
            ReclaimResult::Fenced => "lease delete fenced (benign)".to_string(),
            ReclaimResult::Refused(e) => format!("REFUSED: {e}"),
        };
        lines.push(format!(
            "reclaim: run {} ({}) — {result}",
            reclaim.run_id,
            reclaim_reason_str(reclaim.reason)
        ));
    }
    for note in &report.notes {
        match (&note.error, note.posted) {
            (None, true) => lines.push(format!(
                "note: run {} swept report posted to {}#{}",
                note.run_id, note.issue.project, note.issue.iid
            )),
            (None, false) => lines.push(format!(
                "note: run {} — no forge token, not posted",
                note.run_id
            )),
            (Some(e), _) => lines.push(format!("note: run {} — POST FAILED: {e}", note.run_id)),
        }
    }
    // The footer's tallies.
    lines.push(format_footer_line(apply, report));
    lines
}

/// The drift section of the report: the full never-registered set
/// every pass (the job log is the always-on channel), the
/// listing-live cross-check marks, and the note state when the set
/// changed.
fn format_drift_lines(report: &PassReport) -> Vec<String> {
    let drift = &report.drift;
    if drift.run_ids.is_empty() {
        return vec!["drift: no never-registered lrd-* resources".to_string()];
    }
    let live_mark = |id: &str| {
        if drift.live_run_ids.iter().any(|live| live == id) {
            " [live environment]"
        } else {
            ""
        }
    };
    let set = drift
        .run_ids
        .iter()
        .map(|id| format!("{id}{}", live_mark(id)))
        .collect::<Vec<_>>()
        .join(", ");
    let note = match &drift.note_status {
        None => "unchanged since the last report (no note)".to_string(),
        Some(DriftNoteStatus::DryRun) => {
            "CHANGED — dry run: not posted, set not recorded".to_string()
        }
        Some(DriftNoteStatus::NoIssue) => {
            "CHANGED — no ops issue configured (--drift-issue)".to_string()
        }
        Some(DriftNoteStatus::NoForge) => "CHANGED — no forge token, not posted".to_string(),
        Some(DriftNoteStatus::Posted) => "CHANGED — note posted, set recorded".to_string(),
        Some(DriftNoteStatus::Failed(e)) => format!("CHANGED — note FAILED: {e}"),
        Some(DriftNoteStatus::PostedNotRecorded(e)) => {
            format!("CHANGED — note posted, recording FAILED: {e}")
        }
    };
    vec![format!("drift: never-registered: {set} — {note}")]
}

/// The report's footer line: the deletion/keep tallies, the
/// failure and warning counts, and the reclaim summary.
fn format_footer_line(apply: bool, report: &PassReport) -> String {
    let mut counts = PassCounts::default();
    for entry in &report.entries {
        counts.observe(entry);
    }
    let reclaimed = report
        .reclaims
        .iter()
        .filter(|r| r.result == ReclaimResult::Reclaimed)
        .count();
    if apply {
        format!(
            "reconcile: deleted {} instance(s), {} disk(s), {} already gone; {} \
             failure(s), {} warning(s); {} release(s) finished, {} deferred",
            counts.instances_deleted,
            counts.disks_deleted,
            counts.already_gone,
            report.failures.len(),
            report.warnings.len(),
            reclaimed,
            report
                .reclaims
                .iter()
                .filter(|r| matches!(r.result, ReclaimResult::Deferred(_)))
                .count(),
        )
    } else {
        format!(
            "dry run: would delete {} instance(s), {} disk(s) — kept: {} live-lease, \
             {} never-registered, {} reserved, {} unparsable; would reclaim {} \
             release(s); deletion requires --apply",
            counts.instances_deleted,
            counts.disks_deleted,
            counts.live_lease,
            counts.never_registered,
            counts.reserved,
            counts.unparsable,
            report
                .reclaims
                .iter()
                .filter(|r| r.result == ReclaimResult::WouldReclaim)
                .count(),
        )
    }
}

/// The reclaim reasons as report wording (the same strings the
/// DELETE rows use, minus the terminal-record row no reclaim maps
/// to).
#[must_use]
pub fn reclaim_reason_str(reason: registry::ReclaimReason) -> &'static str {
    match reason {
        registry::ReclaimReason::FastPath => {
            "the dispatch pipeline is terminal with no completed release (the fast path)"
        }
        registry::ReclaimReason::ExpiredLease => "the lease expired (the wall-clock bound)",
        registry::ReclaimReason::InterruptedRelease => {
            "the run's release was interrupted (the record wins)"
        }
    }
}

/// The footer's tallies over a report's entries.
#[derive(Debug, Clone, Copy, Default)]
struct PassCounts {
    instances_deleted: usize,
    disks_deleted: usize,
    already_gone: usize,
    live_lease: usize,
    never_registered: usize,
    reserved: usize,
    unparsable: usize,
}

impl PassCounts {
    fn observe(&mut self, entry: &PassEntry) {
        let instance = entry.classified.resource.kind == ResourceKind::Instance;
        match &entry.classified.verdict {
            registry::Verdict::Delete(_) => match entry.outcome {
                // Dry runs carry WouldDelete where apply mode counts
                // deletions, so the would-delete tallies ride the
                // same counters.
                SweepOutcome::Deleted | SweepOutcome::WouldDelete => {
                    if instance {
                        self.instances_deleted += 1;
                    } else {
                        self.disks_deleted += 1;
                    }
                }
                SweepOutcome::AlreadyGone => self.already_gone += 1,
                _ => {}
            },
            registry::Verdict::Keep(reason) => match reason {
                registry::KeepReason::LiveLease => self.live_lease += 1,
                registry::KeepReason::NeverRegistered => self.never_registered += 1,
                registry::KeepReason::Reserved => self.reserved += 1,
                registry::KeepReason::Unparsable => self.unparsable += 1,
            },
        }
    }
}

// --- argument parsing ---

/// Parsed arguments for `lrd reconcile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileArgs {
    /// `--project` override; defaults to [`cli::DEFAULT_PROJECT`]
    /// (the sweep is project-wide — there is no per-run tfvars
    /// routing here).
    pub project: Option<String>,
    /// `--bucket` override; defaults to [`DEFAULT_BUCKET`]
    /// (infra/lrd-run-registry's bucket) unless
    /// `LRD_REGISTRY_BUCKET` names another bucket — the wiring's
    /// one variable for the registry's name (see
    /// [`resolve_bucket`]).
    pub bucket: Option<String>,
    /// `--apply`: mutate (delete, reclaim, record, post). Default
    /// false — dry run.
    pub apply: bool,
    /// `--dry-run`: the explicit no-op for the CI job's non-apply
    /// legs; mutually exclusive with `--apply`.
    pub dry_run: bool,
    /// `--pass-id` override; defaults to [`default_pass_id`] of the
    /// pass clock (the value `swept_by` records).
    pub pass_id: Option<String>,
    /// `--drift-issue PROJECT#IID`: the ops issue never-registered
    /// drift reports to; absent means log-only drift.
    pub drift_issue: Option<IssuePointer>,
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// A single-valued flag was given more than once.
    Duplicate(&'static str),
    /// `--apply` and `--dry-run` were both given.
    BothModes,
    /// `--drift-issue` is not `PROJECT#IID`.
    InvalidDriftIssue(String),
}

impl std::fmt::Display for ReconcileParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::Duplicate(flag) => write!(f, "{flag} was given more than once"),
            Self::BothModes => write!(
                f,
                "--apply and --dry-run are mutually exclusive — pass exactly one \
                 (or neither: dry run is the default)"
            ),
            Self::InvalidDriftIssue(value) => write!(
                f,
                "--drift-issue must be PROJECT#IID (a full project path and a \
                 numeric iid), not {value:?}"
            ),
        }
    }
}

/// Parse `PROJECT#IID` into an [`IssuePointer`]. `None` for anything
/// else (no `#`, an empty project, or a non-numeric iid).
#[must_use]
pub fn parse_drift_issue(value: &str) -> Option<IssuePointer> {
    let (project, iid) = value.rsplit_once('#')?;
    if project.is_empty() || project.contains('#') {
        return None;
    }
    Some(IssuePointer {
        project: project.to_string(),
        iid: iid.parse().ok()?,
    })
}

/// Take one flag's value off the argument iterator: present,
/// non-flag-shaped (a value starting `-` reads as a misspelled
/// flag), and cloned.
fn take_value(
    it: &mut std::slice::Iter<'_, String>,
    flag: &'static str,
) -> Result<String, ReconcileParseError> {
    let Some(value) = it.next() else {
        return Err(ReconcileParseError::MissingValue(flag));
    };
    if value.starts_with('-') && value.len() > 1 {
        return Err(ReconcileParseError::UnknownArgument(value.clone()));
    }
    Ok(value.clone())
}

/// Parse the argument list following `reconcile`: the flags in any
/// order, no positionals (the pass is project-wide, not per-run).
///
/// # Errors
///
/// [`ReconcileParseError::HelpRequested`] asks the caller to print
/// usage; the other variants are user input errors.
pub fn parse_args(args: &[String]) -> Result<ReconcileArgs, ReconcileParseError> {
    let mut parsed = ReconcileArgs {
        project: None,
        bucket: None,
        apply: false,
        dry_run: false,
        pass_id: None,
        drift_issue: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(ReconcileParseError::HelpRequested),
            "--apply" => parsed.apply = true,
            "--dry-run" => parsed.dry_run = true,
            "--project" => {
                let value = take_value(&mut it, "--project")?;
                if parsed.project.replace(value).is_some() {
                    return Err(ReconcileParseError::Duplicate("--project"));
                }
            }
            "--bucket" => {
                let value = take_value(&mut it, "--bucket")?;
                if parsed.bucket.replace(value).is_some() {
                    return Err(ReconcileParseError::Duplicate("--bucket"));
                }
            }
            "--pass-id" => {
                let value = take_value(&mut it, "--pass-id")?;
                if parsed.pass_id.replace(value).is_some() {
                    return Err(ReconcileParseError::Duplicate("--pass-id"));
                }
            }
            "--drift-issue" => {
                if parsed.drift_issue.is_some() {
                    return Err(ReconcileParseError::Duplicate("--drift-issue"));
                }
                let value = take_value(&mut it, "--drift-issue")?;
                let Some(issue) = parse_drift_issue(&value) else {
                    return Err(ReconcileParseError::InvalidDriftIssue(value));
                };
                parsed.drift_issue = Some(issue);
            }
            other if other.starts_with('-') => {
                return Err(ReconcileParseError::UnknownArgument(other.to_string()));
            }
            other => {
                // Positionals get the unknown-argument treatment with
                // the shape named in the error, so a `lrd reconcile
                // <run-id>` habit fails loudly, not silently.
                return Err(ReconcileParseError::UnknownArgument(format!(
                    "{other} (reconcile is project-wide — it takes no run id)"
                )));
            }
        }
    }
    if parsed.apply && parsed.dry_run {
        return Err(ReconcileParseError::BothModes);
    }
    Ok(parsed)
}

// --- the command entry ---

/// The bucket the pass reads: an explicit `--bucket` wins, then
/// the lease wiring's `LRD_REGISTRY_BUCKET` (the one variable that
/// names the registry for the writers — the reader must not
/// diverge from it, or the pass would sweep a registry the runs
/// never leased), then the infra module's default. An INVALID env
/// value is a loud error reusing the wiring's validation: a
/// configured registry must be addressable.
///
/// # Errors
///
/// The wiring's `LRD_REGISTRY_BUCKET` validation message when the
/// variable holds a value that is not a valid GCS bucket name.
pub fn resolve_bucket(flag: Option<&str>, env: &[(String, String)]) -> Result<String, String> {
    if let Some(flag) = flag {
        return Ok(flag.to_string());
    }
    match crate::run::lease_bucket_from_env(env)? {
        Some(bucket) => Ok(bucket),
        None => Ok(DEFAULT_BUCKET.to_string()),
    }
}

/// Run the `reconcile` subcommand: resolve the project, bucket,
/// pass id, and forge from the environment, drive one pass over the
/// real adapters, print the report, and exit nonzero when anything
/// failed (failures and warnings print to stderr, where errors
/// belong — the report itself is stdout).
#[must_use]
pub fn run_reconcile(args: &ReconcileArgs) -> ExitCode {
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    let pass_id = args.pass_id.clone().unwrap_or_else(|| default_pass_id(now));
    let project = args
        .project
        .clone()
        .unwrap_or_else(|| cli::DEFAULT_PROJECT.to_string());
    let bucket = match resolve_bucket(
        args.bucket.as_deref(),
        &std::env::vars().collect::<Vec<(String, String)>>(),
    ) {
        Ok(bucket) => bucket,
        Err(e) => {
            eprintln!("lrd reconcile: {e}");
            return ExitCode::from(1);
        }
    };
    let path = std::env::var("PATH").unwrap_or_default();
    let mut gce = reap::GcloudCompute::new(&project, &path);
    let mut store = registry::GcloudStorage::new(&bucket, &path);
    // The forge, attempted only when a gitlab.com token resolves
    // (GITLAB_COM_TOKEN — which the CI job conditionally exports
    // from its posting token — or glab's config on operator
    // machines). No token is unavailability, not an error: the pass
    // runs forge-blind (TTL-paced, no notes).
    let mut forge: Option<Box<dyn Forge>> = match crate::gitlab::GitLabClient::from_env() {
        Ok(client) => Some(Box::new(GitLabForge::new(client))),
        Err(e) => {
            eprintln!(
                "lrd reconcile: note: {e} — running forge-blind (the TTL bound \
                 paces; no notes are posted)"
            );
            None
        }
    };
    let report = run_pass(
        &mut gce,
        &mut store,
        &mut forge,
        now,
        &pass_id,
        args.drift_issue.as_ref(),
        args.apply,
    );
    for line in format_report_lines(&project, &bucket, &pass_id, args.apply, &report) {
        println!("{line}");
    }
    for warning in &report.warnings {
        eprintln!("lrd reconcile: WARNING: {warning}");
    }
    for failure in &report.failures {
        eprintln!("lrd reconcile: FAILED: {failure}");
    }
    if report.is_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
