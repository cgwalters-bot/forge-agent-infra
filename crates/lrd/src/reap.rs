//! The `reap` subcommand: sweep a run's agent-created GCE resources
//! so they die with the run (work item #7, phase 1, slice 3).
//!
//! The `vm-launcher` slice let the dev VM's agent create GCE
//! instances and disks in the run's DISJOINT SUBJECT NAMESPACE —
//! names under `lrd-<run-id>-t-` (round 6: the owner's ruling on
//! sol's HIGH 6; before it, the launcher's IAM condition granted
//! the whole `lrd-<run-id>-` prefix) — the exact namespace the
//! launcher's IAM condition grants. Those resources are NOT in the run's tofu state, so the run's `tofu
//! destroy` teardown never touches them: a run whose agent forgot
//! to delete its test VMs leaked them forever. The reaper is the
//! sweep that closes that hole; it runs in the agent-run job's
//! `after_script` BEFORE the tf destroy (and by hand for
//! diagnosis).
//!
//! # Trust model
//!
//! The reaper runs TRUSTED-side (the CI teardown or the operator's
//! shell) and drives gcloud under the caller's own credentials,
//! which hold broad compute authority. The danger is therefore not
//! authority but SCOPE: deleting a resource another run owns. Run
//! ids may contain hyphens, so the sweep prefix `lrd-<run-id>-t-`
//! is AMBIGUOUS at its boundaries (run `foo`'s subject namespace
//! contains every name of a run whose id starts with `foo-t`, and
//! run `foo-t`'s TF prefix `lrd-foo-t-` IS run `foo`'s subject
//! namespace), and the isolation between runs is a STACK of guards,
//! not the namespace alone (in order, see [`sweep_decision`]):
//!
//! 1. Nothing outside the run's own subject namespace
//!    `lrd-<run-id>-t-` is ever swept ([`SweepDecision::NoMatch`]).
//!    This alone excludes the run's own tf-managed trio
//!    (`lrd-<run-id>-vm`/`-target-1`/`-appliance` and their
//!    same-named boot disks): no tf instance/disk name carries a
//!    `t-` segment after the run id, a construction pinned by test
//!    (the namespace is disjoint from every tf-managed name shape,
//!    so the trio is unreachable even without the parse below).
//! 2. The tf-managed-shape parse ([`tf_shape_run_id`]) — kept as
//!    DEFENSE IN DEPTH after the round-6 namespace change: a name
//!    that parses as `lrd-<X>-<tf-suffix>` with a valid run id `X`
//!    different from the swept run's is never deleted, live or
//!    dead ([`SweepDecision::OtherRunTf`]). This is the
//!    load-bearing cross-run guard for exactly the boundary the
//!    namespace cannot fix on its own: a live run whose id starts
//!    with `<run-id>-t` (e.g. `foo-t`) has its trio INSIDE the
//!    swept namespace (`lrd-foo-t-vm` is under `lrd-foo-t-`), and
//!    this guard is what stops `reap foo` from deleting run
//!    `foo-t`'s environment. It needs no external dependency. (The
//!    own-trio arm, [`SweepDecision::TfManaged`], is UNREACHABLE
//!    through the namespace — kept for the day the prefix is ever
//!    loosened.)
//! 3. Any name inside ANOTHER LIVE run's prefix is excluded while
//!    that run lives ([`SweepDecision::OtherRunLive`]). Live runs
//!    are enumerated from two sources: the instance listing itself
//!    (every tf-shaped instance name names a run whose environment
//!    is up — no token needed, and it covers runs older than the
//!    pipeline scan's window), plus the `lrd status` pipeline-scan
//!    machinery (recent non-terminal dispatch pipelines'
//!    `AGENT_RUN_ID`) when a GitLab token resolves. A scan that is
//!    ATTEMPTED and FAILS (e.g. the resolved token's bot role is
//!    below the pipeline-variables endpoint's Maintainer
//!    requirement) DOWNGRADES to the gcloud-derived set with
//!    a loud warning — the deletion is NOT refused. The sufficiency
//!    argument: a run that OWNS agent-created resources must have
//!    its tf instances up (the launcher SA and the dev VM are
//!    tf-created), so the listing-derived set covers every run that
//!    could be creating right now; and a run mid-teardown whose tf
//!    instances are already gone is orphan-bound (its own reap ran
//!    first — the reap runs BEFORE the destroy in the same
//!    `after_script`), so sweeping its stragglers is correct
//!    cleanup.
//!    With no token at all, the scan is unavailable (not an error)
//!    and the gcloud-derived set classifies alone.
//! 4. What remains — the run's own agent-created subjects — is
//!    swept ([`SweepDecision::Sweep`]).
//!
//! The dispatch script (`scripts/agent-dispatch.sh`, with the
//! tested predicate in `scripts/dispatch-guards.sh`) refuses to
//! CREATE the ambiguous shapes in the first place: a run id that
//! hyphen-collides with a live run id (including the `-t` boundary:
//! `foo` vs `foo-t`) is not dispatched.
//!
//! Deletion is dry-run by default; `--apply` is the explicit gate.
//!
//! # Ordering and tolerance
//!
//! Instances are deleted strictly before disks (a disk still
//! attached to an instance cannot be deleted; deleting the instance
//! first also removes its auto-delete boot disks from the later disk
//! listing — the disk phase lists fresh, after the instance phase).
//! A delete that fails because the resource vanished mid-sweep (the
//! agent deleted it concurrently) is SUCCESS: a fresh listing no
//! longer showing the resource is the tolerance check, not gcloud's
//! error text. Per-resource failures never abort the sweep; the
//! command exits nonzero listing every failure.
//!
//! # Residuals, stated honestly
//!
//! - Agent-created subjects of a DEAD run whose id starts with
//!   `<run-id>-t` ARE swept (guard 3 only excludes LIVE runs):
//!   correct-but-notable — they are orphans of a run whose teardown
//!   already ran, nothing else owns them, and that dead run's
//!   tf-shaped trio stays protected by guard 2 so its own destroy
//!   can still run.
//! - An agent-created subject whose name COINCIDENTALLY parses as
//!   another run's tf-managed shape — `lrd-<run-id>-t-vm` created
//!   by run `<run-id>`'s agent parses as run `<run-id>-t`'s dev VM
//!   — is protected by guard 2, not swept: the conservative
//!   direction (it leaks, recoverable by the scheduled sweep,
//!   instead of risking a cross-run deletion). The t- namespace
//!   makes this shape EASIER to hit than the old prefix (any
//!   subject named with a bare tf suffix triggers it), which is why
//!   the briefing names subjects `lrd-<run-id>-t-subj`, never
//!   `lrd-<run-id>-t-vm`.
//! - While a live run whose id starts with `<run-id>-t` exists,
//!   names under ITS prefix are excluded from this sweep — including
//!   this run's own subjects that fall inside it: the `foo`/`foo-t`
//!   boundary is excluded conservatively in BOTH directions, and
//!   the dispatch guard refuses to create the concurrent pair
//!   anyway.
//! - The pipeline scan sees only the last 30 dispatch pipelines: a
//!   live run older than that window is enumerable only through the
//!   gcloud-derived set — which sees its actual VM, so the
//!   agent-created hazard stays covered; the scan is
//!   belt-and-braces on top.
//! - A resource created between the sweep's listing and the tf
//!   destroy (the create-after-listing race) leaks with this run —
//!   subsumed by the scheduled orphan-sweep residual recorded in the
//!   ROADMAP.
//! - An OUT-OF-BAND tf-shaped instance name (a resource another
//!   stack created in the project, like the runner control VM)
//!   injects a phantom run id into the gcloud-derived live set, so
//!   names under that phantom run's prefix are excluded too —
//!   over-exclusion only, the same safe direction (never a
//!   deletion).
//! - A name whose tf-shape run-id part is not a valid run id
//!   (`lrd-foo-t--vm`, `lrd-foo-t-UP-vm`) is not treated as
//!   tf-shaped and is swept.
//!
//! # Testing contract
//!
//! Same split as the worker subcommands: every decision here is pure
//! data (prefix derivation, the tf-shape parse, the guard stack,
//! argv construction, JSON parsing, the report rendering) and is
//! unit-tested; the sweep driver is tested over a fake
//! [`GceCompute`] and a fake [`LiveRunScan`] so the ordering,
//! gating, tolerance, cross-run-exclusion, and fail-closed
//! contracts are pinned without faking gcloud or the GitLab API.
//! The real subprocess adapter ([`GcloudCompute`]) follows the
//! iap-ssh pattern — the caller's `PATH` selects the `gcloud`
//! binary — and is additionally driven end-to-end by a fake-gcloud
//! test; its live behavior is verified by real (dry-run) runs
//! against the project.

use std::process::{Command, ExitCode, Stdio};

use crate::cli;
use crate::resolve;
use crate::run;

/// Which kind of swept resource: drives the deletion order (see the
/// module docs) and the gcloud command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    /// A compute instance — deleted FIRST, so attached disks
    /// (including auto-delete boot disks) go with it.
    Instance,
    /// A standalone disk — deleted after every instance.
    Disk,
}

impl ResourceKind {
    /// The lowercase singular used in reports and failure messages.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Disk => "disk",
        }
    }

    /// The gcloud resource-collection plural (`instances`/`disks`).
    const fn gcloud_collection(self) -> &'static str {
        match self {
            Self::Instance => "instances",
            Self::Disk => "disks",
        }
    }
}

/// One resource as a gcloud listing reports it: enough to identify
/// it (name), delete it (its OWN zone — the sweep is project-wide
/// and must not assume the launcher's zone-baked IAM condition held),
/// and show it (creation timestamp).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedResource {
    /// Which kind this is.
    pub kind: ResourceKind,
    /// The resource name (GCE-unique per zone).
    pub name: String,
    /// The SHORT zone name (`us-east1-b`), parsed from the zone URL
    /// gcloud lists.
    pub zone: String,
    /// The creation timestamp as the API reports it (RFC3339),
    /// display-only; `None` when the listing omitted it.
    pub creation_timestamp: Option<String>,
}

/// One listing result: the parseable resources plus the count of
/// entries skipped as malformed. The count is surfaced loudly (a
/// nonzero exit) rather than silently — a gcloud format change must
/// never turn into a quietly empty sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// The parseable resources of one kind.
    pub resources: Vec<ListedResource>,
    /// Entries skipped because they lacked a name or a parseable
    /// zone.
    pub malformed_skipped: usize,
}

/// The classification of one listed resource against a run's sweep:
/// the guard stack of the module docs, as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepDecision {
    /// Inside the run's prefix and unclaimed by any guard: the
    /// reaper's target.
    Sweep,
    /// The own run's tf-managed shape: `tofu destroy` owns it, the
    /// reaper must never touch it. UNREACHABLE through the disjoint
    /// subject namespace (no tf-managed name carries a `t-` segment
    /// after the run id — the trio falls out at the `NoMatch` guard);
    /// kept as defense in depth so a future prefix loosening cannot
    /// silently arm the sweep against the run's own environment.
    TfManaged,
    /// Outside the run's prefix: another run's (or another stack's)
    /// resource — never this sweep's business.
    NoMatch,
    /// Another run's tf-managed shape (the suffix-strip guard): the
    /// run id the shape names. Excluded structurally, live or dead —
    /// the load-bearing cross-run guard.
    OtherRunTf(String),
    /// Another LIVE run's prefix (the live-run guard): the live run
    /// id whose prefix claims the name. Excluded while that run
    /// lives.
    OtherRunLive(String),
}

/// What happened to one Sweep-classified resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepOutcome {
    /// Dry run: nothing was deleted (the tool's default).
    WouldDelete,
    /// Not swept at all (a non-Sweep classification).
    Untouched,
    /// apply mode: deleted.
    Deleted,
    /// apply mode: the delete call FAILED, but a fresh listing no
    /// longer shows the resource (same name AND zone — instance and
    /// disk names are unique per zone, not project) — it was deleted
    /// concurrently (e.g. by the agent); tolerated as success.
    AlreadyGone,
    /// apply mode: the delete failed and the resource remains.
    Failed,
    /// apply mode, but the apply was REFUSED (the instance listing
    /// failed, so the gcloud-derived live-run set is unavailable):
    /// nothing was deleted.
    Refused,
}

/// One reported resource: the listing entry, its classification, and
/// (for Sweep-classified ones) what the sweep did about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepEntry {
    /// The listed resource.
    pub resource: ListedResource,
    /// The classification.
    pub decision: SweepDecision,
    /// What the sweep did.
    pub outcome: SweepOutcome,
}

/// The full sweep result: per-resource entries plus the failure
/// list. Nonempty `failures` (or a set `apply_refused`) means the
/// caller must exit nonzero — per-resource delete failures, listing
/// failures, malformed listing entries, and a refused apply all land
/// here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Every listed resource, in sweep order (instances then disks),
    /// with its verdict.
    pub entries: Vec<SweepEntry>,
    /// Human-readable failures: `"instance lrd-x: ..."` style.
    pub failures: Vec<String>,
    /// Total listing entries skipped as malformed (both kinds).
    pub malformed_skipped: usize,
    /// Why a requested `--apply` was refused (nothing was deleted):
    /// the INSTANCE LISTING failed, so the gcloud-derived live-run
    /// set is unavailable — a sweep prefix that cannot rule out
    /// another run's resources must not delete blind. Fail closed,
    /// because a spend leak is recoverable and a cross-run deletion
    /// is not. (A failed remote live-run scan does NOT refuse: the
    /// gcloud-derived set suffices — see the module docs.)
    pub apply_refused: Option<String>,
    /// The live-run set the classification used (reporting): run ids
    /// derived from the instance listing plus, when a token
    /// resolved, the pipeline scan. May include the swept run's own
    /// id (its VM is in the listing); the classification ignores it.
    pub live_run_ids: Vec<String>,
    /// Where `live_run_ids` came from (reporting): one label per
    /// contributing source.
    pub live_run_sources: Vec<String>,
}

impl SweepReport {
    /// Whether the sweep succeeded completely (no failures, no
    /// refused apply) — the caller's exit-code decision.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.failures.is_empty() && self.apply_refused.is_none()
    }
}

/// The tf module's instance-name suffixes (infra/ssh-poc/main.tf and
/// appliance.tf): every tf-managed INSTANCE is
/// `${var.prefix}<suffix>` with `var.prefix` = `lrd-<run-id>-`. The
/// instances' boot disks are created by `initialize_params` with no
/// explicit disk name, so GCE names each disk after its instance —
/// the same three names cover the disk exclusion too. The full
/// per-run tf inventory also names the network, subnets, firewall
/// rules, router, NAT, addresses, and SAs (`lrd-<run-id>-`-prefixed
/// all), but those are not instance/disk resources and this sweep
/// never touches them at all. KEPT AS DATA so a tf rename fails the
/// suffix-consistency TEST (tests/reap.rs mirrors the tf templates)
/// instead of a live sweep deleting a tf-managed VM.
pub const TF_MANAGED_SUFFIXES: [&str; 3] = ["vm", "target-1", "appliance"];

/// The DISJOINT SUBJECT NAMESPACE this sweep shares with the
/// launcher's IAM condition (round 6, the owner's ruling on sol's
/// HIGH 6): `lrd-<run-id>-t-`. The tf-managed trio
/// (`lrd-<run-id>-vm`/`-target-1`/`-appliance`) can NEVER match it
/// by construction — no [`TF_MANAGED_SUFFIXES`] entry starts with
/// `t-` — so the launcher cannot name-create or name-delete its own
/// environment's tf resources, and neither can this sweep. The
/// prefix before round 6 was `lrd-<run-id>-` (the resolver's
/// [`resolve::resource_prefix`]), which INCLUDED the trio: only the
/// reaper's exclusion list kept them alive, so a pre-round-6
/// launcher could have deleted the appliance or the dev VM it runs
/// on. The tf condition carries the same `${var.prefix}t-` string
/// (pinned by test against the tf source).
#[must_use]
pub fn subject_prefix(run_id: &str) -> String {
    format!("{}t-", resolve::resource_prefix(run_id))
}

/// If `name` carries the tf module's managed shape —
/// `lrd-<run id>-<suffix>` for a known instance suffix — the run id
/// the shape names, else `None`. The hyphen boundary the prefix
/// contributes is required (`lrd-foo-t-2-vm` names run `foo-t-2`;
/// `lrd-foo-t-2-testvm` names nothing — it does not end in `-vm`),
/// so the parse is `lrd-` stripped, the suffix stripped, then the
/// boundary `-` stripped. The run-id part is returned UNVALIDATED;
/// callers check [`resolve::is_valid_run_id`] before treating it as
/// a run identity (an invalid part means the name merely resembles
/// the tf shape). `pub(crate)` so the run registry's classifier
/// shares the one parse (pinned against the tf templates here)
/// rather than duplicating it.
#[must_use]
pub(crate) fn tf_shape_run_id(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("lrd-")?;
    TF_MANAGED_SUFFIXES.iter().find_map(|suffix| {
        rest.strip_suffix(*suffix)
            .and_then(|stem| stem.strip_suffix('-'))
    })
}

/// The classification of one listed name for `run_id`'s sweep: the
/// module docs' guard stack, in order — the subject namespace
/// (`lrd-<run-id>-t-`), the tf-shape parse (defense in depth; the
/// load-bearing cross-run guard at the `-t` id boundary), another
/// live run's prefix (longest match names the most specific owner;
/// the swept run's own id is never "another" run), then Sweep.
#[must_use]
pub fn sweep_decision(name: &str, run_id: &str, live_runs: &[String]) -> SweepDecision {
    let run_prefix = subject_prefix(run_id);
    if !name.starts_with(&run_prefix) {
        return SweepDecision::NoMatch;
    }
    if let Some(shaped) = tf_shape_run_id(name) {
        if shaped == run_id {
            return SweepDecision::TfManaged;
        }
        if resolve::is_valid_run_id(shaped) {
            return SweepDecision::OtherRunTf(shaped.to_string());
        }
    }
    let other_live = live_runs
        .iter()
        .filter(|live| live.as_str() != run_id)
        .filter(|live| name.starts_with(&resolve::resource_prefix(live)))
        .max_by_key(|live| live.len());
    if let Some(live) = other_live {
        return SweepDecision::OtherRunLive(live.clone());
    }
    SweepDecision::Sweep
}

/// The run ids whose tf-managed environment is up right now,
/// derived from an instance listing: every tf-shaped instance name
/// (`lrd-<run id>-vm`/`-target-1`/`-appliance`) belongs to a run
/// whose environment exists — whose agent may be creating resources
/// under its prefix at this moment. This is the live-run source
/// that needs NO GitLab token (the sweep already holds the listing)
/// and the only one that sees a live run older than the pipeline
/// scan's 30-pipeline window: its VM is what makes it live.
/// Deduplicated, in order of first sighting. `pub(crate)` so the
/// reconciliation pass shares the one parse for its drift
/// cross-check (a never-registered run with live tf-shaped
/// instances is an environment the registry never saw, not a stray
/// disk) rather than duplicating it.
#[must_use]
pub(crate) fn derived_live_runs(instances: &[ListedResource]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for resource in instances {
        let Some(shaped) = tf_shape_run_id(&resource.name) else {
            continue;
        };
        if resolve::is_valid_run_id(shaped) && !out.iter().any(|known| known == shaped) {
            out.push(shaped.to_string());
        }
    }
    out
}

/// The subset of `live` run ids this sweep's prefix could actually
/// hit: the swept run itself, and any run id in a hyphen-prefix
/// relation with it (a live run whose id starts with `<run>-t`'s
/// resources sit inside run `<run>`'s subject namespace — `foo-t`'s
/// prefix `lrd-foo-t-` IS `foo`'s sweep prefix — and a live
/// `<run>`'s own subjects sit inside a sweeping `<run>-t`'s prefix).
/// Any OTHER live id provably never matches a name inside the sweep
/// prefix, so it is dropped — the classification is identical
/// either way, and the reported live set stays about THIS sweep.
/// The kept filter is the same hyphen-relation superset (ids
/// extending OR extending-from the swept id), which covers every
/// `-t`-boundary id and then some; over-keeping is behavior-neutral.
/// The same relation the dispatch script's guard refuses to create
/// (`run_ids_collide` in scripts/dispatch-guards.sh).
#[must_use]
fn collision_relevant_live(run_id: &str, live: &[String]) -> Vec<String> {
    let own_extends = format!("{run_id}-");
    live.iter()
        .filter(|other| {
            other.as_str() == run_id
                || other.starts_with(&own_extends)
                || run_id.starts_with(&format!("{other}-"))
        })
        .cloned()
        .collect()
}

/// The GCE surface the reaper drives. The real implementation
/// ([`GcloudCompute`]) shells out to gcloud; the sweep-contract
/// tests provide fakes, so the ordering, gating, and tolerance rules
/// are testable without subprocesses.
pub trait GceCompute {
    /// List the project's resources of `kind` (all zones), as gcloud
    /// reports them.
    ///
    /// # Errors
    ///
    /// A [`ReapError`] when the listing command could not run, exited
    /// nonzero, or did not produce JSON.
    fn list(&mut self, kind: ResourceKind) -> Result<Listing, ReapError>;

    /// Delete one resource (by name, in its own zone).
    ///
    /// # Errors
    ///
    /// A [`ReapError`] carrying the command's failure; the sweep
    /// then re-lists to distinguish not-found (tolerated) from a
    /// real failure.
    fn delete(&mut self, resource: &ListedResource) -> Result<(), ReapError>;
}

/// The remote live-run scan: which dispatched runs are live right
/// now. The GitLab implementation ([`GitLabLiveRuns`]) walks the
/// same pipeline scan `lrd status` uses; the sweep-contract tests
/// provide fakes so the fail-closed rule is pinned without the API.
pub trait LiveRunScan {
    /// The run ids of live dispatch pipelines. May include the swept
    /// run's own id (its dispatch is often still nominally live
    /// while its own `after_script` reaps); the classification
    /// ignores it.
    ///
    /// # Errors
    ///
    /// A [`ReapError`] when the scan could not complete — the sweep
    /// downgrades to the gcloud-derived live-run set with a loud
    /// warning (the module docs' sufficiency argument); only a
    /// failed instance listing still refuses `--apply`.
    fn live_run_ids(&mut self) -> Result<Vec<String>, ReapError>;
}

/// A reaper failure: the step that failed plus a specific message,
/// mirroring [`crate::worker::WorkerError`]'s style. Constructible
/// from outside the crate so [`GceCompute`] and [`LiveRunScan`]
/// fakes in the integration tests can produce failures.
#[derive(Debug)]
pub struct ReapError {
    /// Name of the failed step, e.g. `list`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl ReapError {
    /// Build a step-named failure.
    #[must_use]
    pub fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ReapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

/// The `lrd status` pipeline machinery as a [`LiveRunScan`]: recent
/// api-source dispatch pipelines on `main`, the non-terminal ones'
/// `AGENT_RUN_ID` (read-only). Built from the ambient token — the
/// same resolution `lrd status`'s remote routing uses
/// (`GITLAB_COM_TOKEN`, else glab's gitlab.com config); the CI
/// teardown conditionally exports `GITLAB_COM_TOKEN` from its
/// posting token, and there is deliberately NO CI-job-token leg
/// (unlike the artifact fetch's ladder): the scan reads pipeline
/// variables, a Maintainer-role endpoint outside the job token's
/// read set, so a JOB-TOKEN fallback could not serve it —
/// tokenless pipelines get the designed no-token unavailability
/// instead.
pub struct GitLabLiveRuns {
    client: crate::gitlab::GitLabClient,
}

impl GitLabLiveRuns {
    /// Build the scan from the ambient token.
    ///
    /// # Errors
    ///
    /// A [`ReapError`] naming the token sources when none resolves.
    /// The caller treats "no token" as scan-unavailability (not an
    /// error): the gcloud-derived live set still classifies.
    pub fn from_env() -> Result<Self, ReapError> {
        let client = crate::gitlab::GitLabClient::from_env()
            .map_err(|e| ReapError::new("live-run scan", e.to_string()))?;
        Ok(Self { client })
    }
}

impl LiveRunScan for GitLabLiveRuns {
    fn live_run_ids(&mut self) -> Result<Vec<String>, ReapError> {
        self.client
            .live_run_ids()
            .map_err(|e| ReapError::new("live-run scan", e.to_string()))
    }
}

/// The `gcloud ... list` argv (including argv[0]): project-wide, NO
/// zone filter and NO name filter — the filtering is pure Rust
/// ([`sweep_decision`]) so the scope decision is tested data, not
/// gcloud filter syntax, and the sweep does not depend on the
/// launcher's IAM condition having baked the run's zone into
/// resource names (agent-created resources are deleted in whatever
/// zone they actually sit). `--project` is explicit (the repo rule:
/// lrd's gcloud argv carries it, ambient config is only a fallback).
#[must_use]
pub fn gcloud_list_argv(kind: ResourceKind, project: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "compute".to_string(),
        kind.gcloud_collection().to_string(),
        "list".to_string(),
        "--project".to_string(),
        project.to_string(),
        "--format=json".to_string(),
    ]
}

/// The `gcloud ... delete` argv (including argv[0]) for one resource,
/// in the resource's OWN zone. `--quiet` because deletion is already
/// explicitly gated by `--apply` — an interactive confirmation would
/// hang the CI teardown.
#[must_use]
pub fn gcloud_delete_argv(resource: &ListedResource, project: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "compute".to_string(),
        resource.kind.gcloud_collection().to_string(),
        "delete".to_string(),
        resource.name.clone(),
        "--zone".to_string(),
        resource.zone.clone(),
        "--project".to_string(),
        project.to_string(),
        "--quiet".to_string(),
    ]
}

/// The short zone name from a gcloud zone URL's last segment
/// (`.../projects/<p>/zones/<z>` → `<z>`), verifying the `zones/`
/// hop — the same parse [`crate::worker::instance_project_zone`]
/// uses. `None` for anything else (a format change, not a zone).
#[must_use]
fn zone_short(zone_url: &str) -> Option<&str> {
    let mut segments = zone_url.rsplit('/');
    let zone = segments.next()?;
    if segments.next()? != "zones" {
        return None;
    }
    Some(zone)
}

/// Parse one `gcloud compute <kind> list --format=json` document
/// into resources. Entries missing a name or carrying an
/// unparseable zone are skipped and counted (the count is a loud
/// failure, never a silent no-op); a missing creation timestamp only
/// degrades the display. A document that is not a JSON array counts
/// as one malformed entry — gcloud list output always is one.
#[must_use]
pub fn parse_listed(kind: ResourceKind, json: &serde_json::Value) -> (Vec<ListedResource>, usize) {
    let Some(entries) = json.as_array() else {
        return (Vec::new(), 1);
    };
    let mut resources = Vec::new();
    let mut malformed = 0;
    for entry in entries {
        let Some(name) = entry.get("name").and_then(serde_json::Value::as_str) else {
            malformed += 1;
            continue;
        };
        let Some(zone_url) = entry.get("zone").and_then(serde_json::Value::as_str) else {
            malformed += 1;
            continue;
        };
        let Some(zone) = zone_short(zone_url) else {
            malformed += 1;
            continue;
        };
        resources.push(ListedResource {
            kind,
            name: name.to_string(),
            zone: zone.to_string(),
            creation_timestamp: entry
                .get("creationTimestamp")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        });
    }
    (resources, malformed)
}

/// The gcloud-backed [`GceCompute`]: lists and deletes via real
/// gcloud subprocesses, authenticated by whatever ambient credential
/// gcloud resolves — operator credentials on a workstation, or the
/// WIF external-account file the CI teardown exports into
/// `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE` (the same delegation
/// every other gcloud use in lrd relies on; the reaper never handles
/// a credential itself). `path` is the `PATH` for the children,
/// injected so tests can substitute a fake `gcloud` the iap-ssh way.
pub struct GcloudCompute<'a> {
    project: &'a str,
    path: &'a str,
}

impl<'a> GcloudCompute<'a> {
    /// Build the adapter for one project, spawning children out of
    /// `path`.
    #[must_use]
    pub fn new(project: &'a str, path: &'a str) -> Self {
        Self { project, path }
    }
}

impl GceCompute for GcloudCompute<'_> {
    fn list(&mut self, kind: ResourceKind) -> Result<Listing, ReapError> {
        let argv = gcloud_list_argv(kind, self.project);
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", self.path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| ReapError::new("list", format!("failed to run gcloud: {e}")))?;
        if !output.status.success() {
            return Err(ReapError::new(
                "list",
                format!(
                    "gcloud {} list exited {}: {}",
                    kind.as_str(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| ReapError::new("list", format!("not valid JSON: {e}")))?;
        let (resources, malformed_skipped) = parse_listed(kind, &json);
        Ok(Listing {
            resources,
            malformed_skipped,
        })
    }

    fn delete(&mut self, resource: &ListedResource) -> Result<(), ReapError> {
        let argv = gcloud_delete_argv(resource, self.project);
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", self.path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| ReapError::new("delete", format!("failed to run gcloud: {e}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(ReapError::new(
                "delete",
                format!(
                    "gcloud exited {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ))
        }
    }
}

/// Record an apply refusal: gates every deletion (a sweep prefix
/// that cannot rule out another run's resources must not delete)
/// and carries the reason for the report. The caller's own failure
/// entry covers the nonzero exit.
fn refuse_apply(report: &mut SweepReport, reason: String) {
    if report.apply_refused.is_none() {
        report.apply_refused = Some(reason);
    }
}

/// Account one listing's malformed entries: a loud failure, never a
/// silent no-op (a gcloud format change must not become an empty
/// sweep).
fn account_malformed(kind: ResourceKind, listing: &Listing, report: &mut SweepReport) {
    if listing.malformed_skipped > 0 {
        report.malformed_skipped += listing.malformed_skipped;
        report.failures.push(format!(
            "{} listing skipped {} malformed entr{} (a gcloud format change?) — \
             refusing to treat that as an empty sweep",
            kind.as_str(),
            listing.malformed_skipped,
            if listing.malformed_skipped == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
}

/// Drive one full sweep of `run_id`'s agent-created resources over
/// `gce`. Pure orchestration over the traits (no printing, no
/// environment):
///
/// 1. List instances — BEFORE any deletion, because the listing is
///    also the gcloud-derived live-run set (every tf-shaped
///    instance name names a run whose environment is up).
/// 2. Add the remote scan's live runs when `live_scan` holds a
///    scan. An ERRORED scan DOWNGRADES to the gcloud-derived set
///    with a loud warning (the module docs' sufficiency argument:
///    a run that owns agent-created resources has its tf instances
///    up); a failed INSTANCE listing still refuses `--apply` — the
///    derived set would be empty, and the sweep never deletes
///    blind.
/// 3. Classify and (deletions allowed) delete the instances.
/// 4. List disks — only now, so auto-deleted boot disks no longer
///    appear — and do the same.
///
/// Per-resource failures are recorded, never propagated; listing
/// failures and malformed entries land in the report's failures too
/// — the sweep reports everything it saw either way.
#[must_use]
pub fn run_sweep(
    gce: &mut dyn GceCompute,
    live_scan: &mut Option<Box<dyn LiveRunScan>>,
    run_id: &str,
    apply: bool,
) -> SweepReport {
    let mut report = SweepReport::default();

    // Phase 1: the instance listing, which doubles as the
    // gcloud-derived live-run set (computed before ANY deletion).
    let instances = match gce.list(ResourceKind::Instance) {
        Ok(listing) => {
            account_malformed(ResourceKind::Instance, &listing, &mut report);
            listing.resources
        }
        Err(e) => {
            report
                .failures
                .push(format!("instance listing failed: {e}"));
            if apply {
                refuse_apply(
                    &mut report,
                    format!(
                        "the instance listing failed: {e} — the gcloud-derived \
                         live-run set is unavailable"
                    ),
                );
            }
            Vec::new()
        }
    };
    let mut live = derived_live_runs(&instances);
    report.live_run_sources.push(format!(
        // "listing-derived": these run ids come from tf-shaped NAMES
        // in the listing, so an out-of-band tf-shaped instance (the
        // runner control VM, `lrd-runner-vm` -> run "runner") shows
        // up here too — marked, unlike the scan's pipeline-verified
        // ids. Over-exclusion only; never a deletion.
        "gcloud instance listing ({} run(s), listing-derived)",
        live.len()
    ));

    // The remote live-run scan, when a token resolved. ERRORED is a
    // DOWNGRADE (loud warning, sweep proceeds on the gcloud-derived
    // set); only a failed instance listing refuses the apply.
    if let Some(scan) = live_scan.as_deref_mut() {
        match scan.live_run_ids() {
            Ok(ids) => {
                let added = ids.len();
                for id in ids {
                    if !live.contains(&id) {
                        live.push(id.clone());
                    }
                }
                report
                    .live_run_sources
                    .push(format!("gitlab pipeline scan ({added} run(s))"));
            }
            Err(e) => {
                // DOWNGRADE, not a refusal (round-1 lesson: the CI
                // job token cannot read pipeline variables, so the
                // scan 403s — a fail-closed reap here would never
                // sweep anything, as the first proving run's
                // teardown showed). The gcloud-derived set suffices
                // for the hazardous subset: a run that owns
                // agent-created resources has its tf instances up,
                // and a run mid-teardown whose instances are gone is
                // orphan-bound (module docs). Loud: the failure list
                // carries it (nonzero exit) and the report's source
                // line says the scan failed.
                report.failures.push(format!(
                    "live-run scan failed: {e} — downgraded to the \
                     gcloud-derived live-run set; the sweep proceeded"
                ));
                report
                    .live_run_sources
                    .push("gitlab pipeline scan FAILED — gcloud-derived set only".to_string());
            }
        }
    } else {
        report
            .live_run_sources
            .push("gitlab pipeline scan: no token (gcloud-derived set only)".to_string());
    }
    // The reported (and used) live set is the collision-relevant
    // subset: non-colliding live ids provably never match a name
    // inside this sweep's prefix, so dropping them is
    // behavior-neutral and keeps the report about this sweep.
    let live = collision_relevant_live(run_id, &live);
    report.live_run_ids.clone_from(&live);

    // Deletions happen only in apply mode with a COMPLETE
    // enumeration.
    let deleting = apply && report.apply_refused.is_none();

    sweep_kind(gce, instances, run_id, &live, deleting, apply, &mut report);

    // Phase 2: disks, listed only after the instance deletions.
    match gce.list(ResourceKind::Disk) {
        Ok(listing) => {
            account_malformed(ResourceKind::Disk, &listing, &mut report);
            sweep_kind(
                gce,
                listing.resources,
                run_id,
                &live,
                deleting,
                apply,
                &mut report,
            );
        }
        Err(e) => report.failures.push(format!("disk listing failed: {e}")),
    }
    report
}

/// One phase of the sweep: classify every listed resource and (with
/// deletions allowed) delete the Sweep-classified ones with the
/// not-found tolerance.
fn sweep_kind(
    gce: &mut dyn GceCompute,
    resources: Vec<ListedResource>,
    run_id: &str,
    live: &[String],
    deleting: bool,
    apply_requested: bool,
    report: &mut SweepReport,
) {
    for resource in resources {
        let decision = sweep_decision(&resource.name, run_id, live);
        let outcome = if decision == SweepDecision::Sweep {
            if deleting {
                delete_with_tolerance(gce, &resource, &mut report.failures)
            } else if apply_requested {
                // Apply was requested but refused (the live-run
                // enumeration could not complete): nothing is
                // deleted, and the entry says so.
                SweepOutcome::Refused
            } else {
                SweepOutcome::WouldDelete
            }
        } else {
            SweepOutcome::Untouched
        };
        report.entries.push(SweepEntry {
            resource,
            decision,
            outcome,
        });
    }
}

/// Delete one Sweep-classified resource with the not-found
/// tolerance: a failed delete is success IFF a fresh listing no
/// longer shows the resource (same name AND zone — instance/disk
/// names are unique per zone, not project, so a same-named resource
/// elsewhere is not the one this delete targeted) — it was deleted
/// concurrently, e.g. the agent cleaned up mid-teardown. Anything
/// else is a recorded per-resource failure that does not abort the
/// sweep. The failure list is taken directly (not the whole report)
/// so the reconciliation pass — whose report is a different type —
/// composes the identical tolerance and failure wording; the pushes
/// are the same ones `run_sweep` always made.
pub(crate) fn delete_with_tolerance(
    gce: &mut dyn GceCompute,
    resource: &ListedResource,
    failures: &mut Vec<String>,
) -> SweepOutcome {
    let kind = resource.kind;
    let name = resource.name.clone();
    let zone = resource.zone.clone();
    match gce.delete(resource) {
        Ok(()) => SweepOutcome::Deleted,
        Err(e) => match gce.list(kind) {
            Ok(listing)
                if !listing
                    .resources
                    .iter()
                    .any(|listed| listed.name == name && listed.zone == zone) =>
            {
                SweepOutcome::AlreadyGone
            }
            Ok(_) => {
                failures.push(format!("{} {name}: delete failed: {e}", kind.as_str()));
                SweepOutcome::Failed
            }
            Err(relist) => {
                failures.push(format!(
                    "{} {name}: delete failed: {e}; the not-found re-check also \
                     failed: {relist}",
                    kind.as_str()
                ));
                SweepOutcome::Failed
            }
        },
    }
}

/// Render the operator-facing report lines (stdout material): the
/// header naming the run, sweep prefix, project, and MODE — the
/// dry-run marker is part of the tool's safety story — the live-run
/// set with its sources, one line per listed resource with its
/// verdict, and a summary footer. Pure so the wording is pinned by
/// tests; the caller prints.
#[must_use]
pub fn format_report_lines(
    run_id: &str,
    project: &str,
    apply: bool,
    report: &SweepReport,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mode = if apply {
        "APPLY".to_string()
    } else {
        "DRY RUN (deletion requires --apply)".to_string()
    };
    lines.push(format!(
        "reap: run {run_id} (sweep prefix {}) in project {project} — {mode}",
        subject_prefix(run_id)
    ));
    // The live-run set and its sources: the operator's evidence of
    // what the cross-run guards classified against.
    let live_list = if report.live_run_ids.is_empty() {
        "none".to_string()
    } else {
        report.live_run_ids.join(", ")
    };
    lines.push(format!(
        "live runs: {live_list} (sources: {})",
        report.live_run_sources.join(", ")
    ));
    if let Some(reason) = &report.apply_refused {
        lines.push(format!(
            "reap: APPLY REFUSED — nothing is deleted: {reason}"
        ));
    }
    let mut counts = SweepCounts::default();
    for entry in &report.entries {
        counts.observe(entry);
        let resource = &entry.resource;
        let created = resource.creation_timestamp.as_deref().unwrap_or("?");
        let verdict = match (&entry.decision, &entry.outcome) {
            (SweepDecision::Sweep, outcome) => match outcome {
                SweepOutcome::WouldDelete => "would delete".to_string(),
                SweepOutcome::Deleted => "deleted".to_string(),
                SweepOutcome::AlreadyGone => {
                    "already gone (deleted concurrently; tolerated)".to_string()
                }
                SweepOutcome::Failed => "DELETE FAILED".to_string(),
                SweepOutcome::Refused => "NOT DELETED (apply refused)".to_string(),
                SweepOutcome::Untouched => "not swept".to_string(),
            },
            (SweepDecision::TfManaged, _) => {
                "tf-managed (tofu destroy owns it; not swept)".to_string()
            }
            (SweepDecision::OtherRunTf(other), _) => {
                format!("another run's tf-managed shape (run {other}) — not swept")
            }
            (SweepDecision::OtherRunLive(other), _) => {
                format!("another live run's prefix (run {other}) — not swept")
            }
            (SweepDecision::NoMatch, _) => {
                "no match (outside this run's subject namespace)".to_string()
            }
        };
        lines.push(format!(
            "  {} {} ({}, created {created}): {verdict}",
            resource.kind.as_str(),
            resource.name,
            resource.zone
        ));
    }
    if apply {
        lines.push(format!(
            "reap: deleted {} instance(s), {} disk(s), {} already gone; {} failure(s)",
            counts.instances_deleted,
            counts.disks_deleted,
            counts.already_gone,
            report.failures.len()
        ));
    } else {
        lines.push(format!(
            "dry run: would delete {} instance(s), {} disk(s) — excluded: {} tf-managed, \
             {} other-run tf-shaped, {} other-live-run, {} no match; deletion requires --apply",
            counts.instances_swept,
            counts.disks_swept,
            counts.tf_managed,
            counts.other_run_tf,
            counts.other_run_live,
            counts.no_match
        ));
    }
    lines
}

/// The footer's tallies over a report's entries.
#[derive(Debug, Clone, Copy, Default)]
struct SweepCounts {
    instances_swept: usize,
    disks_swept: usize,
    instances_deleted: usize,
    disks_deleted: usize,
    already_gone: usize,
    tf_managed: usize,
    other_run_tf: usize,
    other_run_live: usize,
    no_match: usize,
}

impl SweepCounts {
    fn observe(&mut self, entry: &SweepEntry) {
        let instance = entry.resource.kind == ResourceKind::Instance;
        match &entry.decision {
            SweepDecision::Sweep => {
                if instance {
                    self.instances_swept += 1;
                } else {
                    self.disks_swept += 1;
                }
                match entry.outcome {
                    SweepOutcome::Deleted => {
                        if instance {
                            self.instances_deleted += 1;
                        } else {
                            self.disks_deleted += 1;
                        }
                    }
                    SweepOutcome::AlreadyGone => self.already_gone += 1,
                    _ => {}
                }
            }
            SweepDecision::TfManaged => self.tf_managed += 1,
            SweepDecision::OtherRunTf(_) => self.other_run_tf += 1,
            SweepDecision::OtherRunLive(_) => self.other_run_live += 1,
            SweepDecision::NoMatch => self.no_match += 1,
        }
    }
}

// --- argument parsing ---

/// Parsed arguments for `lrd reap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapArgs {
    /// The run id whose `lrd-<run-id>-t-` subject namespace is swept.
    pub run_id: String,
    /// `--project` override; `None` resolves per-run (the run's
    /// tfvars) with the CLI default fallback.
    pub project: Option<String>,
    /// `--apply`: actually delete. Default false — dry run.
    pub apply: bool,
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReapParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// `--project` was given more than once.
    DuplicateProject,
    /// A positional run id is required but was not given.
    RunIdRequired,
    /// The run id is not a safe name component.
    InvalidRunId(String),
    /// The run id exceeds [`resolve::MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
    /// An extra positional argument was given.
    UnexpectedArgument(String),
}

impl std::fmt::Display for ReapParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::DuplicateProject => write!(f, "--project was given more than once"),
            Self::RunIdRequired => write!(f, "a run id is required (see `lrd list`)"),
            Self::InvalidRunId(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "invalid run id {id:?}: must be 1-{} characters of lowercase \
                 letters, digits, or interior hyphens (an RFC1035-style label)",
                resolve::MAX_RUN_ID_LEN
            ),
            Self::RunIdTooLong(id) => write!(
                f,
                "run id {id:?} is {} characters but the maximum is {}",
                id.len(),
                resolve::MAX_RUN_ID_LEN
            ),
            Self::UnexpectedArgument(arg) => {
                write!(
                    f,
                    "unexpected argument {arg:?}: exactly one run id is taken"
                )
            }
        }
    }
}

/// Parse the argument list following `reap`: one positional run id,
/// the optional `--project P` (single-valued), and the `--apply`
/// flag, in any order.
///
/// # Errors
///
/// [`ReapParseError::HelpRequested`] asks the caller to print usage;
/// other variants are user input errors.
pub fn parse_args(args: &[String]) -> Result<ReapArgs, ReapParseError> {
    let mut run_id: Option<String> = None;
    let mut project: Option<String> = None;
    let mut apply = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(ReapParseError::HelpRequested),
            "--apply" => apply = true,
            "--project" => {
                let Some(v) = it.next() else {
                    return Err(ReapParseError::MissingValue("--project"));
                };
                if v.starts_with('-') {
                    return Err(ReapParseError::UnknownArgument(v.clone()));
                }
                if project.is_some() {
                    return Err(ReapParseError::DuplicateProject);
                }
                project = Some(v.clone());
            }
            other if other.starts_with('-') => {
                return Err(ReapParseError::UnknownArgument(other.to_string()));
            }
            other => {
                if run_id.is_some() {
                    return Err(ReapParseError::UnexpectedArgument(other.to_string()));
                }
                if other.len() > resolve::MAX_RUN_ID_LEN {
                    return Err(ReapParseError::RunIdTooLong(other.to_string()));
                }
                if !resolve::is_valid_run_id(other) {
                    return Err(ReapParseError::InvalidRunId(other.to_string()));
                }
                run_id = Some(other.to_string());
            }
        }
    }
    Ok(ReapArgs {
        run_id: run_id.ok_or(ReapParseError::RunIdRequired)?,
        project,
        apply,
    })
}

/// The project the sweep targets: an explicit `--project` wins, then
/// the run's own tfvars (the run's record of where it deployed —
/// what `attach`/`outputs`/`destroy` route by), then the CLI default
/// (the only project the backend supports today). A missing tfvars
/// is normal for a synthetic/diagnostic run id, so it falls through
/// rather than refusing.
#[must_use]
pub fn resolve_project(flag: Option<&str>, tfvars_project: Option<&str>) -> String {
    flag.or(tfvars_project)
        .unwrap_or(cli::DEFAULT_PROJECT)
        .to_string()
}

/// The run's project from its tfvars, when a readable one exists.
/// `None` (with a warning) for debris: a tfvars that exists but does
/// not parse names a problem worth surfacing, but the sweep's
/// default-project fallback is safe — the prefix carries the run id,
/// so the worst case is scanning the wrong project and finding
/// nothing.
fn tfvars_project(run_id: &str) -> Option<String> {
    let scratch = run::run_scratch_dir(run_id);
    let tfvars = scratch.join(run::run_tfvars_filename(run_id));
    let text = match std::fs::read_to_string(&tfvars) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!(
                "lrd reap: warning: cannot read {} ({e}) — falling back to the default project",
                tfvars.display()
            );
            return None;
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!(
                "lrd reap: warning: {} is not valid JSON ({e}) — falling back to the default project",
                tfvars.display()
            );
            return None;
        }
    };
    crate::worker::project_zone_from_tfvars(&parsed).map(|(project, _zone)| project)
}

/// Validate `run_id` for the sweep (defense in depth: parsing already
/// did) and refuse the legacy stack's reserved id, exactly like
/// `lrd destroy` — `lrd reap ssh-poc` would sweep the legacy
/// environment's names under a second teardown authority.
fn checked_run_id(run_id: &str) -> Result<String, ReapError> {
    if run_id.len() > resolve::MAX_RUN_ID_LEN {
        return Err(ReapError::new(
            "run id",
            format!(
                "run id {run_id:?} is longer than {}",
                resolve::MAX_RUN_ID_LEN
            ),
        ));
    }
    if !resolve::is_valid_run_id(run_id) {
        return Err(ReapError::new(
            "run id",
            format!("invalid run id {run_id:?}"),
        ));
    }
    if let Some(message) = run::run_id_reservation_refusal(run_id) {
        return Err(ReapError::new("run id", message));
    }
    Ok(run_id.to_string())
}

/// Run the `reap` subcommand: resolve the project, drive the sweep
/// over the real gcloud adapter with the GitLab live-run scan when a
/// token resolves, print the report, and exit nonzero when anything
/// failed (the failure list is printed to stderr, where errors
/// belong).
///
/// # Errors
///
/// A [`ReapError`] for an invalid or reserved run id (before any
/// cloud call). Sweep failures and a refused apply are reported
/// through the exit code, not this error — the sweep must complete
/// every resource it can.
pub fn run_reap(args: &ReapArgs) -> Result<ExitCode, ReapError> {
    let run_id = checked_run_id(&args.run_id)?;
    let project = resolve_project(args.project.as_deref(), tfvars_project(&run_id).as_deref());
    let path = std::env::var("PATH").unwrap_or_default();
    let mut gce = GcloudCompute::new(&project, &path);
    // The remote live-run scan, attempted only when a GitLab token
    // resolves — `GITLAB_COM_TOKEN` (which the CI teardown
    // conditionally exports from its posting token for exactly
    // this) or glab's gitlab.com config on operator machines. No
    // token is unavailability, not an error: the gcloud-derived
    // live set still classifies.
    let mut live_scan: Option<Box<dyn LiveRunScan>> = match GitLabLiveRuns::from_env() {
        Ok(scan) => Some(Box::new(scan)),
        Err(e) => {
            eprintln!(
                "lrd reap: note: {e} — no remote live-run scan; the gcloud-derived \
                 set classifies alone"
            );
            None
        }
    };
    let report = run_sweep(&mut gce, &mut live_scan, &run_id, args.apply);
    for line in format_report_lines(&run_id, &project, args.apply, &report) {
        println!("{line}");
    }
    for failure in &report.failures {
        eprintln!("lrd reap: FAILED: {failure}");
    }
    if report.is_success() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}
