//! Integration tests for the `reconcile` subcommand (work item #20,
//! the lifecycle-binding design's build-list item 3): the pass
//! driver's contract rows over a fake [`lrd::reap::GceCompute`], a
//! fake [`lrd::registry::RegistryStore`], and a fake
//! [`lrd::reconcile::Forge`] — every classification verdict driving
//! a real delete-or-keep decision, the instances-before-disks and
//! dev-VM-first ordering, the just-swept run's release finished in
//! the same pass, the failed destroy keeping the lease while the
//! swept stragglers still go, the drift note fired only on set
//! change, the fast-path-versus-forge-blind pacing contrast, the
//! per-resource failure isolation and exit discipline, and the
//! fail-closed listing/registry rules. The pure halves (argument
//! parsing, pass ids, note bodies, report rendering) are pinned
//! directly; the real subprocess/HTTP adapters are the proving
//! run's business (build item 5), never faked here.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use lrd::reap::{GceCompute, ListedResource, Listing, ReapError, ResourceKind, SweepOutcome};
use lrd::reconcile::{
    self, DriftNoteStatus, Forge, ForgeError, PassReport, ReclaimResult, ReconcileParseError,
    SweptRun, default_pass_id, format_drift_note_body, format_report_lines, format_run_note_body,
    parse_args, parse_drift_issue, pass_timestamp, run_pass, set_changes,
};
use lrd::registry::{
    self, CreateOutcome, DeleteOutcome, IssuePointer, LeaseRecord, RecordState, RegistryError,
    RegistryStore, StoredObject, TeardownOutcome, TerminalRecord, Verdict,
};

// --- the shared fixtures (the registry suite's clock and ids) ---

const CREATED: &str = "2026-12-05T09:00:00Z";
const EXPIRES: &str = "2026-12-05T21:00:00Z";
/// 2026-12-05T10:00:00Z — mid-lease, everything unexpired.
const NOW: i64 = 1_796_464_800;
const GEN_A: &str = "0f3a1b2c3d4e5f60-0000abcd";
const GEN_B: &str = "1111222233334444-0000beef";
const PIPELINE: u64 = 3_146_150_194;

const PASS_ID: &str = "reconcile-test";

fn drift_issue() -> IssuePointer {
    IssuePointer {
        project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
        iid: 7,
    }
}

fn lease_for(
    run_id: &str,
    generation: &str,
    expires_at: &str,
    pipeline_id: Option<u64>,
) -> LeaseRecord {
    LeaseRecord {
        run_id: run_id.to_string(),
        generation: generation.to_string(),
        state: RecordState::Live,
        created: CREATED.to_string(),
        expires_at: expires_at.to_string(),
        pipeline_id,
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: format!("lrd-{run_id}-vm"),
        prefix: format!("lrd-{run_id}-"),
        issue: Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        }),
    }
}

fn terminal_for(run_id: &str, generation: &str) -> TerminalRecord {
    TerminalRecord {
        run_id: run_id.to_string(),
        generation: generation.to_string(),
        state: RecordState::Terminal,
        teardown_outcome: TeardownOutcome::Destroyed,
        created: CREATED.to_string(),
        finished: "2026-12-05T10:12:00Z".to_string(),
        swept_by: None,
    }
}

fn instance(name: &str) -> ListedResource {
    ListedResource {
        kind: ResourceKind::Instance,
        name: name.to_string(),
        zone: "us-east1-b".to_string(),
        creation_timestamp: Some("2026-12-01T10:00:00.000-08:00".to_string()),
    }
}

fn disk(name: &str) -> ListedResource {
    ListedResource {
        kind: ResourceKind::Disk,
        name: name.to_string(),
        zone: "us-east1-b".to_string(),
        creation_timestamp: None,
    }
}

// --- the fakes ---

/// A shared operation log: the GCE and forge fakes both append, so
/// tests can pin ORDER across surfaces (the note-after-destroy
/// contract).
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<String>>>);

impl Log {
    fn push(&self, entry: String) {
        self.0.borrow_mut().push(entry);
    }

    fn entries(&self) -> Vec<String> {
        self.0.borrow().clone()
    }
}

/// The fake forge's posted notes, as a shared handle (the forge
/// itself moves into the driver's `Option<Box<dyn Forge>>`).
#[derive(Clone, Default)]
struct Notes(Rc<RefCell<Vec<(String, u64, String)>>>);

impl Notes {
    fn bodies(&self) -> Vec<String> {
        self.0
            .borrow()
            .iter()
            .map(|(_, _, body)| body.clone())
            .collect()
    }

    fn len(&self) -> usize {
        self.0.borrow().len()
    }
}

/// A fake GCE surface (the reap suite's shape): canned listings
/// that mutate on delete, recorded deletes, injectable failures,
/// and the shared log.
struct FakeGce {
    live: Vec<ListedResource>,
    deletes: Vec<(ResourceKind, String)>,
    fail_delete: Vec<(String, String)>,
    vanish_on_delete: Vec<(String, String)>,
    fail_listing: Vec<ResourceKind>,
    log: Log,
}

fn key(resource: &ListedResource) -> (String, String) {
    (resource.name.clone(), resource.zone.clone())
}

impl FakeGce {
    fn with(log: &Log, live: Vec<ListedResource>) -> Self {
        Self {
            live,
            deletes: Vec::new(),
            fail_delete: Vec::new(),
            vanish_on_delete: Vec::new(),
            fail_listing: Vec::new(),
            log: log.clone(),
        }
    }

    fn deleted_names(&self, kind: ResourceKind) -> Vec<String> {
        self.deletes
            .iter()
            .filter(|(k, _)| *k == kind)
            .map(|(_, name)| name.clone())
            .collect()
    }
}

impl GceCompute for FakeGce {
    fn list(&mut self, kind: ResourceKind) -> Result<Listing, ReapError> {
        if self.fail_listing.contains(&kind) {
            return Err(ReapError::new("list", "simulated listing failure"));
        }
        Ok(Listing {
            resources: self
                .live
                .iter()
                .filter(|r| r.kind == kind)
                .cloned()
                .collect(),
            malformed_skipped: 0,
        })
    }

    fn delete(&mut self, resource: &ListedResource) -> Result<(), ReapError> {
        self.deletes.push((resource.kind, resource.name.clone()));
        self.log.push(format!(
            "gce delete {} {}",
            resource.kind.as_str(),
            resource.name
        ));
        if self.vanish_on_delete.contains(&key(resource)) {
            self.live.retain(|r| key(r) != key(resource));
            return Err(ReapError::new("delete", "simulated concurrent deletion"));
        }
        if self.fail_delete.contains(&key(resource)) {
            return Err(ReapError::new("delete", "simulated real failure"));
        }
        self.live.retain(|r| key(r) != key(resource));
        Ok(())
    }
}

/// A fake registry store (the registry suite's shape): GCS fence
/// semantics, an operation log, and one hook — a body swap on get,
/// simulating a replacement lease appearing between the pass's read
/// and its reclaim.
#[derive(Default)]
struct FakeStore {
    objects: BTreeMap<String, StoredObject>,
    next_generation: u64,
    ops: Vec<String>,
    fail_list: bool,
    swap_on_get: Vec<(String, String)>,
}

impl FakeStore {
    fn new() -> Self {
        Self {
            next_generation: 1,
            ..Self::default()
        }
    }

    fn put(&mut self, key: &str, body: &str) {
        let generation = self.next_generation;
        self.next_generation += 1;
        self.objects.insert(
            key.to_string(),
            StoredObject {
                body: body.to_string(),
                generation,
            },
        );
    }

    fn contains(&self, key: &str) -> bool {
        self.objects.contains_key(key)
    }

    fn body(&self, key: &str) -> Option<&str> {
        self.objects.get(key).map(|object| object.body.as_str())
    }

    fn op_positions_starting_with(&self, prefix: &str) -> Vec<usize> {
        self.ops
            .iter()
            .enumerate()
            .filter(|(_, op)| op.starts_with(prefix))
            .map(|(idx, _)| idx)
            .collect()
    }
}

impl RegistryStore for FakeStore {
    fn create_if_absent(&mut self, key: &str, body: &str) -> Result<CreateOutcome, RegistryError> {
        self.ops.push(format!("create {key}"));
        if self.objects.contains_key(key) {
            Ok(CreateOutcome::AlreadyExists)
        } else {
            self.put(key, body);
            Ok(CreateOutcome::Created)
        }
    }

    fn get(&mut self, key: &str) -> Result<Option<String>, RegistryError> {
        self.ops.push(format!("get {key}"));
        if let Some((match_key, body)) = self.swap_on_get.iter().find(|(k, _)| k == key).cloned() {
            let generation = self.next_generation;
            self.next_generation += 1;
            self.objects
                .insert(match_key, StoredObject { body, generation });
        }
        Ok(self.body(key).map(str::to_string))
    }

    fn get_with_generation(&mut self, key: &str) -> Result<Option<StoredObject>, RegistryError> {
        self.ops.push(format!("get+gen {key}"));
        Ok(self.objects.get(key).cloned())
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<String>, RegistryError> {
        self.ops.push(format!("list {prefix}"));
        if self.fail_list {
            return Err(RegistryError::new("list", "simulated registry outage"));
        }
        Ok(self
            .objects
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn delete_if_generation(
        &mut self,
        key: &str,
        if_generation_match: u64,
    ) -> Result<DeleteOutcome, RegistryError> {
        self.ops
            .push(format!("delete {key} @{if_generation_match}"));
        match self.objects.get(key) {
            Some(object) if object.generation == if_generation_match => {
                self.objects.remove(key);
                Ok(DeleteOutcome::Deleted)
            }
            _ => Ok(DeleteOutcome::Fenced),
        }
    }
}

/// A fake forge: canned pipeline statuses (or injected failures)
/// and recorded notes, on the shared log.
struct FakeForge {
    statuses: BTreeMap<u64, String>,
    fail_pipelines: Vec<u64>,
    fail_all_notes: bool,
    notes: Notes,
    log: Log,
}

impl FakeForge {
    fn new(log: &Log) -> Self {
        Self {
            statuses: BTreeMap::new(),
            fail_pipelines: Vec::new(),
            fail_all_notes: false,
            notes: Notes::default(),
            log: log.clone(),
        }
    }

    fn with_status(mut self, pipeline_id: u64, status: &str) -> Self {
        self.statuses.insert(pipeline_id, status.to_string());
        self
    }

    fn failing(mut self, pipeline_id: u64) -> Self {
        self.fail_pipelines.push(pipeline_id);
        self
    }
}

impl Forge for FakeForge {
    fn pipeline_status(&mut self, pipeline_id: u64) -> Result<String, ForgeError> {
        self.log.push(format!("forge get pipeline {pipeline_id}"));
        if self.fail_pipelines.contains(&pipeline_id) {
            return Err(ForgeError::new("pipeline status", "simulated forge outage"));
        }
        self.statuses
            .get(&pipeline_id)
            .cloned()
            .ok_or_else(|| ForgeError::new("pipeline status", "not configured in the fake"))
    }

    fn post_note(&mut self, issue: &IssuePointer, body: &str) -> Result<(), ForgeError> {
        self.log
            .push(format!("forge note {}#{}", issue.project, issue.iid));
        if self.fail_all_notes {
            return Err(ForgeError::new("note", "simulated note failure"));
        }
        self.notes
            .0
            .borrow_mut()
            .push((issue.project.clone(), issue.iid, body.to_string()));
        Ok(())
    }
}

/// Seed a store with one run's registry entry: the lease (written
/// through the real `acquire`, so the fence semantics hold) and/or
/// terminal records.
fn seed_run(
    store: &mut FakeStore,
    run_id: &str,
    lease: Option<LeaseRecord>,
    records: &[TerminalRecord],
) {
    if let Some(lease) = lease {
        registry::acquire(store, &lease).expect("the fixture lease acquires");
    }
    for record in records {
        store.put(
            &registry::record_key(run_id, &record.generation),
            &serde_json::to_string(record).unwrap(),
        );
    }
}

/// A drift-issue-configured pass driver wrapper for the focused
/// rows.
fn pass(
    gce: &mut FakeGce,
    store: &mut FakeStore,
    forge: &mut Option<Box<dyn Forge>>,
    apply: bool,
) -> PassReport {
    run_pass(gce, store, forge, NOW, PASS_ID, Some(&drift_issue()), apply)
}

fn no_forge() -> Option<Box<dyn Forge>> {
    None
}

// --- argument parsing and the pure helpers ---

fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn parse_args_takes_the_flags_in_any_order() {
    let parsed = parse_args(&owned(&["--apply"])).unwrap();
    assert!(parsed.apply && !parsed.dry_run);
    assert_eq!(parsed.project, None);
    assert_eq!(parsed.bucket, None);
    // --dry-run is the explicit no-op; alone it equals the default.
    let parsed = parse_args(&owned(&["--dry-run", "--project", "p"])).unwrap();
    assert!(!parsed.apply && parsed.dry_run);
    assert_eq!(parsed.project.as_deref(), Some("p"));
    let parsed = parse_args(&owned(&[
        "--bucket",
        "other-bucket",
        "--pass-id",
        "ci-42",
        "--drift-issue",
        "group/proj#12",
    ]))
    .unwrap();
    assert_eq!(parsed.bucket.as_deref(), Some("other-bucket"));
    assert_eq!(parsed.pass_id.as_deref(), Some("ci-42"));
    assert_eq!(
        parsed.drift_issue,
        Some(IssuePointer {
            project: "group/proj".to_string(),
            iid: 12,
        })
    );
    // No arguments at all: the dry-run default.
    let parsed = parse_args(&[]).unwrap();
    assert!(!parsed.apply && !parsed.dry_run);
}

#[test]
fn parse_args_refuses_bad_input() {
    assert_eq!(
        parse_args(&owned(&["-h"])).unwrap_err(),
        ReconcileParseError::HelpRequested
    );
    assert_eq!(
        parse_args(&owned(&["--apply", "--dry-run"])).unwrap_err(),
        ReconcileParseError::BothModes
    );
    assert_eq!(
        parse_args(&owned(&["--bogus"])).unwrap_err(),
        ReconcileParseError::UnknownArgument("--bogus".to_string())
    );
    // A positional run id is the reap-shaped habit to refuse
    // loudly: the pass is project-wide.
    let err = parse_args(&owned(&["some-run"])).unwrap_err();
    assert!(err.to_string().contains("project-wide"), "{err}");
    assert_eq!(
        parse_args(&owned(&["--project"])).unwrap_err(),
        ReconcileParseError::MissingValue("--project")
    );
    assert_eq!(
        parse_args(&owned(&["--project", "p", "--project", "q"])).unwrap_err(),
        ReconcileParseError::Duplicate("--project")
    );
    // A flag-shaped value reads as a misspelled flag.
    assert_eq!(
        parse_args(&owned(&["--bucket", "--apply"])).unwrap_err(),
        ReconcileParseError::UnknownArgument("--apply".to_string())
    );
    for bad in ["nohash", "group/proj#", "#7", "group/proj#x", "a#b#c"] {
        assert_eq!(
            parse_args(&owned(&["--drift-issue", bad])).unwrap_err(),
            ReconcileParseError::InvalidDriftIssue(bad.to_string()),
            "{bad}"
        );
    }
}

#[test]
fn drift_issue_parsing_takes_full_project_paths() {
    assert_eq!(
        parse_drift_issue("REPLACE_ME_GROUP/forge-agent-infra#20"),
        Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        })
    );
    assert_eq!(parse_drift_issue("flat#1").unwrap().iid, 1);
    for bad in ["", "#", "a#", "#1", "a#b", "a#1#2"] {
        assert!(parse_drift_issue(bad).is_none(), "{bad}");
    }
}

#[test]
fn pass_ids_and_timestamps_derive_from_the_clock() {
    assert_eq!(pass_timestamp(NOW), "2026-12-05T10:00:00Z");
    assert_eq!(default_pass_id(NOW), "reconcile-20261205T100000Z");
}

#[test]
fn bucket_resolution_shares_the_wiring_s_variable() {
    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };
    // An explicit flag wins over everything.
    assert_eq!(
        reconcile::resolve_bucket(
            Some("flag-bucket"),
            &env(&[("LRD_REGISTRY_BUCKET", "env-bucket")])
        ),
        Ok("flag-bucket".to_string())
    );
    // The wiring's variable names the bucket for the reader too —
    // unset means the infra module's default.
    assert_eq!(
        reconcile::resolve_bucket(None, &env(&[("LRD_REGISTRY_BUCKET", "env-bucket")])),
        Ok("env-bucket".to_string())
    );
    assert_eq!(
        reconcile::resolve_bucket(None, &env(&[])),
        Ok("lrd-run-registry".to_string())
    );
    assert_eq!(
        reconcile::resolve_bucket(None, &env(&[("LRD_REGISTRY_BUCKET", "  ")])),
        Ok("lrd-run-registry".to_string())
    );
    // An invalid value is the wiring's loud error, reused.
    let err = reconcile::resolve_bucket(None, &env(&[("LRD_REGISTRY_BUCKET", "BAD BUCKET")]))
        .unwrap_err();
    assert!(err.contains("LRD_REGISTRY_BUCKET"), "{err}");
    assert!(err.contains("not a valid GCS bucket name"), "{err}");
}

#[test]
fn set_changes_reports_added_and_removed() {
    let (added, removed) = set_changes(&owned(&["a", "b"]), Some(&owned(&["b", "c"])));
    assert_eq!(added, vec!["a".to_string()]);
    assert_eq!(removed, vec!["c".to_string()]);
    // No last-reported set: everything is added.
    let (added, removed) = set_changes(&owned(&["a"]), None);
    assert_eq!(added, vec!["a".to_string()]);
    assert!(removed.is_empty(), "empty");
    // Unchanged: nothing either way.
    let (added, removed) = set_changes(&owned(&["a"]), Some(&owned(&["a"])));
    assert!(added.is_empty() && removed.is_empty(), "empty");
}

#[test]
fn the_run_note_body_names_the_pass_the_reason_and_the_reclaim() {
    let body = format_run_note_body(
        "reconcile-x",
        "cancel-1",
        &SweptRun {
            instances: 3,
            disks: 2,
            reason: Some(lrd::registry::DeleteReason::FastPath),
            reclaimed: true,
        },
    );
    assert!(body.contains("reconcile-x"), "{body}");
    assert!(body.contains("cancel-1"), "{body}");
    assert!(body.contains("fast path"), "{body}");
    assert!(body.contains("3 instance(s) and 2 disk(s)"), "{body}");
    assert!(body.contains("orphaned-swept"), "{body}");
    // Without a reclaim the sentence is absent.
    let body = format_run_note_body(
        "reconcile-x",
        "gone-1",
        &SweptRun {
            instances: 1,
            disks: 0,
            reason: Some(lrd::registry::DeleteReason::TerminalRecord),
            reclaimed: false,
        },
    );
    assert!(!body.contains("orphaned-swept"), "{body}");
    assert!(body.contains("stragglers"), "{body}");
}

#[test]
fn the_drift_note_body_lists_the_set_and_the_changes() {
    let body = format_drift_note_body(
        &["runner".to_string(), "unreg".to_string()],
        Some(&["runner".to_string()]),
        &["runner".to_string()],
        &[
            (
                "runner".to_string(),
                ResourceKind::Instance,
                "lrd-runner-vm".to_string(),
            ),
            (
                "unreg".to_string(),
                ResourceKind::Disk,
                "lrd-unreg-probe".to_string(),
            ),
        ],
    );
    assert!(body.contains("set changed"), "{body}");
    assert!(
        body.contains("- runner [live tf-shaped instances"),
        "{body}"
    );
    assert!(body.contains("instance lrd-runner-vm"), "{body}");
    assert!(body.contains("disk lrd-unreg-probe"), "{body}");
    assert!(
        body.contains("Added since the last report: unreg"),
        "{body}"
    );
    assert!(
        body.contains("Removed since the last report: (none)"),
        "{body}"
    );
    assert!(body.contains("never auto-deleted"), "{body}");
}

// --- the pass driver ---

/// The registry for the full-table rows: one run per
/// classification shape.
fn table_registry(store: &mut FakeStore) {
    // Fast-path dead: unexpired lease, a pipeline the forge reports
    // terminal, no record of the generation.
    seed_run(
        store,
        "cancel-1",
        Some(lease_for("cancel-1", GEN_A, EXPIRES, Some(PIPELINE))),
        &[],
    );
    // Expired: the wall-clock bound alone.
    seed_run(
        store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    // Terminal record, no lease: the stragglers row.
    seed_run(store, "gone-1", None, &[terminal_for("gone-1", GEN_A)]);
    // Interrupted release: the lease is shadowed by a record of its
    // own generation.
    seed_run(
        store,
        "inter-1",
        Some(lease_for("inter-1", GEN_A, EXPIRES, None)),
        &[terminal_for("inter-1", GEN_A)],
    );
    // Live: unexpired, no pipeline behind it.
    seed_run(
        store,
        "live-1",
        Some(lease_for("live-1", GEN_A, EXPIRES, None)),
        &[],
    );
}

/// The project for the full-table rows: every classification
/// shape's resources plus the keep rows' neighbors.
fn table_project() -> Vec<ListedResource> {
    vec![
        instance("lrd-cancel-1-vm"),
        instance("lrd-cancel-1-target-1"),
        instance("lrd-cancel-1-appliance"),
        instance("lrd-cancel-1-t-subj-7"),
        disk("lrd-cancel-1-vm"),
        disk("lrd-cancel-1-t-disk-2"),
        instance("lrd-old-1-vm"),
        disk("lrd-old-1-stray"),
        instance("lrd-gone-1-t-subj-9"),
        instance("lrd-inter-1-vm"),
        instance("lrd-live-1-vm"),
        instance("lrd-live-1-t-subj-3"),
        instance("lrd-runner-vm"),
        disk("lrd-unreg-probe"),
        instance("lrd-ssh-poc-vm"),
        instance("some-foreign-vm"),
    ]
}

#[test]
fn every_verdict_drives_its_delete_or_keep_decision() {
    let log = Log::default();
    let mut gce = FakeGce::with(&log, table_project());
    let mut store = FakeStore::new();
    table_registry(&mut store);
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(
        FakeForge::new(&log).with_status(PIPELINE, "canceled"),
    ));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);

    // The four dead runs' resources are deleted — the fast path
    // (trio + subject + stray disk; the same-named boot disk
    // vanishes with its instance, GCE's auto-delete, which the
    // fake models by (name, zone) keying), the expired run, the
    // terminal-record straggler, and the interrupted release.
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec![
            "lrd-cancel-1-vm",
            "lrd-cancel-1-target-1",
            "lrd-cancel-1-appliance",
            "lrd-cancel-1-t-subj-7",
            "lrd-old-1-vm",
            "lrd-gone-1-t-subj-9",
            "lrd-inter-1-vm",
        ]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec!["lrd-cancel-1-t-disk-2", "lrd-old-1-stray"]
    );
    // Everything else is untouched — the keep rows: the live run's
    // environment, the never-registered drift, the reserved legacy
    // id, the unparsable foreign name.
    for name in [
        "lrd-live-1-vm",
        "lrd-live-1-t-subj-3",
        "lrd-runner-vm",
        "lrd-unreg-probe",
        "lrd-ssh-poc-vm",
        "some-foreign-vm",
    ] {
        assert!(
            !gce.deletes.iter().any(|(_, n)| n == name),
            "{name} must be kept: {:?}",
            gce.deletes
        );
    }

    // The verdicts are reported per resource with their reasons.
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.classified.resource.name == name)
            .unwrap_or_else(|| panic!("no entry for {name}"))
    };
    assert_eq!(
        by_name("lrd-cancel-1-vm").classified.verdict,
        Verdict::Delete(lrd::registry::DeleteReason::FastPath)
    );
    assert_eq!(
        by_name("lrd-old-1-vm").classified.verdict,
        Verdict::Delete(lrd::registry::DeleteReason::ExpiredLease)
    );
    assert_eq!(
        by_name("lrd-gone-1-t-subj-9").classified.verdict,
        Verdict::Delete(lrd::registry::DeleteReason::TerminalRecord)
    );
    assert_eq!(
        by_name("lrd-inter-1-vm").classified.verdict,
        Verdict::Delete(lrd::registry::DeleteReason::InterruptedRelease)
    );
    assert_eq!(
        by_name("lrd-live-1-vm").classified.verdict,
        Verdict::Keep(lrd::registry::KeepReason::LiveLease)
    );
    assert_eq!(
        by_name("lrd-runner-vm").classified.verdict,
        Verdict::Keep(lrd::registry::KeepReason::NeverRegistered)
    );
    assert_eq!(
        by_name("lrd-ssh-poc-vm").classified.verdict,
        Verdict::Keep(lrd::registry::KeepReason::Reserved)
    );
    assert_eq!(
        by_name("some-foreign-vm").classified.verdict,
        Verdict::Keep(lrd::registry::KeepReason::Unparsable)
    );
    assert_eq!(by_name("lrd-cancel-1-vm").outcome, SweepOutcome::Deleted);
    assert_eq!(by_name("lrd-live-1-vm").outcome, SweepOutcome::Untouched);
}

#[test]
fn instances_delete_before_disks_and_the_dev_vm_goes_first() {
    let log = Log::default();
    let mut gce = FakeGce::with(&log, table_project());
    let mut store = FakeStore::new();
    table_registry(&mut store);
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(
        FakeForge::new(&log).with_status(PIPELINE, "canceled"),
    ));
    let _ = pass(&mut gce, &mut store, &mut forge, true);

    // Instances strictly before disks (attached disks cannot be
    // deleted first; the auto-delete boot disks then vanish with
    // their instances).
    let first_disk = gce
        .deletes
        .iter()
        .position(|(kind, _)| *kind == ResourceKind::Disk)
        .unwrap();
    assert!(
        gce.deletes[..first_disk]
            .iter()
            .all(|(kind, _)| *kind == ResourceKind::Instance),
        "instance deletions must precede disk deletions: {:?}",
        gce.deletes
    );
    // Within the fast-path run's instance phase, THE DEV VM GOES
    // FIRST — it is the credential holder; deleting it is what
    // stops a straggler agent process from creating more subjects
    // mid-sweep.
    let dev_vm = gce
        .deletes
        .iter()
        .position(|(kind, name)| *kind == ResourceKind::Instance && name == "lrd-cancel-1-vm")
        .unwrap();
    for name in [
        "lrd-cancel-1-target-1",
        "lrd-cancel-1-appliance",
        "lrd-cancel-1-t-subj-7",
    ] {
        let other = gce.deletes.iter().position(|(_, n)| n == name).unwrap();
        assert!(
            dev_vm < other,
            "the dev VM must precede {name}: {:?}",
            gce.deletes
        );
    }
    // And the dev VM is the very first deletion of the pass.
    assert_eq!(gce.deletes[0].1, "lrd-cancel-1-vm");
}

#[test]
fn the_just_swept_run_s_release_finishes_in_the_same_pass() {
    // The design's step 6: a run whose resources this pass just
    // deleted gets its release finished IN THE SAME PASS — the
    // record-first order, the pass-read generation, the
    // orphaned-swept outcome naming this pass.
    let log = Log::default();
    let mut gce = FakeGce::with(
        &log,
        vec![
            instance("lrd-old-1-vm"),
            instance("lrd-old-1-t-subj-2"),
            disk("lrd-old-1-stray"),
        ],
    );
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    let lease_generation = store
        .objects
        .get(&registry::lease_key("old-1"))
        .unwrap()
        .generation;
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);

    // The lease is gone and the terminal record exists.
    assert!(!store.contains(&registry::lease_key("old-1")));
    let record: TerminalRecord =
        serde_json::from_str(store.body(&registry::record_key("old-1", GEN_A)).unwrap()).unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::OrphanedSwept);
    assert_eq!(record.swept_by.as_deref(), Some(PASS_ID));
    // The record was written FIRST, then the lease deleted under
    // the PASS-READ generation.
    let record_ops = store
        .op_positions_starting_with(&format!("create {}", registry::record_key("old-1", GEN_A)));
    let delete_ops = store.op_positions_starting_with("delete runs/old-1/lease");
    assert_eq!(delete_ops.len(), 1, "{:?}", store.ops);
    assert!(record_ops[0] < delete_ops[0], "{:?}", store.ops);
    assert!(
        store
            .ops
            .contains(&format!("delete runs/old-1/lease @{lease_generation}")),
        "{:?}",
        store.ops
    );
    // The reclaim entry says so, and the same-id re-dispatch
    // acquires cleanly (no 412 — the id is free).
    assert_eq!(report.reclaims[0].result, ReclaimResult::Reclaimed);
    registry::acquire(&mut store, &lease_for("old-1", GEN_B, EXPIRES, None)).unwrap();
}

#[test]
fn the_empty_lease_leg_reclaims_a_lease_over_zero_resources() {
    // A run whose pipeline died between lease-create and first
    // apply holds a lease over ZERO resources: nothing classifies,
    // so the reclaim step is the only thing that frees the id.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("some-foreign-vm")]);
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "empty-1",
        Some(lease_for("empty-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(report.reclaims.len(), 1);
    assert_eq!(report.reclaims[0].run_id, "empty-1");
    assert_eq!(report.reclaims[0].result, ReclaimResult::Reclaimed);
    assert!(!store.contains(&registry::lease_key("empty-1")));
    // The id is free again — no 412 on the re-acquire.
    registry::acquire(&mut store, &lease_for("empty-1", GEN_B, EXPIRES, None)).unwrap();
}

#[test]
fn a_failed_destroy_keeps_the_lease_while_the_swept_stragglers_still_go() {
    // The zero-remaining gate: run A's dev VM fails to delete (a
    // real failure), so A's lease stays held for the next pass —
    // while run B's stragglers still sweep and B's release still
    // finishes. Per-resource failure isolation across runs.
    let log = Log::default();
    let mut gce = FakeGce::with(
        &log,
        vec![
            instance("lrd-fail-1-vm"),
            instance("lrd-fail-1-t-subj-1"),
            instance("lrd-ok-1-vm"),
            disk("lrd-ok-1-stray"),
        ],
    );
    gce.fail_delete = vec![("lrd-fail-1-vm".to_string(), "us-east1-b".to_string())];
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "fail-1",
        Some(lease_for("fail-1", GEN_A, CREATED, None)),
        &[],
    );
    seed_run(
        &mut store,
        "ok-1",
        Some(lease_for("ok-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);

    // The failed destroy is a loud failure: the pass exits nonzero.
    assert!(!report.is_success());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("lrd-fail-1-vm") && f.contains("delete failed")),
        "{:?}",
        report.failures
    );
    // Isolation: the OTHER resources of the failing run and every
    // resource of the other run still deleted.
    assert!(
        gce.deleted_names(ResourceKind::Instance)
            .contains(&"lrd-fail-1-t-subj-1".to_string())
    );
    assert!(
        gce.deleted_names(ResourceKind::Instance)
            .contains(&"lrd-ok-1-vm".to_string())
    );
    assert!(
        gce.deleted_names(ResourceKind::Disk)
            .contains(&"lrd-ok-1-stray".to_string())
    );
    // The failing run's lease is KEPT (deferred: resources remain);
    // the other run's release finished.
    assert!(store.contains(&registry::lease_key("fail-1")));
    assert!(!store.contains(&registry::lease_key("ok-1")));
    let fail_reclaim = &report.reclaims[0];
    assert_eq!(fail_reclaim.run_id, "fail-1");
    assert!(
        matches!(&fail_reclaim.result, ReclaimResult::Deferred(reason) if reason.contains("remain")),
        "{fail_reclaim:?}"
    );
    assert_eq!(report.reclaims[1].result, ReclaimResult::Reclaimed);
}

#[test]
fn a_not_found_delete_is_tolerated_as_already_gone() {
    // The reaper's tolerance through the pass: a delete that fails
    // because the resource vanished concurrently is SUCCESS.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-old-1-vm")]);
    gce.vanish_on_delete = vec![("lrd-old-1-vm".to_string(), "us-east1-b".to_string())];
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(report.entries[0].outcome, SweepOutcome::AlreadyGone);
    // The vanished resource still counts as gone: the release
    // finishes in the same pass.
    assert_eq!(report.reclaims[0].result, ReclaimResult::Reclaimed);
}

#[test]
fn the_replacement_lease_refusal_through_the_pass() {
    // A fresh lease for a NEW generation appearing between the
    // pass's read and its reclaim fails the receipt: the reclaim
    // REFUSES loudly, nothing of the replacement's is deleted, and
    // the rest of the pass is unaffected.
    let log = Log::default();
    let mut gce = FakeGce::with(
        &log,
        vec![instance("lrd-old-1-vm"), instance("lrd-ok-1-vm")],
    );
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    seed_run(
        &mut store,
        "ok-1",
        Some(lease_for("ok-1", GEN_A, CREATED, None)),
        &[],
    );
    // The replacement dispatch: when the reclaim re-reads old-1's
    // lease body (the generation receipt), it finds generation B.
    let mut replacement = lease_for("old-1", GEN_B, EXPIRES, None);
    replacement.issue = None;
    store.swap_on_get = vec![(
        registry::lease_key("old-1"),
        serde_json::to_string(&replacement).unwrap(),
    )];
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);

    assert!(!report.is_success());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("reclaim of run old-1 refused")),
        "{:?}",
        report.failures
    );
    let old_reclaim = &report.reclaims[0];
    assert_eq!(old_reclaim.run_id, "ok-1");
    assert_eq!(old_reclaim.result, ReclaimResult::Reclaimed);
    let refused = &report.reclaims[1];
    assert_eq!(refused.run_id, "old-1");
    assert!(
        matches!(&refused.result, ReclaimResult::Refused(reason) if reason.contains("refusing to reclaim")),
        "{refused:?}"
    );
    // The refusal kept the (replacement) lease and wrote no record
    // for the reclaimed generation.
    assert!(store.contains(&registry::lease_key("old-1")));
    assert!(!store.contains(&registry::record_key("old-1", GEN_A)));
    // The other run still swept and released.
    assert!(!store.contains(&registry::lease_key("ok-1")));
}

#[test]
fn fast_path_dead_vs_forge_blind_pacing() {
    // The same unexpired lease with a terminal dispatch pipeline
    // behind it: with the forge's verdict it is swept NOW (the fast
    // path — the cancel residual); forge-blind it PACES (the TTL
    // bound decides, cleanup is never forge-dependent) and the
    // pass still succeeds.
    let resources = vec![
        instance("lrd-cancel-1-vm"),
        instance("lrd-cancel-1-t-subj-7"),
        disk("lrd-cancel-1-t-disk-2"),
    ];

    // Leg 1: the forge reports the pipeline canceled.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, resources.clone());
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "cancel-1",
        Some(lease_for("cancel-1", GEN_A, EXPIRES, Some(PIPELINE))),
        &[],
    );
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(
        FakeForge::new(&log).with_status(PIPELINE, "canceled"),
    ));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(gce.deleted_names(ResourceKind::Instance).len(), 2);
    assert_eq!(gce.deleted_names(ResourceKind::Disk).len(), 1);
    assert_eq!(report.reclaims[0].result, ReclaimResult::Reclaimed);
    // The pass made exactly one GET: the lease names one pipeline.
    assert_eq!(
        log.entries()
            .iter()
            .filter(|e| e.contains("get pipeline"))
            .count(),
        1
    );

    // Leg 2: no forge at all — the designed blind mode.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, resources);
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "cancel-1",
        Some(lease_for("cancel-1", GEN_A, EXPIRES, Some(PIPELINE))),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    // The blind pass SUCCEEDS (it is a designed mode, not an
    // error) and deletes nothing: the lease is unexpired and
    // nothing proves the pipeline dead, so the run is LIVE and not
    // even a reclaim candidate.
    assert!(
        report.is_success(),
        "{:?} {:?}",
        report.failures,
        report.warnings
    );
    assert!(gce.deletes.is_empty(), "{:?}", gce.deletes);
    assert_eq!(report.live_run_ids, vec!["cancel-1".to_string()]);
    assert!(store.contains(&registry::lease_key("cancel-1")));
    assert!(report.reclaims.is_empty(), "empty");
}

#[test]
fn a_failed_fast_path_get_is_a_warning_and_paces() {
    // The fast path is strictly an accelerator: a GET that cannot
    // complete (a forge outage) leaves the verdict Unknown — a
    // WARNING, never a pass failure — and the run waits out its
    // TTL.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-cancel-1-vm")]);
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "cancel-1",
        Some(lease_for("cancel-1", GEN_A, EXPIRES, Some(PIPELINE))),
        &[],
    );
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(FakeForge::new(&log).failing(PIPELINE)));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(
        report.is_success(),
        "{:?} {:?}",
        report.failures,
        report.warnings
    );
    assert!(gce.deletes.is_empty(), "empty");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("paces on its TTL bound")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn dry_run_mutates_nothing_and_reports_would() {
    let log = Log::default();
    let mut gce = FakeGce::with(&log, table_project());
    let mut store = FakeStore::new();
    table_registry(&mut store);
    let ops_seeded = store.ops.len();
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(
        FakeForge::new(&log).with_status(PIPELINE, "canceled"),
    ));
    let report = pass(&mut gce, &mut store, &mut forge, false);

    // NOTHING mutated: no deletes, no registry writes (the store's
    // op log has only reads past the seeding), no notes, no drift
    // write.
    assert!(gce.deletes.is_empty(), "empty");
    assert!(
        store.ops[ops_seeded..]
            .iter()
            .all(|op| op.starts_with("list") || op.starts_with("get")),
        "a dry run must not write: {:?}",
        &store.ops[ops_seeded..]
    );
    assert!(!store.contains(reconcile::DRIFT_KEY));
    // The fast-path GETs still happen (read-only; they inform the
    // would-delete report) — but no note is posted.
    assert_eq!(
        log.entries()
            .iter()
            .filter(|e| e.contains("get pipeline"))
            .count(),
        1
    );
    assert!(
        !log.entries().iter().any(|e| e.contains("forge note")),
        "{:?}",
        log.entries()
    );
    // The report says what would happen.
    assert!(report.is_success());
    let would = report
        .entries
        .iter()
        .filter(|e| e.outcome == SweepOutcome::WouldDelete)
        .count();
    assert_eq!(would, 10, "{:?}", report.entries);
    assert_eq!(report.reclaims.len(), 3);
    assert!(
        report
            .reclaims
            .iter()
            .all(|r| r.result == ReclaimResult::WouldReclaim)
    );
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::DryRun));
    // The rendered report carries the mode marker and the
    // would-delete wording.
    let lines = format_report_lines(
        "REPLACE_ME_PROJECT",
        "lrd-run-registry",
        PASS_ID,
        false,
        &report,
    );
    let joined = lines.join("\n");
    assert!(joined.contains("DRY RUN (mutation requires --apply)"));
    assert!(joined.contains("— would delete"));
    assert!(joined.contains("drift: never-registered: runner [live environment], unreg"));
    assert!(joined.contains("CHANGED — dry run: not posted, set not recorded"));
    assert!(joined.contains("would reclaim 3 release(s)"));
}

#[test]
fn the_drift_note_fires_only_on_set_change_and_only_once() {
    // Three passes over an evolving project: the first posts the
    // drift note and records the set; the second (unchanged set)
    // posts nothing and writes nothing; the third (a new
    // never-registered disk) posts again naming the addition.
    let log = Log::default();
    let notes = Notes::default();
    let mut gce = FakeGce::with(
        &log,
        vec![instance("lrd-runner-vm"), disk("lrd-unreg-probe")],
    );
    let mut store = FakeStore::new();
    let mut forge: Option<Box<dyn Forge>> = Some(forge_with_notes(&log, &notes));

    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::Posted));
    assert!(report.drift.dedup_written);
    assert_eq!(
        store.body(reconcile::DRIFT_KEY),
        Some("[\"runner\",\"unreg\"]")
    );
    assert_eq!(notes.len(), 1);
    assert!(
        notes.bodies()[0].contains("Added since the last report: runner, unreg"),
        "{}",
        notes.bodies()[0]
    );

    // Second pass: the set is unchanged — no note, no write.
    let ops_before = store.ops.len();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert!(!report.drift.changed);
    assert_eq!(report.drift.note_status, None);
    assert_eq!(notes.len(), 1, "the note must fire once, not per tick");
    assert!(
        store.ops[ops_before..]
            .iter()
            .all(|op| op.starts_with("list") || op.starts_with("get")),
        "an unchanged set must not write: {:?}",
        &store.ops[ops_before..]
    );

    // Third pass: a new drift resource — one more note, naming the
    // addition, and the set re-recorded under the precondition.
    gce.live.push(disk("lrd-unreg2-probe"));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::Posted));
    assert_eq!(notes.len(), 2);
    assert!(
        notes.bodies()[1].contains("Added since the last report: unreg2"),
        "{}",
        notes.bodies()[1]
    );
    assert_eq!(
        store.body(reconcile::DRIFT_KEY),
        Some("[\"runner\",\"unreg\",\"unreg2\"]")
    );
}

#[test]
fn the_drift_note_needs_an_issue_and_a_forge() {
    // No ops issue configured: log-only, a warning, no write.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-runner-vm")]);
    let mut store = FakeStore::new();
    let mut forge = no_forge();
    let report = run_pass(&mut gce, &mut store, &mut forge, NOW, PASS_ID, None, true);
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::NoIssue));
    assert!(
        report.warnings.iter().any(|w| w.contains("--drift-issue")),
        "{:?}",
        report.warnings
    );
    assert!(!store.contains(reconcile::DRIFT_KEY));

    // An issue but no forge token: not posted, not recorded, a
    // warning — the set waits for a pass with a token.
    let mut gce = FakeGce::with(&log, vec![instance("lrd-runner-vm")]);
    let mut store = FakeStore::new();
    let mut forge = no_forge();
    let report = run_pass(
        &mut gce,
        &mut store,
        &mut forge,
        NOW,
        PASS_ID,
        Some(&drift_issue()),
        true,
    );
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::NoForge));
    assert!(report.is_success());
    assert!(!store.contains(reconcile::DRIFT_KEY));
}

#[test]
fn a_failed_drift_note_is_a_loud_failure_that_does_not_record() {
    // The note post fails (a forge outage): a failure entry (the
    // teardown funnel's lesson — reporting losses stay visible),
    // and the set is NOT recorded so the next tick retries.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-runner-vm")]);
    let mut store = FakeStore::new();
    let mut failing = FakeForge::new(&log);
    failing.fail_all_notes = true;
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(failing));
    let report = run_pass(
        &mut gce,
        &mut store,
        &mut forge,
        NOW,
        PASS_ID,
        Some(&drift_issue()),
        true,
    );
    assert!(!report.is_success());
    assert!(matches!(
        report.drift.note_status,
        Some(DriftNoteStatus::Failed(_))
    ));
    assert!(!store.contains(reconcile::DRIFT_KEY));
}

#[test]
fn the_registry_load_failure_deletes_nothing() {
    // Fail-closed: a registry that cannot load leaves nothing to
    // classify, so nothing may be deleted — the trusted record is
    // the authority a past review asked for.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-anything-vm")]);
    let mut store = FakeStore::new();
    store.fail_list = true;
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(!report.is_success());
    assert!(
        report
            .apply_refused
            .as_ref()
            .is_some_and(|r| r.contains("nothing may be deleted"))
    );
    assert!(gce.deletes.is_empty(), "empty");
    assert!(report.entries.is_empty(), "empty");
    assert!(report.reclaims.is_empty(), "empty");
}

#[test]
fn the_instance_listing_failure_refuses_the_apply() {
    let log = Log::default();
    let mut gce = FakeGce::with(
        &log,
        vec![instance("lrd-old-1-vm"), disk("lrd-old-1-stray")],
    );
    gce.fail_listing = vec![ResourceKind::Instance];
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(!report.is_success());
    assert!(report.apply_refused.is_some());
    assert!(gce.deletes.is_empty(), "{:?}", gce.deletes);
    // The disk phase still classified its fresh listing, but every
    // DELETE verdict landed as refused, not deleted.
    let stray = report
        .entries
        .iter()
        .find(|e| e.classified.resource.name == "lrd-old-1-stray")
        .unwrap();
    assert_eq!(stray.outcome, SweepOutcome::Refused);
    // And the reclaim deferred: the pass cannot verify the run
    // holds nothing.
    assert!(matches!(
        report.reclaims[0].result,
        ReclaimResult::Deferred(_)
    ));
}

#[test]
fn the_disk_listing_failure_keeps_the_reclaims_deferred() {
    // A disk listing that fails MID-PASS (after the instance
    // deletions): the instances still swept (they were fully
    // enumerated), but the zero-remaining gate can no longer be
    // verified, so every reclaim defers.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-old-1-vm")]);
    gce.fail_listing = vec![ResourceKind::Disk];
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(!report.is_success());
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec!["lrd-old-1-vm".to_string()]
    );
    assert!(matches!(
        report.reclaims[0].result,
        ReclaimResult::Deferred(_)
    ));
    assert!(store.contains(&registry::lease_key("old-1")));
}

#[test]
fn the_notes_are_posted_after_the_destroy_and_the_reclaim() {
    // The ordering contract: the sweep note says what already
    // happened, so it lands AFTER every deletion — pinned across
    // the two fakes through the shared log — and its body reflects
    // the reclaim (which runs before the notes).
    let log = Log::default();
    let notes = Notes::default();
    let mut gce = FakeGce::with(
        &log,
        vec![
            instance("lrd-old-1-vm"),
            instance("lrd-old-1-t-subj-2"),
            disk("lrd-old-1-stray"),
        ],
    );
    let mut store = FakeStore::new();
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    let mut forge: Option<Box<dyn Forge>> = Some(forge_with_notes(&log, &notes));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);

    let entries = log.entries();
    let note_at = entries
        .iter()
        .position(|e| e.starts_with("forge note"))
        .unwrap();
    let last_delete_at = entries
        .iter()
        .rposition(|e| e.starts_with("gce delete"))
        .unwrap();
    assert!(
        note_at > last_delete_at,
        "the note must follow every deletion: {entries:?}"
    );
    // Exactly one note, on the lease's issue pointer, naming the
    // pass and the reclaim.
    assert_eq!(report.notes.len(), 1);
    let note = &report.notes[0];
    assert_eq!(note.run_id, "old-1");
    assert_eq!(note.issue.iid, 20);
    assert!(note.posted);
    let body = &notes.bodies()[0];
    assert!(body.contains(PASS_ID), "{body}");
    assert!(body.contains("orphaned-swept"), "{body}");
}

#[test]
fn a_swept_run_without_a_lease_pointer_gets_no_note() {
    // The pointer comes from the LEASE: a terminal-record run
    // (gone-1's shape) is swept but has nowhere to post.
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-gone-1-t-subj-9")]);
    let mut store = FakeStore::new();
    seed_run(&mut store, "gone-1", None, &[terminal_for("gone-1", GEN_A)]);
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(gce.deleted_names(ResourceKind::Instance).len(), 1);
    assert!(report.notes.is_empty(), "empty");
    assert!(
        !log.entries().iter().any(|e| e.starts_with("forge note")),
        "{:?}",
        log.entries()
    );
}

#[test]
fn the_report_rendering_pins_the_wording() {
    let log = Log::default();
    let mut gce = FakeGce::with(&log, table_project());
    let mut store = FakeStore::new();
    table_registry(&mut store);
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(
        FakeForge::new(&log).with_status(PIPELINE, "canceled"),
    ));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);

    let lines = format_report_lines(
        "REPLACE_ME_PROJECT",
        "lrd-run-registry",
        PASS_ID,
        true,
        &report,
    );
    let joined = lines.join("\n");
    assert!(joined.contains(
        "reconcile: pass reconcile-test over project REPLACE_ME_PROJECT, registry \
         gs://lrd-run-registry — APPLY"
    ));
    // The live set and the fast path's source line.
    assert!(
        joined
            .contains("registry live runs: live-1 (fast path: 1 pipeline-status GET(s), 0 unread)")
    );
    // Per-resource verdict wording, both directions.
    assert!(joined.contains(
        "DELETE (the dispatch pipeline is terminal with no completed release \
         (the fast path))"
    ));
    assert!(joined.contains("DELETE (the lease expired (the wall-clock bound))"));
    assert!(joined.contains("KEEP (live lease) — kept"));
    assert!(joined.contains("KEEP (never-registered drift) — kept"));
    assert!(joined.contains("KEEP (reserved id) — kept"));
    assert!(joined.contains("KEEP (unparsable name) — kept"));
    // The drift section with the cross-check mark.
    assert!(joined.contains(
        "drift: never-registered: runner [live environment], unreg — CHANGED — \
         note posted, set recorded"
    ));
    // The reclaim and note sections.
    assert!(joined.contains("reclaim: run cancel-1 ("));
    assert!(joined.contains("reclaimed (terminal record orphaned-swept; the id is free)"));
    assert!(joined.contains("note: run cancel-1 swept report posted"));
    // The footer.
    assert!(joined.contains("reconcile: deleted 7 instance(s), 2 disk(s), 0 already gone"));
    assert!(joined.contains("3 release(s) finished, 0 deferred"));
}

#[test]
fn registry_debris_and_unparseable_expiries_are_loud_failures() {
    // Debris (an unparseable registry object) and an unparseable
    // expiry are loud failures — never silently swallowed — while
    // the pass still classifies the readable runs conservatively.
    let log = Log::default();
    let mut gce = FakeGce::with(
        &log,
        vec![instance("lrd-old-1-vm"), instance("lrd-stuck-1-vm")],
    );
    let mut store = FakeStore::new();
    store.put("runs/junk/junk", "not an object shape");
    seed_run(
        &mut store,
        "old-1",
        Some(lease_for("old-1", GEN_A, CREATED, None)),
        &[],
    );
    // A lease whose expires_at does not parse is NOT acquirable
    // (acquire refuses it at the door), so it is planted directly —
    // the shape a foreign or buggy writer would leave behind.
    let mut bad_expiry = lease_for("stuck-1", GEN_A, "not-a-timestamp", None);
    bad_expiry.issue = None;
    store.put(
        &registry::lease_key("stuck-1"),
        &serde_json::to_string(&bad_expiry).unwrap(),
    );
    let mut forge = no_forge();
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(!report.is_success());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("registry debris")),
        "{:?}",
        report.failures
    );
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("stuck-1") && f.contains("expires_at")),
        "{:?}",
        report.failures
    );
    // The stuck run stays live (conservative) and the expired run
    // still swept: the readable half of the registry still works.
    assert!(
        gce.deleted_names(ResourceKind::Instance)
            .contains(&"lrd-old-1-vm".to_string())
    );
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-stuck-1-vm"));
}

#[test]
fn a_corrupt_drift_object_is_treated_as_never_reported_and_heals() {
    // An unparseable reports/drift body: a loud failure, the set
    // treated as never-reported — so a non-empty current set posts
    // and REWRITES the object with the good set (self-healing).
    let log = Log::default();
    let mut gce = FakeGce::with(&log, vec![instance("lrd-runner-vm")]);
    let mut store = FakeStore::new();
    store.put(reconcile::DRIFT_KEY, "not json");
    let mut forge: Option<Box<dyn Forge>> = Some(Box::new(FakeForge::new(&log)));
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(!report.is_success());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains(reconcile::DRIFT_KEY) && f.contains("does not parse")),
        "{:?}",
        report.failures
    );
    assert_eq!(report.drift.note_status, Some(DriftNoteStatus::Posted));
    assert_eq!(store.body(reconcile::DRIFT_KEY), Some("[\"runner\"]"));
    // And the next pass is quiet: the object now parses.
    let report = pass(&mut gce, &mut store, &mut forge, true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert!(!report.drift.changed);
}

/// A forge for the driver, sharing a notes handle with the test.
fn forge_with_notes(log: &Log, notes: &Notes) -> Box<dyn Forge> {
    let mut forge = FakeForge::new(log);
    forge.notes = Notes(Rc::clone(&notes.0));
    Box::new(forge)
}
