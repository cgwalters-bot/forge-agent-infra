//! Integration tests for the run registry (work item #20, the
//! lifecycle-binding design's protocol core): the unit contract's
//! rows over a fake [`lrd::registry::RegistryStore`] — the 412 on
//! the second create, the generation-receipt refusal, the
//! replacement-lease refusal on the reclaim path, the
//! tombstone-frees-id flow, every classification-table row (both
//! dual-presence shapes, the hyphen boundary in both directions,
//! the tf-shape versus subject parse, the expired-versus-live
//! boundary, the never-registered and reserved and unparsable
//! rows), and the record-first crash-safety shape. The real
//! subprocess adapter is driven through a PATH-injected fake
//! `gcloud` (the iap-ssh pattern); the gcloud-storage flag shapes
//! and the bucket itself are verified by the design's live proving
//! run, never here.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::collections::BTreeMap;

use lrd::reap::{ListedResource, ResourceKind};
use lrd::registry::{
    self, AcquireError, CreateOutcome, DeleteOutcome, DeleteReason, Expiry, IssuePointer,
    KeepReason, LeaseRecord, LeaseSnapshot, ObjectKey, OwnerRoute, PipelineStatuses,
    PipelineVerdict, ReclaimOutcome, ReclaimReason, RecordState, RegistryError, RegistrySnapshot,
    RegistryStore, ReleaseError, ReleaseOutcome, RunEntry, StoredObject, TeardownOutcome,
    TerminalRecord, Verdict, acquire, classify, gcloud_cat_argv, gcloud_create_argv,
    gcloud_delete_argv, gcloud_describe_argv, gcloud_list_argv, lease_key, live_run_ids, load,
    object_url, parse_describe_generation, parse_lease_body, parse_ls_output, parse_object_key,
    parse_record_body, parse_rfc3339_utc, pipeline_status_verdict, reclaim, reclaim_reason,
    record_key, release,
};

/// The design's example lease times: acquired 09:00Z, dispatched
/// default TTL 12h, so the lease covers [09:00, 21:00).
const CREATED: &str = "2026-12-05T09:00:00Z";
const EXPIRES: &str = "2026-12-05T21:00:00Z";
/// 2026-12-05T09:00:00Z — mid-lease, everything unexpired.
const NOW_LIVE: i64 = 1_796_461_200;
/// 2026-12-05T10:00:00Z.
const NOW_10: i64 = 1_796_464_800;
/// 2026-12-05T21:00:00Z — exactly the expiry boundary: the lease
/// covers `[created, expires_at)`, so `NOW_EXPIRED` is dead.
const NOW_EXPIRED: i64 = 1_796_504_400;

const GEN_A: &str = "0f3a1b2c3d4e5f60-0000abcd";
const GEN_B: &str = "1111222233334444-0000beef";
const PIPELINE: u64 = 3_146_150_194;

fn lease_fixture() -> LeaseRecord {
    LeaseRecord {
        run_id: "lifecycle-1".to_string(),
        generation: GEN_A.to_string(),
        state: RecordState::Live,
        created: CREATED.to_string(),
        expires_at: EXPIRES.to_string(),
        pipeline_id: Some(PIPELINE),
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: "lrd-lifecycle-1-vm".to_string(),
        prefix: "lrd-lifecycle-1-".to_string(),
        issue: Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        }),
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
        issue: None,
    }
}

fn snapshot_lease(lease: LeaseRecord, object_generation: u64) -> LeaseSnapshot {
    LeaseSnapshot {
        lease,
        object_generation,
    }
}

fn terminal_for(run_id: &str, generation: &str, outcome: TeardownOutcome) -> TerminalRecord {
    TerminalRecord {
        run_id: run_id.to_string(),
        generation: generation.to_string(),
        state: RecordState::Terminal,
        teardown_outcome: outcome,
        created: CREATED.to_string(),
        finished: "2026-12-05T10:12:00Z".to_string(),
        swept_by: None,
    }
}

fn run_entry(lease: Option<LeaseSnapshot>, records: Vec<TerminalRecord>) -> RunEntry {
    RunEntry { lease, records }
}

fn snap(runs: &[(&str, RunEntry)]) -> RegistrySnapshot {
    RegistrySnapshot {
        runs: runs
            .iter()
            .map(|(id, entry)| ((*id).to_string(), entry.clone()))
            .collect(),
        unparseable_objects: Vec::new(),
    }
}

fn instance_named(name: &str) -> ListedResource {
    ListedResource {
        kind: ResourceKind::Instance,
        name: name.to_string(),
        zone: "us-east1-b".to_string(),
        creation_timestamp: Some("2026-12-01T10:00:00.000-08:00".to_string()),
    }
}

fn disk_named(name: &str) -> ListedResource {
    ListedResource {
        kind: ResourceKind::Disk,
        name: name.to_string(),
        zone: "us-east1-b".to_string(),
        creation_timestamp: None,
    }
}

fn blind() -> PipelineStatuses {
    PipelineStatuses::new()
}

fn terminal_pipeline() -> PipelineStatuses {
    PipelineStatuses::new().with(PIPELINE, PipelineVerdict::Terminal)
}

// --- the fake storage surface ---

/// An in-memory [`RegistryStore`] with GCS fence semantics: creates
/// are precondition-0 (a fresh object generation per write), deletes
/// are generation-preconditioned. Records its operation sequence
/// (key-level, in order) so the record-first release order is
/// pinnable; supports injected faults (a failing delete, for the
/// crash-between-record-and-lease shape) and direct mutation (the
/// replacement lease appearing between the pass's read and its
/// delete).
#[derive(Default)]
struct FakeStore {
    objects: BTreeMap<String, StoredObject>,
    next_generation: u64,
    ops: Vec<String>,
    fail_next_delete: bool,
    fence_next_delete: bool,
    fail_get_keys: Vec<String>,
}

impl FakeStore {
    fn new() -> Self {
        Self {
            next_generation: 1,
            ..Self::default()
        }
    }

    /// Direct mutation (test setup and mid-pass injection): write a
    /// body with a FRESH object generation, as a real writer would.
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

    /// Direct mutation: remove an object (a concurrent release).
    fn remove(&mut self, key: &str) {
        self.objects.remove(key);
    }

    fn contains(&self, key: &str) -> bool {
        self.objects.contains_key(key)
    }

    fn body(&self, key: &str) -> Option<&str> {
        self.objects.get(key).map(|object| object.body.as_str())
    }

    /// The index of the first op STARTING WITH a prefix, for order
    /// pinning (the lease key's first op is its read, so
    /// record-before-lease-delete needs the delete op by prefix).
    fn op_position_starting_with(&self, prefix: &str) -> Option<usize> {
        self.ops.iter().position(|op| op.starts_with(prefix))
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
        if self.fail_get_keys.iter().any(|k| k == key) {
            return Err(RegistryError::new("get", "injected get failure"));
        }
        Ok(self.body(key).map(str::to_string))
    }

    fn get_with_generation(&mut self, key: &str) -> Result<Option<StoredObject>, RegistryError> {
        self.ops.push(format!("get+gen {key}"));
        if self.fail_get_keys.iter().any(|k| k == key) {
            return Err(RegistryError::new("get", "injected get failure"));
        }
        Ok(self.objects.get(key).cloned())
    }

    fn list(&mut self, prefix: &str) -> Result<Vec<String>, RegistryError> {
        self.ops.push(format!("list {prefix}"));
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
        if self.fail_next_delete {
            self.fail_next_delete = false;
            return Err(RegistryError::new("delete", "injected delete failure"));
        }
        if self.fence_next_delete {
            self.fence_next_delete = false;
            return Ok(DeleteOutcome::Fenced);
        }
        match self.objects.get(key) {
            Some(object) if object.generation == if_generation_match => {
                self.objects.remove(key);
                Ok(DeleteOutcome::Deleted)
            }
            // Absent (a concurrent release already won) or a
            // generation mismatch: the precondition fenced it.
            _ => Ok(DeleteOutcome::Fenced),
        }
    }
}

/// Load a one-run registry: acquire the fixture lease, then read the
/// snapshot back (the pass's step 3).
fn loaded_lease(store: &mut FakeStore, lease: &LeaseRecord) -> LeaseSnapshot {
    acquire(store, lease).expect("the fixture lease acquires");
    let snapshot = load(store).expect("the registry loads");
    snapshot
        .run(&lease.run_id)
        .and_then(|entry| entry.lease.clone())
        .expect("the lease is in the snapshot")
}

// --- keys, URLs, argv ---

#[test]
fn object_keys_round_trip() {
    assert_eq!(lease_key("lifecycle-1"), "runs/lifecycle-1/lease");
    assert_eq!(
        record_key("lifecycle-1", GEN_A),
        format!("runs/lifecycle-1/records/{GEN_A}.json")
    );
    assert_eq!(
        parse_object_key("runs/lifecycle-1/lease"),
        Some(ObjectKey::Lease {
            run_id: "lifecycle-1".to_string()
        })
    );
    assert_eq!(
        parse_object_key(&record_key("lifecycle-1", GEN_A)),
        Some(ObjectKey::Record {
            run_id: "lifecycle-1".to_string(),
            generation: GEN_A.to_string(),
        })
    );
    // Not registry shapes: the drift report prefix, an unknown
    // layout, an invalid run id, a generation with a separator.
    assert_eq!(parse_object_key("reports/drift"), None);
    assert_eq!(parse_object_key("runs/lifecycle-1/leases"), None);
    assert_eq!(parse_object_key("runs/BAD/lease"), None);
    assert_eq!(parse_object_key("runs/a/records/b/c.json"), None);
    assert_eq!(parse_object_key("runs/lifecycle-1"), None);
}

#[test]
fn gcloud_argv_family_is_the_documented_surface() {
    // The precondition flags are the documented gcloud storage
    // surface (cp/rm --if-generation-match); storage operations are
    // URL-scoped, so there is no --project to carry.
    assert_eq!(
        gcloud_create_argv("test-bucket", "runs/foo/lease"),
        vec![
            "gcloud",
            "storage",
            "cp",
            "-",
            "gs://test-bucket/runs/foo/lease",
            "--if-generation-match=0",
        ]
    );
    assert_eq!(
        gcloud_cat_argv("test-bucket", "runs/foo/lease"),
        vec![
            "gcloud",
            "storage",
            "cat",
            "gs://test-bucket/runs/foo/lease"
        ]
    );
    assert_eq!(
        gcloud_describe_argv("test-bucket", "runs/foo/lease"),
        vec![
            "gcloud",
            "storage",
            "objects",
            "describe",
            "gs://test-bucket/runs/foo/lease",
            "--format=json",
        ]
    );
    assert_eq!(
        gcloud_list_argv("test-bucket", registry::RUNS_PREFIX),
        vec![
            "gcloud",
            "storage",
            "ls",
            "--recursive",
            "gs://test-bucket/runs/",
        ]
    );
    assert_eq!(
        gcloud_delete_argv("test-bucket", "runs/foo/lease", 42),
        vec![
            "gcloud",
            "storage",
            "rm",
            "gs://test-bucket/runs/foo/lease",
            "--if-generation-match=42",
        ]
    );
    assert_eq!(
        object_url("test-bucket", "runs/foo/lease"),
        "gs://test-bucket/runs/foo/lease"
    );
}

#[test]
fn ls_output_parses_into_keys_and_counts_malformed_lines() {
    let (keys, malformed) = parse_ls_output(
        "test-bucket",
        "gs://test-bucket/runs/foo/lease\ngs://test-bucket/runs/foo/records/g.json\n",
    );
    assert_eq!(keys, vec!["runs/foo/lease", "runs/foo/records/g.json"]);
    assert_eq!(malformed, 0);
    // Empty prefix lists clean: an empty registry is normal.
    let (keys, malformed) = parse_ls_output("test-bucket", "");
    assert!(keys.is_empty(), "empty");
    assert_eq!(malformed, 0);
    // A line without the bucket URL is a format change, not a
    // silently skipped object.
    let (_, malformed) = parse_ls_output("test-bucket", "gs://other/runs/x\n");
    assert_eq!(malformed, 1);
}

#[test]
fn describe_generation_accepts_string_and_number_forms() {
    assert_eq!(
        parse_describe_generation(r#"{"name": "gs://b/k", "generation": "42"}"#),
        Some(42)
    );
    assert_eq!(parse_describe_generation(r#"{"generation": 43}"#), Some(43));
    assert_eq!(parse_describe_generation(r#"{"name": "gs://b/k"}"#), None);
    assert_eq!(parse_describe_generation("not json"), None);
}

// --- timestamps ---

#[test]
fn rfc3339_utc_parses_the_pinned_format() {
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
    // A leap day, against a known value.
    assert_eq!(
        parse_rfc3339_utc("2024-02-29T00:00:00Z"),
        Some(1_709_164_800)
    );
    // The design's example times.
    assert_eq!(parse_rfc3339_utc(CREATED), Some(NOW_LIVE));
    assert_eq!(parse_rfc3339_utc(EXPIRES), Some(NOW_EXPIRED));
    assert_eq!(NOW_EXPIRED - NOW_LIVE, 12 * 3600);
}

#[test]
fn rfc3339_utc_rejects_everything_else() {
    for bad in [
        "",                          // empty
        "2026-12-05 09:00:00Z",      // space separator
        "2026-12-05T09:00:00",       // no Z
        "2026-12-05T09:00:00+01:00", // an offset: UTC only
        "2026-12-05T09:00:00.5Z",    // fractional seconds
        "2026-12-05T09:00:00z",      // lowercase z
        "2026-13-01T00:00:00Z",      // month 13
        "2026-02-30T00:00:00Z",      // Feb 30
        "2024-02-30T00:00:00Z",      // Feb 30 in a leap year
        "2026-00-10T00:00:00Z",      // month 0
        "2026-12-00T00:00:00Z",      // day 0
        "2026-12-05T24:00:00Z",      // hour 24
        "2026-12-05T09:60:00Z",      // minute 60
        "xxxx-12-05T09:00:00Z",      // non-digits
    ] {
        assert_eq!(parse_rfc3339_utc(bad), None, "{bad:?}");
    }
}

// --- the record bodies ---

#[test]
fn lease_body_round_trips_the_design_shape() {
    let json = r#"{
        "run_id": "lifecycle-1",
        "generation": "0f3a1b2c3d4e5f60-0000abcd",
        "state": "live",
        "created": "2026-12-05T09:00:00Z",
        "expires_at": "2026-12-05T21:00:00Z",
        "pipeline_id": 3146150194,
        "project": "REPLACE_ME_PROJECT",
        "zone": "us-east1-b",
        "vm": "lrd-lifecycle-1-vm",
        "prefix": "lrd-lifecycle-1-",
        "issue": {"project": "REPLACE_ME_GROUP/forge-agent-infra", "iid": 20}
    }"#;
    let lease = parse_lease_body("lifecycle-1", json).unwrap();
    assert_eq!(lease, lease_fixture());
    // And the fixture serializes back to the same wire shape.
    let serialized = serde_json::to_string(&lease_fixture()).unwrap();
    let round = serde_json::from_str::<LeaseRecord>(&serialized).unwrap();
    assert_eq!(round, lease_fixture());
    // An operator run carries no pipeline and no issue: absent
    // optional fields parse as None.
    let operator = r#"{
        "run_id": "op-1", "generation": "g", "state": "live",
        "created": "2026-12-05T09:00:00Z", "expires_at": "2026-12-12T09:00:00Z",
        "project": "REPLACE_ME_PROJECT", "zone": "us-east1-b",
        "vm": "lrd-op-1-vm", "prefix": "lrd-op-1-"
    }"#;
    let lease = parse_lease_body("op-1", operator).unwrap();
    assert_eq!(lease.pipeline_id, None);
    assert_eq!(lease.issue, None);
    // The expiry decision at the boundary: the lease covers
    // [created, expires_at).
    assert_eq!(lease_fixture().expiry(NOW_10), Expiry::Unexpired);
    assert_eq!(lease_fixture().expiry(NOW_EXPIRED), Expiry::Expired);
    assert_eq!(
        lease_for("x", "g", "not-a-timestamp", None).expiry(NOW_10),
        Expiry::Unparseable
    );
}

#[test]
fn record_body_round_trips_and_cross_checks() {
    let json = r#"{
        "run_id": "lifecycle-1",
        "generation": "0f3a1b2c3d4e5f60-0000abcd",
        "state": "terminal",
        "teardown_outcome": "orphaned-swept",
        "created": "2026-12-05T09:00:00Z",
        "finished": "2026-12-05T10:12:00Z",
        "swept_by": "reconcile-20261205-1"
    }"#;
    let record = parse_record_body("lifecycle-1", GEN_A, json).unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::OrphanedSwept);
    assert_eq!(record.swept_by.as_deref(), Some("reconcile-20261205-1"));
    // swept_by may be absent entirely (a teardown-written record).
    let json = r#"{
        "run_id": "lifecycle-1",
        "generation": "0f3a1b2c3d4e5f60-0000abcd",
        "state": "terminal",
        "teardown_outcome": "destroyed",
        "created": "2026-12-05T09:00:00Z",
        "finished": "2026-12-05T10:12:00Z"
    }"#;
    let record = parse_record_body("lifecycle-1", GEN_A, json).unwrap();
    assert_eq!(record.swept_by, None);

    // Cross-checks: the body must name the key's run and generation
    // and carry the right state.
    assert!(parse_record_body("other", GEN_A, json).is_err());
    assert!(parse_record_body("lifecycle-1", GEN_B, json).is_err());
    let lease_json = serde_json::to_string(&lease_fixture()).unwrap();
    assert!(parse_lease_body("other-run", &lease_json).is_err());
    assert!(parse_record_body("lifecycle-1", GEN_A, &lease_json).is_err());
    assert!(parse_lease_body("lifecycle-1", "not json").is_err());
}

// --- acquire ---

#[test]
fn acquire_creates_and_the_second_create_is_held_with_the_winners_facts() {
    let mut store = FakeStore::new();
    acquire(&mut store, &lease_fixture()).unwrap();
    assert!(store.contains(&lease_key("lifecycle-1")));

    // The 412: a same-id racer (different generation, different
    // pipeline) fails fast carrying the WINNER's facts.
    let mut racer = lease_fixture();
    racer.generation = GEN_B.to_string();
    racer.pipeline_id = Some(PIPELINE + 1);
    let err = match acquire(&mut store, &racer) {
        Err(err @ AcquireError::Held { .. }) => err,
        other => panic!("expected Held, got {other:?}"),
    };
    match &err {
        AcquireError::Held { current, .. } => {
            let winner = current.as_ref().expect("the winner's body is readable");
            assert_eq!(winner.generation, GEN_A);
            assert_eq!(winner.pipeline_id, Some(PIPELINE));
        }
        _ => unreachable!(),
    }
    // The message names the winner's facts and the recovery (the
    // design's residual: name the sweep and the TTL).
    let message = err.to_string();
    assert!(message.contains("lifecycle-1"), "{message}");
    assert!(message.contains("3146150194"), "{message}");
    assert!(message.contains(GEN_A), "{message}");
    assert!(message.contains("reconcile"), "{message}");
    assert!(message.contains(EXPIRES), "{message}");
    // The racer wrote nothing.
    assert!(!store.contains(&record_key("lifecycle-1", GEN_B)));
}

#[test]
fn acquire_validates_before_touching_storage() {
    let mut store = FakeStore::new();
    // The reserved legacy stack id.
    let mut lease = lease_fixture();
    lease.run_id = "ssh-poc".to_string();
    lease.prefix = "lrd-ssh-poc-".to_string();
    let err = acquire(&mut store, &lease).unwrap_err();
    assert!(matches!(err, AcquireError::Reserved(_)));
    assert!(err.to_string().contains("reserved"), "{err}");
    // An invalid run id.
    let mut lease = lease_fixture();
    lease.run_id = "BAD".to_string();
    assert!(matches!(
        acquire(&mut store, &lease),
        Err(AcquireError::InvalidRunId(_))
    ));
    // A prefix that does not match the run id (misrouting).
    let mut lease = lease_fixture();
    lease.prefix = "lrd-other-".to_string();
    assert!(matches!(
        acquire(&mut store, &lease),
        Err(AcquireError::InvalidLease(_))
    ));
    // A key-unsafe generation token.
    let mut lease = lease_fixture();
    lease.generation = "a/b".to_string();
    assert!(matches!(
        acquire(&mut store, &lease),
        Err(AcquireError::InvalidLease(_))
    ));
    // An unparseable TTL would make the run undeletable by the
    // wall-clock bound: refused at the door.
    let mut lease = lease_fixture();
    lease.expires_at = "2026-12-05 21:00".to_string();
    let err = acquire(&mut store, &lease).unwrap_err();
    assert!(err.to_string().contains("undeletable"), "{err}");
    // None of the above made a single storage call.
    assert!(store.ops.is_empty(), "{:?}", store.ops);
}

// --- release ---

#[test]
fn release_writes_the_record_before_deleting_the_lease() {
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());
    assert_eq!(snapshot.lease, lease_fixture());
    assert_eq!(snapshot.object_generation, 1);
    let outcome = release(
        &mut store,
        "lifecycle-1",
        GEN_A,
        TeardownOutcome::Destroyed,
        "2026-12-05T10:12:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReleaseOutcome::Released);
    // Record FIRST, then the lease delete — the crash-safe order.
    // (The lease key's first op is its read, so the delete is found
    // by its op prefix.)
    let record_op = store
        .op_position_starting_with(&format!("create {}", record_key("lifecycle-1", GEN_A)))
        .unwrap();
    let lease_delete_op = store
        .op_position_starting_with("delete runs/lifecycle-1/lease")
        .unwrap();
    assert!(record_op < lease_delete_op, "{:?}", store.ops);
    // The terminal record: the lease's facts, the outcome, no sweep.
    let record = parse_record_body(
        "lifecycle-1",
        GEN_A,
        store.body(&record_key("lifecycle-1", GEN_A)).unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Destroyed);
    assert_eq!(record.swept_by, None);
    assert_eq!(record.created, CREATED);
    // The lease is gone: the delete freed the id.
    assert!(!store.contains(&lease_key("lifecycle-1")));
    // The tombstone frees the id: the next precondition-0 create
    // wins (ids stay reusable, as today).
    let mut replacement = lease_fixture();
    replacement.generation = GEN_B.to_string();
    acquire(&mut store, &replacement).unwrap();
}

#[test]
fn release_refuses_a_stale_generation_and_touches_nothing() {
    let mut store = FakeStore::new();
    loaded_lease(&mut store, &lease_fixture());
    // Only the release's own ops matter now (the setup's create and
    // load reads are cleared away).
    store.ops.clear();
    // A stale teardown actor holds the PREVIOUS generation (the run
    // id was freed and re-acquired under a new one).
    let err = match release(
        &mut store,
        "lifecycle-1",
        "deadbeef00000000-0000bad0",
        TeardownOutcome::Destroyed,
        "2026-12-05T10:12:00Z",
    ) {
        Err(err @ ReleaseError::StaleGeneration { .. }) => err,
        other => panic!("expected StaleGeneration, got {other:?}"),
    };
    let message = err.to_string();
    assert!(message.contains(GEN_A), "{message}");
    assert!(message.contains("deadbeef00000000-0000bad0"), "{message}");
    assert!(message.contains("refusing"), "{message}");
    // Nothing was written, nothing deleted: the only op is the read.
    assert_eq!(store.ops, vec!["get+gen runs/lifecycle-1/lease"]);
}

#[test]
fn release_without_a_lease_is_benign() {
    let mut store = FakeStore::new();
    let outcome = release(
        &mut store,
        "never-leased",
        GEN_A,
        TeardownOutcome::Destroyed,
        "2026-12-05T10:12:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReleaseOutcome::NoLease);
}

#[test]
fn release_treats_a_fenced_delete_as_a_concurrent_release() {
    let mut store = FakeStore::new();
    loaded_lease(&mut store, &lease_fixture());
    store.fence_next_delete = true;
    let outcome = release(
        &mut store,
        "lifecycle-1",
        GEN_A,
        TeardownOutcome::Destroyed,
        "2026-12-05T10:12:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReleaseOutcome::ConcurrentRelease);
    // The record was still written (record-first): the next pass
    // classifies the interrupted release and the reclaim finishes.
    assert!(store.contains(&record_key("lifecycle-1", GEN_A)));
    assert!(store.contains(&lease_key("lifecycle-1")));
}

#[test]
fn a_crashed_release_leaves_the_record_wins_shape_and_reclaim_finishes_it() {
    // Record-first crash safety: a release that dies between writing
    // the record and deleting the lease leaves a stale lease BESIDE
    // a record of its own generation — classified dead (the record
    // wins), finished by the reclaim, and the id still frees. Under
    // lease-first the same crash would leave neither lease nor
    // record: never-registered, kept and reported forever.
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());
    store.fail_next_delete = true;
    assert!(
        release(
            &mut store,
            "lifecycle-1",
            GEN_A,
            TeardownOutcome::Destroyed,
            "2026-12-05T10:12:00Z",
        )
        .is_err()
    );
    // The crashed state: the record exists, the lease still holds.
    assert!(store.contains(&record_key("lifecycle-1", GEN_A)));
    assert!(store.contains(&lease_key("lifecycle-1")));

    // The next pass classifies the run's trio by the record-wins
    // row, and the lease is reclaim-eligible (shadowed).
    let reloaded = load(&mut store).unwrap();
    let entry = reloaded.run("lifecycle-1").unwrap();
    assert_eq!(
        reclaim_reason(entry, &blind(), NOW_10),
        Some(ReclaimReason::InterruptedRelease)
    );
    let classification = classify(
        &[instance_named("lrd-lifecycle-1-vm")],
        &reloaded,
        &blind(),
        NOW_10,
    );
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Delete(DeleteReason::InterruptedRelease)
    );

    // The reclaim finishes the release: the record for the
    // generation already exists (append-only — the crashed
    // release's "destroyed" is kept), and the lease is deleted.
    let outcome = reclaim(
        &mut store,
        "lifecycle-1",
        &snapshot,
        "reconcile-test",
        "2026-12-05T11:00:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReclaimOutcome::Reclaimed);
    assert!(!store.contains(&lease_key("lifecycle-1")));
    let record = parse_record_body(
        "lifecycle-1",
        GEN_A,
        store.body(&record_key("lifecycle-1", GEN_A)).unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Destroyed);
    // And the id is free again.
    let mut replacement = lease_fixture();
    replacement.generation = GEN_B.to_string();
    acquire(&mut store, &replacement).unwrap();
}

// --- reclaim ---
#[test]
fn reclaim_releases_an_expired_lease_over_zero_resources_record_first() {
    // The empty-lease leg: a run whose pipeline died between
    // lease-create and first apply holds a lease over ZERO
    // resources — nothing classifies, so the pass's reclaim step
    // finishes the release itself, in the record-first order.
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());

    // Eligibility: the lease is expired at the boundary.
    let entry = run_entry(Some(snapshot_lease(lease_fixture(), 1)), Vec::new());
    assert_eq!(
        reclaim_reason(&entry, &blind(), NOW_EXPIRED),
        Some(ReclaimReason::ExpiredLease)
    );
    assert_eq!(
        reclaim_reason(&entry, &terminal_pipeline(), NOW_10),
        Some(ReclaimReason::FastPath)
    );

    let outcome = reclaim(
        &mut store,
        "lifecycle-1",
        &snapshot,
        "reconcile-20261205-1",
        "2026-12-05T22:05:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReclaimOutcome::Reclaimed);
    // Record first, then the lease delete under the PASS-READ
    // generation (never a fresh read).
    let record_op = store
        .op_position_starting_with(&format!("create {}", record_key("lifecycle-1", GEN_A)))
        .unwrap();
    let delete_op = store
        .op_position_starting_with("delete runs/lifecycle-1/lease")
        .unwrap();
    assert!(record_op < delete_op, "{:?}", store.ops);
    assert!(
        store.ops.contains(&format!(
            "delete runs/lifecycle-1/lease @{}",
            snapshot.object_generation
        )),
        "{:?}",
        store.ops
    );
    // The record: orphaned-swept, naming this pass.
    let record = parse_record_body(
        "lifecycle-1",
        GEN_A,
        store.body(&record_key("lifecycle-1", GEN_A)).unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::OrphanedSwept);
    assert_eq!(record.swept_by.as_deref(), Some("reconcile-20261205-1"));
    assert!(!store.contains(&lease_key("lifecycle-1")));
    // A same-id re-dispatch then acquires cleanly — no 412.
    let mut replacement = lease_fixture();
    replacement.generation = GEN_B.to_string();
    acquire(&mut store, &replacement).unwrap();
}

#[test]
fn a_live_run_s_unexpired_lease_is_never_reclaim_eligible() {
    let entry = run_entry(Some(snapshot_lease(lease_fixture(), 1)), Vec::new());
    // Forge-blind (Unknown): live until the TTL.
    assert_eq!(reclaim_reason(&entry, &blind(), NOW_10), None);
    // The pipeline is running: live, full stop.
    let running = PipelineStatuses::new().with(PIPELINE, PipelineVerdict::NotTerminal);
    assert_eq!(reclaim_reason(&entry, &running, NOW_10), None);
    // An unparseable expiry keeps the run live (conservative).
    let lease = lease_for("x", "g", "not-a-timestamp", None);
    let entry = run_entry(Some(snapshot_lease(lease, 1)), Vec::new());
    assert_eq!(reclaim_reason(&entry, &blind(), NOW_10), None);
    // No lease at all: nothing to reclaim.
    let entry = run_entry(
        None,
        vec![terminal_for("x", "g", TeardownOutcome::Destroyed)],
    );
    assert_eq!(reclaim_reason(&entry, &blind(), NOW_10), None);
}

#[test]
fn reclaim_refuses_a_replacement_lease_and_deletes_nothing() {
    // A fresh lease for a NEW generation appearing between the
    // pass's read and its delete fails the receipt — the body no
    // longer names the reclaimed generation — and nothing is
    // deleted (nor written).
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());
    // The replacement dispatch: the id was released (concurrently)
    // and re-acquired under a new generation.
    store.remove(&lease_key("lifecycle-1"));
    let mut replacement = lease_fixture();
    replacement.generation = GEN_B.to_string();
    replacement.pipeline_id = Some(PIPELINE + 7);
    let replacement_body = serde_json::to_string(&replacement).unwrap();
    store.put(&lease_key("lifecycle-1"), &replacement_body);

    let err = match reclaim(
        &mut store,
        "lifecycle-1",
        &snapshot,
        "reconcile-20261205-1",
        "2026-12-05T22:05:00Z",
    ) {
        Err(err @ registry::ReclaimError::ReplacementLease { .. }) => err,
        other => panic!("expected ReplacementLease, got {other:?}"),
    };
    let message = err.to_string();
    assert!(message.contains(GEN_A), "{message}");
    assert!(message.contains(GEN_B), "{message}");
    assert!(message.contains("nothing was deleted"), "{message}");
    // The replacement lease is untouched and no record for the
    // reclaimed generation was written.
    assert!(store.contains(&lease_key("lifecycle-1")));
    assert_eq!(
        store.body(&lease_key("lifecycle-1")),
        Some(replacement_body.as_str())
    );
    assert!(!store.contains(&record_key("lifecycle-1", GEN_A)));
}

#[test]
fn reclaim_on_a_vanished_lease_is_already_released() {
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());
    // A concurrent release won the race between the pass's read and
    // its reclaim.
    store.remove(&lease_key("lifecycle-1"));
    let outcome = reclaim(
        &mut store,
        "lifecycle-1",
        &snapshot,
        "reconcile-20261205-1",
        "2026-12-05T22:05:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReclaimOutcome::AlreadyReleased);
}

#[test]
fn reclaim_treats_a_fenced_delete_as_benign() {
    let mut store = FakeStore::new();
    let snapshot = loaded_lease(&mut store, &lease_fixture());
    store.fence_next_delete = true;
    let outcome = reclaim(
        &mut store,
        "lifecycle-1",
        &snapshot,
        "reconcile-20261205-1",
        "2026-12-05T22:05:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReclaimOutcome::Fenced);
    // The record was still written (record-first).
    assert!(store.contains(&record_key("lifecycle-1", GEN_A)));
}

#[test]
fn a_slash_bearing_generation_in_a_lease_body_is_refused() {
    // Key safety on the READ side: the body's generation becomes
    // part of a record key in release/reclaim, so a foreign-written
    // separator-bearing token must be refused at parse — never
    // turned into a path-traversed key — with the same debris
    // treatment as every other body-validation failure.
    let mut lease = lease_fixture();
    lease.generation = "a/b".to_string();
    let body = serde_json::to_string(&lease).unwrap();
    let err = parse_lease_body("lifecycle-1", &body).unwrap_err();
    assert!(err.contains("key-safe"), "{err}");
    // The load reports the pair as debris; the run classifies as if
    // the object were not there (conservative).
    let mut store = FakeStore::new();
    store.put(&lease_key("lifecycle-1"), &body);
    let snapshot = load(&mut store).unwrap();
    assert!(!snapshot.knows("lifecycle-1"));
    assert_eq!(snapshot.unparseable_objects.len(), 1);
    // And a release over the poisoned body refuses before writing
    // anything — no record lands under a traversed key.
    assert!(
        release(
            &mut store,
            "lifecycle-1",
            "a/b",
            TeardownOutcome::Destroyed,
            "2026-12-05T10:12:00Z"
        )
        .is_err()
    );
    assert!(!store.contains(&record_key("lifecycle-1", "a/b")));
}

// --- load ---

#[test]
fn load_groups_leases_and_records_and_reports_debris_loudly() {
    let mut store = FakeStore::new();
    acquire(&mut store, &lease_fixture()).unwrap();
    store.put(
        &record_key("lifecycle-1", GEN_B),
        &serde_json::to_string(&terminal_for("lifecycle-1", GEN_B, TeardownOutcome::Failed))
            .unwrap(),
    );
    // A dead run's history: two generations of records, no lease.
    store.put(
        &record_key("gone-1", "aaaa-1"),
        &serde_json::to_string(&terminal_for(
            "gone-1",
            "aaaa-1",
            TeardownOutcome::Destroyed,
        ))
        .unwrap(),
    );
    store.put(
        &record_key("gone-1", "bbbb-2"),
        &serde_json::to_string(&terminal_for(
            "gone-1",
            "bbbb-2",
            TeardownOutcome::Destroyed,
        ))
        .unwrap(),
    );
    // Debris: an unknown key shape, a lease body failing its
    // cross-check, and a record body naming another run.
    store.put("runs/baz/junk", "whatever");
    let mut wrong = lease_fixture();
    wrong.run_id = "other".to_string();
    store.put(
        &lease_key("crossed-1"),
        &serde_json::to_string(&wrong).unwrap(),
    );
    store.put(
        &record_key("crossed-1", "cccc-3"),
        &serde_json::to_string(&terminal_for("other", "cccc-3", TeardownOutcome::Destroyed))
            .unwrap(),
    );

    let snapshot = load(&mut store).unwrap();
    let lifecycle = snapshot.run("lifecycle-1").unwrap();
    assert!(lifecycle.lease.is_some());
    assert_eq!(lifecycle.lease.as_ref().unwrap().object_generation, 1);
    assert_eq!(lifecycle.records.len(), 1);
    // gone-1: no lease, sorted history.
    let gone = snapshot.run("gone-1").unwrap();
    assert!(gone.lease.is_none());
    assert_eq!(
        gone.records
            .iter()
            .map(|r| r.generation.as_str())
            .collect::<Vec<_>>(),
        vec!["aaaa-1", "bbbb-2"]
    );
    // The debris is accounted, never silently skipped.
    assert_eq!(
        snapshot.unparseable_objects.len(),
        3,
        "{:?}",
        snapshot.unparseable_objects
    );
    assert!(
        snapshot
            .unparseable_objects
            .iter()
            .any(|entry| entry.starts_with("runs/baz/junk")),
        "{:?}",
        snapshot.unparseable_objects
    );
    assert!(
        snapshot
            .unparseable_objects
            .iter()
            .any(|entry| entry.contains("crossed-1")),
        "{:?}",
        snapshot.unparseable_objects
    );
    // The crossed bodies classify as if the objects were not there
    // (conservative): crossed-1 is never-registered.
    assert!(!snapshot.knows("crossed-1"));
}

#[test]
fn load_fails_closed_when_a_listed_object_cannot_be_read() {
    let mut store = FakeStore::new();
    acquire(&mut store, &lease_fixture()).unwrap();
    store.fail_get_keys.push(lease_key("lifecycle-1"));
    // An incomplete snapshot must never drive deletions.
    assert!(load(&mut store).is_err());
}

// --- the classification table ---

/// Classify one name against a snapshot; returns (owner, verdict).
fn classified(
    name: &str,
    snapshot: &RegistrySnapshot,
    pipelines: &PipelineStatuses,
    now: i64,
) -> (Option<String>, Verdict) {
    let classification = classify(&[instance_named(name)], snapshot, pipelines, now);
    let entry = &classification.entries[0];
    (
        entry.owner.as_ref().map(|owner| owner.run_id.clone()),
        entry.verdict.clone(),
    )
}

#[test]
fn pipeline_status_verdict_is_terminal_exactly_for_success_failed_canceled() {
    assert_eq!(pipeline_status_verdict(None), PipelineVerdict::Unknown);
    for status in ["success", "failed", "canceled", "cancelled"] {
        assert_eq!(
            pipeline_status_verdict(Some(status)),
            PipelineVerdict::Terminal,
            "{status}"
        );
    }
    // The design names exactly the three terminal statuses: a
    // skipped or manual pipeline has not provably ended the run's
    // teardown story, so it paces (NotTerminal), never deletes.
    for status in ["running", "pending", "manual", "skipped", "created"] {
        assert_eq!(
            pipeline_status_verdict(Some(status)),
            PipelineVerdict::NotTerminal,
            "{status}"
        );
    }
}

#[test]
fn table_row_fast_path_pipeline_terminal_deletes_before_expiry() {
    // The lease is UNEXPIRED and the pipeline is terminal, with no
    // record of that generation: the cancel residual — the fast
    // path DELETEs, overriding the unexpired-lease KEEP below it.
    let entry = run_entry(Some(snapshot_lease(lease_fixture(), 1)), Vec::new());
    let snapshot = snap(&[("lifecycle-1", entry)]);
    let (owner, verdict) = classified(
        "lrd-lifecycle-1-vm",
        &snapshot,
        &terminal_pipeline(),
        NOW_10,
    );
    assert_eq!(owner.as_deref(), Some("lifecycle-1"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::FastPath));

    // The fast path is strictly an accelerator: with the forge blind
    // (Unknown) or the pipeline running, the same lease KEEPs and
    // the run waits out its TTL — paced, never blocked.
    let (_, verdict) = classified("lrd-lifecycle-1-vm", &snapshot, &blind(), NOW_10);
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
    let running = PipelineStatuses::new().with(PIPELINE, PipelineVerdict::NotTerminal);
    let (_, verdict) = classified("lrd-lifecycle-1-vm", &snapshot, &running, NOW_10);
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
}

#[test]
fn table_row_live_lease_keeps() {
    let entry = run_entry(Some(snapshot_lease(lease_fixture(), 1)), Vec::new());
    let snapshot = snap(&[("lifecycle-1", entry)]);
    let (_, verdict) = classified("lrd-lifecycle-1-t-subj-7", &snapshot, &blind(), NOW_10);
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
    // One second before the boundary: still live.
    let (_, verdict) = classified(
        "lrd-lifecycle-1-t-subj-7",
        &snapshot,
        &blind(),
        NOW_EXPIRED - 1,
    );
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
}

#[test]
fn table_row_expired_lease_deletes_loudly() {
    // At the boundary exactly: the lease covers [created,
    // expires_at), so NOW_EXPIRED is dead — forge-blind, the
    // wall-clock bound alone.
    let entry = run_entry(Some(snapshot_lease(lease_fixture(), 1)), Vec::new());
    let snapshot = snap(&[("lifecycle-1", entry)]);
    let (owner, verdict) = classified("lrd-lifecycle-1-vm", &snapshot, &blind(), NOW_EXPIRED);
    assert_eq!(owner.as_deref(), Some("lifecycle-1"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::ExpiredLease));
    let (_, verdict) = classified("lrd-lifecycle-1-t-subj-7", &snapshot, &blind(), NOW_EXPIRED);
    assert_eq!(verdict, Verdict::Delete(DeleteReason::ExpiredLease));
}

#[test]
fn table_row_terminal_record_without_lease_deletes_stragglers() {
    let entry = run_entry(
        None,
        vec![terminal_for(
            "lifecycle-1",
            GEN_A,
            TeardownOutcome::Destroyed,
        )],
    );
    let snapshot = snap(&[("lifecycle-1", entry)]);
    for name in [
        "lrd-lifecycle-1-vm",
        "lrd-lifecycle-1-target-1",
        "lrd-lifecycle-1-appliance",
        "lrd-lifecycle-1-t-subj-7",
        "lrd-lifecycle-1-stray-disk",
    ] {
        let (owner, verdict) = classified(name, &snapshot, &blind(), NOW_10);
        assert_eq!(owner.as_deref(), Some("lifecycle-1"), "{name}");
        assert_eq!(
            verdict,
            Verdict::Delete(DeleteReason::TerminalRecord),
            "{name}"
        );
    }
}

#[test]
fn table_row_the_same_generation_record_wins_over_its_lease() {
    // Dual presence, shape 1: a terminal record of the LEASE'S OWN
    // generation — an interrupted release. The record wins: DELETE,
    // and the reclaim step finishes the lease.
    let entry = run_entry(
        Some(snapshot_lease(lease_fixture(), 1)),
        vec![terminal_for(
            "lifecycle-1",
            GEN_A,
            TeardownOutcome::Destroyed,
        )],
    );
    let snapshot = snap(&[("lifecycle-1", entry.clone())]);
    let (_, verdict) = classified("lrd-lifecycle-1-vm", &snapshot, &blind(), NOW_10);
    assert_eq!(verdict, Verdict::Delete(DeleteReason::InterruptedRelease));
    assert_eq!(
        reclaim_reason(&entry, &blind(), NOW_10),
        Some(ReclaimReason::InterruptedRelease)
    );
}

#[test]
fn table_row_a_live_lease_wins_over_earlier_generations_records() {
    // Dual presence, shape 2 (id reuse): the lease names generation
    // B; only generation A has a record. The lease wins — those
    // earlier stragglers wait out the live run.
    let lease = lease_for("lifecycle-1", GEN_B, EXPIRES, Some(PIPELINE));
    let entry = run_entry(
        Some(snapshot_lease(lease, 1)),
        vec![terminal_for(
            "lifecycle-1",
            GEN_A,
            TeardownOutcome::Destroyed,
        )],
    );
    let snapshot = snap(&[("lifecycle-1", entry.clone())]);
    let (_, verdict) = classified("lrd-lifecycle-1-t-subj-7", &snapshot, &blind(), NOW_10);
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
    assert_eq!(reclaim_reason(&entry, &blind(), NOW_10), None);

    // But the fast path still fires for the CURRENT incarnation
    // (keyed on the lease's pipeline, so a reused id cannot misread
    // its predecessor's): terminal pipeline + no record of B.
    let (owner, verdict) = classified(
        "lrd-lifecycle-1-t-subj-7",
        &snapshot,
        &terminal_pipeline(),
        NOW_10,
    );
    assert_eq!(owner.as_deref(), Some("lifecycle-1"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::FastPath));
    assert_eq!(
        reclaim_reason(&entry, &terminal_pipeline(), NOW_10),
        Some(ReclaimReason::FastPath)
    );

    // And once the lease expires, the run is dead regardless of
    // which generations the records name.
    let (_, verdict) = classified("lrd-lifecycle-1-t-subj-7", &snapshot, &blind(), NOW_EXPIRED);
    assert_eq!(verdict, Verdict::Delete(DeleteReason::ExpiredLease));
}

#[test]
fn table_row_never_registered_keeps_and_reports_drift() {
    // The ownership boundary: the runner control VM parses as run
    // `runner` (tf shape) and the planted probe as run `unreg`; the
    // registry knows neither — KEEP + the drift set, never
    // auto-deleted.
    let snapshot = RegistrySnapshot::default();
    let classification = classify(
        &[
            instance_named("lrd-runner-vm"),
            disk_named("lrd-unreg-probe"),
        ],
        &snapshot,
        &blind(),
        NOW_10,
    );
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Keep(KeepReason::NeverRegistered)
    );
    assert_eq!(
        classification.entries[0].owner.as_ref().map(|o| o.route),
        Some(OwnerRoute::TfShape)
    );
    assert_eq!(
        classification.entries[1].verdict,
        Verdict::Keep(KeepReason::NeverRegistered)
    );
    assert_eq!(
        classification.entries[1].owner.as_ref().map(|o| o.route),
        Some(OwnerRoute::BarePrefix)
    );
    assert_eq!(classification.drift_run_ids, vec!["runner", "unreg"]);
}

#[test]
fn table_row_reserved_and_unparsable_names_keep() {
    let snapshot = RegistrySnapshot::default();
    // The legacy stack's reserved id, however it is reached.
    for name in ["lrd-ssh-poc-vm", "lrd-ssh-poc-t-subj-1"] {
        let (owner, verdict) = classified(name, &snapshot, &blind(), NOW_10);
        assert_eq!(owner.as_deref(), Some("ssh-poc"), "{name}");
        assert_eq!(verdict, Verdict::Keep(KeepReason::Reserved), "{name}");
    }
    // Unparsable: no lrd- prefix at all, an invalid run-id shape,
    // and a name with no segment past the prefix.
    for name in [
        "some-foreign-vm",
        "another-disk",
        "lrd-UP-vm",
        "lrd-foo-t--vm",
        "lrd-foo",
        "lrd-",
    ] {
        let (owner, verdict) = classified(name, &snapshot, &blind(), NOW_10);
        // The double-hyphen name still parses as run foo's subject
        // (reap's pinned behavior: not tf-shaped, so swept as the
        // subject shape); the others have no candidate at all.
        if name == "lrd-foo-t--vm" {
            assert_eq!(
                verdict,
                Verdict::Keep(KeepReason::NeverRegistered),
                "{name}"
            );
        } else {
            assert_eq!(verdict, Verdict::Keep(KeepReason::Unparsable), "{name}");
            assert!(owner.is_none(), "{name}: {owner:?}");
        }
    }
}

#[test]
fn the_hyphen_boundary_in_both_directions() {
    // Direction 1: run `foo` is live, so its whole subject namespace
    // `lrd-foo-t-` (which IS run `foo-t`'s bare prefix) is kept —
    // including names that could be `foo-t`'s.
    let foo = run_entry(
        Some(snapshot_lease(lease_for("foo", "g-foo", EXPIRES, None), 1)),
        Vec::new(),
    );
    let snapshot = snap(&[("foo", foo)]);
    let (owner, verdict) = classified("lrd-foo-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo"));
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));

    // Direction 2: run `foo-t` is live, so names under ITS prefix
    // are kept — including `foo`'s own subjects that fall inside it
    // (the reaper's both-directions exclusion, now lease-keyed).
    let foo_t = run_entry(
        Some(snapshot_lease(lease_for("foo-t", "g-ft", EXPIRES, None), 1)),
        Vec::new(),
    );
    let snapshot = snap(&[("foo-t", foo_t.clone())]);
    let (owner, verdict) = classified("lrd-foo-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo-t"));
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));
    // The nested subject: `foo-t`'s subject namespace contains it,
    // and the longest live match names `foo-t`, not the outer `foo`.
    let (owner, verdict) = classified("lrd-foo-t-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo-t"));
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));

    // A dead `foo` under a live `foo-t`: foo's own trio still dies
    // (the tf-shape parse is structural), but its subjects inside
    // `lrd-foo-t-` wait out the live run.
    let foo = run_entry(
        None,
        vec![terminal_for("foo", "g-foo", TeardownOutcome::Destroyed)],
    );
    let snapshot = snap(&[("foo", foo.clone()), ("foo-t", foo_t.clone())]);
    let (owner, verdict) = classified("lrd-foo-vm", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::TerminalRecord));
    let (owner, verdict) = classified("lrd-foo-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo-t"));
    assert_eq!(verdict, Verdict::Keep(KeepReason::LiveLease));

    // Both dead: the longest known candidate owns it, and either
    // way the verdict is DELETE.
    let foo_t = run_entry(
        None,
        vec![terminal_for("foo-t", "g-ft", TeardownOutcome::Destroyed)],
    );
    let snapshot = snap(&[("foo", foo), ("foo-t", foo_t)]);
    let (owner, verdict) = classified("lrd-foo-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo-t"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::TerminalRecord));

    // A dead `foo` with `foo-t` NEVER registered: the subject is
    // still foo's to sweep (the reaper's pinned residual: subjects
    // of a dead `<run>-t` are swept as the outer run's).
    let foo = run_entry(
        None,
        vec![terminal_for("foo", "g-foo", TeardownOutcome::Destroyed)],
    );
    let snapshot = snap(&[("foo", foo)]);
    let (owner, verdict) = classified("lrd-foo-t-subj-1", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::TerminalRecord));
}

#[test]
fn the_fast_path_dead_run_s_prefix_stops_protecting_names() {
    // The sharp case: `foo` is LIVE and `foo-t` is fast-path-dead
    // (unexpired lease, terminal pipeline, no record). The live set
    // EXCLUDES `foo-t` (its death is provable), so `foo`'s subject
    // `lrd-foo-t-x` resolves to `foo` and KEEPs — the fast path
    // never reaches through another live run's namespace — while
    // `foo-t`'s OWN trio deletes by its fast-path row.
    let foo = run_entry(
        Some(snapshot_lease(lease_for("foo", "g-foo", EXPIRES, None), 1)),
        Vec::new(),
    );
    let foo_t = run_entry(
        Some(snapshot_lease(
            lease_for("foo-t", "g-ft", EXPIRES, Some(PIPELINE)),
            2,
        )),
        Vec::new(),
    );
    let snapshot = snap(&[("foo", foo), ("foo-t", foo_t)]);
    let classification = classify(
        &[
            instance_named("lrd-foo-t-x"),
            instance_named("lrd-foo-t-vm"),
        ],
        &snapshot,
        &terminal_pipeline(),
        NOW_10,
    );
    assert_eq!(classification.live_run_ids, vec!["foo"]);
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Keep(KeepReason::LiveLease)
    );
    assert_eq!(
        classification.entries[0]
            .owner
            .as_ref()
            .map(|o| o.run_id.as_str()),
        Some("foo")
    );
    assert_eq!(
        classification.entries[1].verdict,
        Verdict::Delete(DeleteReason::FastPath)
    );
    assert_eq!(
        classification.entries[1].owner.as_ref().map(|o| o.route),
        Some(OwnerRoute::TfShape)
    );

    // Forge-blind, the same shape PACES: `foo-t` stays in the live
    // set (nothing proves it dead), so its prefix protects the name
    // and its own trio keeps until the TTL — cleanup degrades to the
    // wall-clock bound, never blocks.
    let classification = classify(
        &[
            instance_named("lrd-foo-t-x"),
            instance_named("lrd-foo-t-vm"),
        ],
        &snapshot,
        &blind(),
        NOW_10,
    );
    assert_eq!(classification.live_run_ids, vec!["foo", "foo-t"]);
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Keep(KeepReason::LiveLease)
    );
    assert_eq!(
        classification.entries[1].verdict,
        Verdict::Keep(KeepReason::LiveLease)
    );
}

#[test]
fn the_tf_shape_parse_is_structural_over_the_subject_parse() {
    // `lrd-foo-t-vm` is run `foo-t`'s dev VM by tf shape AND sits in
    // run `foo`'s subject namespace. The tf-shape parse wins
    // structurally (the reaper's guard 2): with `foo-t`
    // never-registered the name is DRIFT — kept and reported, the
    // conservative leak — even though `foo` is live and could have
    // (forbiddenly) named a subject `-vm`.
    let foo = run_entry(
        Some(snapshot_lease(lease_for("foo", "g-foo", EXPIRES, None), 1)),
        Vec::new(),
    );
    let snapshot = snap(&[("foo", foo.clone())]);
    let classification = classify(
        &[instance_named("lrd-foo-t-vm")],
        &snapshot,
        &blind(),
        NOW_10,
    );
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Keep(KeepReason::NeverRegistered)
    );
    assert_eq!(classification.drift_run_ids, vec!["foo-t"]);

    // With `foo-t` terminal, the same name is `foo-t`'s straggler
    // trio: DELETE (the reconcile sweep must reach the trio the
    // never-run destroy left behind).
    let foo_t = run_entry(
        None,
        vec![terminal_for("foo-t", "g-ft", TeardownOutcome::Destroyed)],
    );
    let snapshot = snap(&[("foo", foo), ("foo-t", foo_t)]);
    let (owner, verdict) = classified("lrd-foo-t-vm", &snapshot, &blind(), NOW_10);
    assert_eq!(owner.as_deref(), Some("foo-t"));
    assert_eq!(verdict, Verdict::Delete(DeleteReason::TerminalRecord));
}

#[test]
fn an_unparseable_expiry_keeps_the_run_live_and_is_flagged() {
    let lease = lease_for("lifecycle-1", GEN_A, "not-a-timestamp", Some(PIPELINE));
    let entry = run_entry(Some(snapshot_lease(lease, 1)), Vec::new());
    let snapshot = snap(&[("lifecycle-1", entry.clone())]);
    // Forge blind: a lease nobody can prove expired KEEPs
    // (conservative), flagged loudly for the report — once per RUN
    // however many of its resources the listing carried.
    let classification = classify(
        &[
            instance_named("lrd-lifecycle-1-vm"),
            instance_named("lrd-lifecycle-1-t-subj-7"),
            disk_named("lrd-lifecycle-1-stray"),
        ],
        &snapshot,
        &blind(),
        NOW_10,
    );
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Keep(KeepReason::LiveLease)
    );
    assert_eq!(
        classification.unparseable_expiry_leases,
        vec!["lifecycle-1"]
    );
    assert_eq!(classification.live_run_ids, vec!["lifecycle-1"]);
    // The reclaim gate is equally conservative.
    assert_eq!(reclaim_reason(&entry, &blind(), NOW_10), None);
    // The fast path needs no expiry proof — only the pipeline
    // verdict — so it still fires for the same run.
    let classification = classify(
        &[instance_named("lrd-lifecycle-1-vm")],
        &snapshot,
        &terminal_pipeline(),
        NOW_10,
    );
    assert_eq!(
        classification.entries[0].verdict,
        Verdict::Delete(DeleteReason::FastPath)
    );
}

#[test]
fn live_run_ids_derives_the_live_set_from_the_registry() {
    let live = run_entry(
        Some(snapshot_lease(lease_for("live-1", "g", EXPIRES, None), 1)),
        Vec::new(),
    );
    let fast_dead = run_entry(
        Some(snapshot_lease(
            lease_for("fast-1", "g", EXPIRES, Some(PIPELINE)),
            2,
        )),
        Vec::new(),
    );
    let expired = run_entry(
        Some(snapshot_lease(lease_for("old-1", "g", CREATED, None), 3)),
        Vec::new(),
    );
    // Id reuse: the lease names g2; only g1 has a record — the lease
    // wins, so the run is live.
    let reuse = run_entry(
        Some(snapshot_lease(
            lease_for("shadow-1", "g2", EXPIRES, None),
            4,
        )),
        vec![terminal_for("shadow-1", "g1", TeardownOutcome::Destroyed)],
    );
    // An interrupted release: the lease is shadowed by its own
    // record — dead, its stragglers deletable now.
    let interrupted = run_entry(
        Some(snapshot_lease(lease_for("inter-1", "g", EXPIRES, None), 5)),
        vec![terminal_for("inter-1", "g", TeardownOutcome::Destroyed)],
    );
    let historical = run_entry(
        None,
        vec![terminal_for("hist-1", "g", TeardownOutcome::Destroyed)],
    );
    let snapshot = snap(&[
        ("live-1", live),
        ("fast-1", fast_dead),
        ("old-1", expired),
        ("shadow-1", reuse),
        ("inter-1", interrupted),
        ("hist-1", historical),
    ]);
    // Forge blind: everything unexpired and unshadowed is live,
    // including the fast-path candidate (nothing proves it dead).
    assert_eq!(
        live_run_ids(&snapshot, &blind(), NOW_10),
        vec!["fast-1", "live-1", "shadow-1"]
    );
    // The fast path removes the provably-gone run from the live set.
    assert_eq!(
        live_run_ids(&snapshot, &terminal_pipeline(), NOW_10),
        vec!["live-1", "shadow-1"]
    );
}

// --- the real subprocess adapter, via a PATH-injected fake gcloud ---

/// A fake `gcloud` (the iap-ssh test pattern) implementing the
/// storage verb family over a directory: `objects/` holds the
/// visible object tree, `gens/` the parallel per-key generation
/// tree, `counter` the monotonically increasing generation source.
/// Both sidecar trees live OUTSIDE `objects/runs/`, so the prefix
/// listing sees only the registry's own objects.
struct FakeGcloudStorageBin {
    dir: tempfile::TempDir,
}

impl FakeGcloudStorageBin {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("objects")).unwrap();
        std::fs::create_dir_all(dir.path().join("gens")).unwrap();
        let script = dir.path().join("gcloud");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 ROOT={root}\n\
                 printf '%s\\n' \"$@\" >> $ROOT/argv\n\
                 url=\n\
                 for arg in \"$@\"; do\n\
                 case \"$arg\" in gs://*) url=\"$arg\";; esac\n\
                 done\n\
                 key=${{url#gs://test-bucket/}}\n\
                 case \"$2\" in\n\
                 cp)\n\
                 cat > $ROOT/newbody\n\
                 if [ -f \"$ROOT/objects/$key\" ]; then exit 1; fi\n\
                 mkdir -p \"$(dirname \"$ROOT/objects/$key\")\" \"$(dirname \"$ROOT/gens/$key\")\"\n\
                 mv $ROOT/newbody \"$ROOT/objects/$key\"\n\
                 gen=$(( $(cat $ROOT/counter 2>/dev/null || echo 0) + 1 ))\n\
                 echo \"$gen\" > $ROOT/counter\n\
                 echo \"$gen\" > \"$ROOT/gens/$key\"\n\
                 exit 0\n\
                 ;;\n\
                 cat)\n\
                 if [ -f \"$ROOT/objects/$key\" ]; then cat \"$ROOT/objects/$key\"; exit 0; fi\n\
                 exit 1\n\
                 ;;\n\
                 ls)\n\
                 if [ -f $ROOT/fail-ls ]; then echo 'CommandError: injected' >&2; exit 3; fi\n\
                 case \"$url\" in\n\
                 */) find \"$ROOT/objects/${{key}}\" -type f 2>/dev/null | sed \"s|^$ROOT/objects/|gs://test-bucket/|\" | sort\n\
                 exit 0\n\
                 ;;\n\
                 *) if [ -f \"$ROOT/objects/$key\" ]; then echo \"$url\"; exit 0; fi\n\
                 exit 1\n\
                 ;;\n\
                 esac\n\
                 ;;\n\
                 objects)\n\
                 if [ -f \"$ROOT/gens/$key\" ]; then\n\
                 printf '{{\"name\": \"%s\", \"generation\": \"%s\"}}\\n' \"$url\" \"$(cat \"$ROOT/gens/$key\")\"\n\
                 exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
                 rm)\n\
                 prematch=\n\
                 for arg in \"$@\"; do\n\
                 case \"$arg\" in --if-generation-match=*) prematch=${{arg#--if-generation-match=}};; esac\n\
                 done\n\
                 cur=$(cat \"$ROOT/gens/$key\" 2>/dev/null || echo missing)\n\
                 if [ \"$cur\" = \"$prematch\" ]; then rm -f \"$ROOT/objects/$key\" \"$ROOT/gens/$key\"; exit 0; fi\n\
                 exit 1\n\
                 ;;\n\
                 *) exit 1;;\n\
                 esac\n",
                root = dir.path().display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir }
    }

    /// Make every subsequent `ls` fail (a broken gcloud), so the
    /// fail-closed listing rule is exercised through the real
    /// subprocess path.
    fn fail_ls(&self) {
        std::fs::write(self.dir.path().join("fail-ls"), "").unwrap();
    }

    fn path(&self) -> String {
        format!("{}:/bin:/usr/bin", self.dir.path().display())
    }

    fn argv_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn gcloud_storage_round_trips_the_lease_protocol_through_real_subprocesses() {
    let fake = FakeGcloudStorageBin::new();
    let path = fake.path();
    let mut store = registry::GcloudStorage::new("test-bucket", &path);

    // Acquire: the precondition-0 create through cp-from-stdin.
    acquire(&mut store, &lease_fixture()).unwrap();
    assert!(
        fake.argv_log()
            .contains(&"--if-generation-match=0".to_string()),
        "{:?}",
        fake.argv_log()
    );

    // The 412 on the second create, state-verified.
    let mut racer = lease_fixture();
    racer.generation = GEN_B.to_string();
    assert!(matches!(
        acquire(&mut store, &racer),
        Err(AcquireError::Held { .. })
    ));

    // The lease reads back with its object generation.
    let snapshot = load(&mut store).unwrap();
    let lease = snapshot.run("lifecycle-1").unwrap().lease.clone().unwrap();
    assert_eq!(lease.lease, lease_fixture());
    assert_eq!(lease.object_generation, 1);

    // The listing enumerates lease and records keys.
    let mut listing = store.list(registry::RUNS_PREFIX).unwrap();
    listing.retain(|key| key == &lease_key("lifecycle-1"));
    assert_eq!(listing, vec![lease_key("lifecycle-1")]);

    // Release: record-first, then the preconditioned delete.
    let outcome = release(
        &mut store,
        "lifecycle-1",
        GEN_A,
        TeardownOutcome::Destroyed,
        "2026-12-05T10:12:00Z",
    )
    .unwrap();
    assert_eq!(outcome, ReleaseOutcome::Released);
    let snapshot = load(&mut store).unwrap();
    assert!(snapshot.run("lifecycle-1").unwrap().lease.is_none());
    assert_eq!(snapshot.run("lifecycle-1").unwrap().records.len(), 1);

    // The tombstone frees the id: the next precondition-0 create
    // wins through the real subprocess path too.
    let mut replacement = lease_fixture();
    replacement.generation = GEN_B.to_string();
    acquire(&mut store, &replacement).unwrap();

    // A stale delete under the wrong generation is FENCED, not an
    // error — and deletes nothing: the replacement lease survives.
    let replacement_generation = load(&mut store)
        .unwrap()
        .run("lifecycle-1")
        .and_then(|entry| entry.lease.clone())
        .unwrap()
        .object_generation;
    assert_eq!(
        store
            .delete_if_generation(&lease_key("lifecycle-1"), replacement_generation + 99)
            .unwrap(),
        DeleteOutcome::Fenced
    );
    assert_eq!(
        store
            .get_with_generation(&lease_key("lifecycle-1"))
            .unwrap()
            .unwrap()
            .generation,
        replacement_generation
    );
    // A delete of an absent object is fenced too (the concurrent
    // winner shape).
    assert_eq!(
        store.delete_if_generation("runs/nobody/lease", 1).unwrap(),
        DeleteOutcome::Fenced
    );

    // An absent get is None (the cat failure verified by ls).
    assert_eq!(store.get("runs/nobody/lease").unwrap(), None);
}

#[test]
fn gcloud_storage_maps_real_subprocess_failures_to_errors() {
    let fake = FakeGcloudStorageBin::new();
    fake.fail_ls();
    let path = fake.path();
    let mut store = registry::GcloudStorage::new("test-bucket", &path);
    // A failing listing is a hard error (fail-closed), never an
    // empty registry: an incomplete snapshot must not drive
    // deletions.
    let err = store.list(registry::RUNS_PREFIX).unwrap_err();
    assert_eq!(err.step, "list");
    assert!(err.message.contains("exited"), "{}", err.message);
}

#[test]
fn gcloud_storage_labels_spawn_failures_with_the_calling_step() {
    // A gcloud that cannot even be SPAWNED (an empty PATH) must
    // report the failing operation's step — the label the
    // fail-closed path prints while debugging. The nonzero-exit
    // labeling is pinned by the other adapter tests; this pins the
    // spawn-failure leg, where the step label and the trait method
    // are otherwise easy to desynchronize.
    let mut store = registry::GcloudStorage::new("test-bucket", "/nonexistent-lrd-test-path");
    let err = store.list(registry::RUNS_PREFIX).unwrap_err();
    assert_eq!(err.step, "list");
    assert!(err.message.contains("failed to run gcloud"), "{err}");
    let err = store.create_if_absent("runs/foo/lease", "{}").unwrap_err();
    assert_eq!(err.step, "create");
}
