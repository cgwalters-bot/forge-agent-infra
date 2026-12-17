//! Integration tests for the `reap` subcommand (the vm-launcher's
//! teardown half, work item #7 phase 1 slice 3): the pure parts per
//! the worker testing contract — argument parsing, the prefix
//! derivation, the tf-shape parse and the cross-run guard stack,
//! argv construction, gcloud JSON parsing, report rendering, and the
//! sweep driver's contracts (dry-run gating, instance-before-disk
//! ordering, not-found tolerance, per-resource failure isolation,
//! cross-run exclusion, the scan-error downgrade, and the
//! fail-closed listing refusal) over
//! fake [`lrd::reap::GceCompute`]/[`lrd::reap::LiveRunScan`]
//! implementations. The real subprocess adapter is driven through a
//! PATH-injected fake `gcloud` (the iap-ssh pattern); live behavior
//! is verified by real dry runs against the project.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use lrd::reap::{
    self, GceCompute, ListedResource, Listing, LiveRunScan, ReapArgs, ReapError, ReapParseError,
    ResourceKind, SweepDecision, SweepOutcome, TF_MANAGED_SUFFIXES, format_report_lines,
    gcloud_delete_argv, gcloud_list_argv, parse_args, parse_listed, resolve_project, run_reap,
    run_sweep,
};
use lrd::resolve;

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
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
        creation_timestamp: Some("2026-12-01T10:00:00.000-08:00".to_string()),
    }
}

// --- argument parsing ---

#[test]
fn parse_args_takes_run_id_project_and_apply() {
    assert_eq!(
        parse_args(&owned(&["mr123-p456"])).unwrap(),
        ReapArgs {
            run_id: "mr123-p456".to_string(),
            project: None,
            apply: false,
        }
    );
    // Flags compose in any position; --apply never takes a value.
    for args in [
        vec!["--apply", "mr123-p456"],
        vec!["mr123-p456", "--apply"],
        vec!["--project", "other-proj", "mr123-p456", "--apply"],
    ] {
        let parsed = parse_args(&owned(&args)).unwrap();
        assert!(parsed.apply, "{args:?}");
        assert_eq!(parsed.run_id, "mr123-p456", "{args:?}");
    }
    assert_eq!(
        parse_args(&owned(&["--project", "other-proj", "mr123-p456"]))
            .unwrap()
            .project
            .as_deref(),
        Some("other-proj")
    );
    // Repeated --apply is idempotent, not an error (the destroy
    // --force precedent: defensive scripting is not punished).
    assert!(
        parse_args(&owned(&["--apply", "--apply", "mr123-p456"]))
            .unwrap()
            .apply
    );
}

#[test]
fn parse_args_refuses_bad_input() {
    assert_eq!(
        parse_args(&owned(&["-h"])).unwrap_err(),
        ReapParseError::HelpRequested
    );
    assert_eq!(
        parse_args(&owned(&["--help"])).unwrap_err(),
        ReapParseError::HelpRequested
    );
    assert_eq!(parse_args(&[]).unwrap_err(), ReapParseError::RunIdRequired);
    assert_eq!(
        parse_args(&owned(&["Bad!"])).unwrap_err(),
        ReapParseError::InvalidRunId("Bad!".to_string())
    );
    let long = "x".repeat(resolve::MAX_RUN_ID_LEN + 1);
    assert_eq!(
        parse_args(&owned(&[&long])).unwrap_err(),
        ReapParseError::RunIdTooLong(long)
    );
    // Exactly one positional run id.
    assert_eq!(
        parse_args(&owned(&["a", "b"])).unwrap_err(),
        ReapParseError::UnexpectedArgument("b".to_string())
    );
    // Unknown flags, including a --project value that looks like one.
    assert_eq!(
        parse_args(&owned(&["--bogus", "a"])).unwrap_err(),
        ReapParseError::UnknownArgument("--bogus".to_string())
    );
    assert_eq!(
        parse_args(&owned(&["--project", "--zone", "a"])).unwrap_err(),
        ReapParseError::UnknownArgument("--zone".to_string())
    );
    assert_eq!(
        parse_args(&owned(&["--project"])).unwrap_err(),
        ReapParseError::MissingValue("--project")
    );
    assert_eq!(
        parse_args(&owned(&["--project", "p", "--project", "q", "a"])).unwrap_err(),
        ReapParseError::DuplicateProject
    );
}

// --- the reserved run id (the worker-suite refusal pin, SF1) ---

#[test]
fn reap_refuses_the_reserved_ssh_poc_run_id() {
    // `lrd reap ssh-poc` would sweep the reference stack's
    // GCP names under a second teardown authority — the same
    // reservation `lrd destroy` enforces. The refusal fires before
    // any filesystem or subprocess work (the GitLab token
    // resolution included), so it is testable directly; a refactor
    // dropping the checked_run_id wiring must fail HERE.
    for apply in [false, true] {
        let e = run_reap(&ReapArgs {
            run_id: "ssh-poc".to_string(),
            project: None,
            apply,
        })
        .unwrap_err();
        assert!(e.to_string().contains("reserved"), "{e}");
        assert!(
            e.to_string()
                .contains("reserved for the checked-in reference stack"),
            "{e}"
        );
    }
}

// --- prefix derivation and the cross-run guard stack ---

#[test]
fn sweep_prefix_is_the_disjoint_subject_namespace() {
    // The sweep prefix is the resolver prefix plus the `t-` subject
    // segment — the SAME string the launcher's IAM condition grants
    // (infra/ssh-poc/main.tf, `${var.prefix}t-`): one namespace,
    // shared by the fence and the sweep, so they can never drift.
    // It extends the resolver prefix (every subject is a run
    // resource) but is strictly narrower: the tf trio sits outside
    // it, which is the whole point of round 6.
    for run_id in ["abc", "mr123-p456", "e2e4", "job123456"] {
        assert_eq!(
            reap::subject_prefix(run_id),
            format!("lrd-{run_id}-t-"),
            "run id {run_id}"
        );
        assert!(
            reap::subject_prefix(run_id).starts_with(&resolve::resource_prefix(run_id)),
            "run id {run_id}: the subject namespace must extend the resolver prefix"
        );
    }
}

#[test]
fn subject_namespace_is_disjoint_from_tf_names_by_construction() {
    // THE mechanical disjointness proof (the round-6 ruling on
    // sol's HIGH 6): for every tf-managed instance/disk name shape
    // and every cross-run shape, the `-t-` sweep prefix cannot
    // match. The launcher's IAM condition carries the same string,
    // so the fence cannot match them either.
    //
    // Own-run trio: no tf instance/disk name matches the run's own
    // subject namespace, whatever the run id's shape — the namespace
    // alone excludes the trio, BEFORE any exclusion list or tf-shape
    // parse is consulted (a suffix beginning `t-` is the only way
    // in, and no tf suffix does).
    for run_id in ["abc", "mr123-p456", "e2e4", "x-y-z", "foo-t"] {
        let subject_ns = reap::subject_prefix(run_id);
        for suffix in TF_MANAGED_SUFFIXES {
            let tf_name = format!("lrd-{run_id}-{suffix}");
            assert!(
                !tf_name.starts_with(&subject_ns),
                "{tf_name} must not match the subject namespace {subject_ns} — \
                 the tf trio is unreachable by construction"
            );
        }
    }
    // The construction stated as data: no tf suffix starts a subject
    // name. A tf rename that breaks this fails HERE, not as a
    // launcher armed against its own environment.
    for suffix in TF_MANAGED_SUFFIXES {
        assert!(
            !suffix.starts_with("t-"),
            "tf suffix {suffix:?} starts with `t-` — tf-managed names would \
             fall inside the subject namespace"
        );
    }
    // Cross-run shapes: a tf name of run X falls inside run R's
    // subject namespace only when X starts with `<R>-t` (the
    // boundary collision); every OTHER cross-run shape is
    // namespace-excluded, and the boundary shapes are excluded by
    // the tf-shape guard instead — both directions proven here.
    for (swept, other) in [
        ("foo", "foo-2"),
        ("foo", "bar"),
        ("foo-2", "foo"),
        ("abc", "abcd"),
        ("foo", "foo-t"),
        ("foo", "foo-t-bar"),
    ] {
        let subject_ns = reap::subject_prefix(swept);
        for suffix in TF_MANAGED_SUFFIXES {
            let tf_name = format!("lrd-{other}-{suffix}");
            if tf_name.starts_with(&subject_ns) {
                assert_eq!(
                    reap::sweep_decision(&tf_name, swept, &[]),
                    SweepDecision::OtherRunTf(other.to_string()),
                    "{tf_name} sits inside {subject_ns} (run {other} starts with \
                     `{swept}-t`) — the tf-shape guard must exclude it"
                );
            } else {
                assert_eq!(
                    reap::sweep_decision(&tf_name, swept, &[]),
                    SweepDecision::NoMatch,
                    "{tf_name} vs {subject_ns}"
                );
            }
        }
    }
}

#[test]
fn launcher_condition_carries_the_subject_namespace() {
    // The fence and the sweep must share ONE namespace: the tf
    // condition's expression carries `${var.prefix}t-` on BOTH arms
    // (instances and disks). This reads the actual tf source (the
    // buildenv CATALOG_PATH pattern, not a mirrored copy), so a
    // condition edit that drifts from the reaper — either direction:
    // the old whole-`lrd-<run>-` prefix, or some new segment —
    // fails HERE.
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("infra/ssh-poc/main.tf");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert!(
        text.contains("instances/${var.prefix}t-"),
        "the vm-launcher condition's instances arm must carry the subject \
         namespace `${{var.prefix}}t-` (reap::subject_prefix)"
    );
    assert!(
        text.contains("disks/${var.prefix}t-"),
        "the vm-launcher condition's disks arm must carry the subject \
         namespace `${{var.prefix}}t-` (reap::subject_prefix)"
    );
}

/// Every tf instance/disk-naming template in infra/ssh-poc, as data:
/// each `google_compute_instance` names its resource
/// `${var.prefix}<suffix>` (var.prefix = `lrd-<run-id>-`), and its
/// boot disk (`initialize_params` with no disk name) takes the
/// instance's name. Mirrors the `SA_ID_SUFFIXES` pattern in
/// resolve.rs: a tf rename fails HERE instead of a live sweep
/// deleting a tf-managed VM.
const TF_INSTANCE_TEMPLATES: &[(&str, &str)] = &[
    ("google_compute_instance.dev (infra/ssh-poc/main.tf)", "vm"),
    (
        "google_compute_instance.target (infra/ssh-poc/main.tf)",
        "target-1",
    ),
    (
        "google_compute_instance.appliance (infra/ssh-poc/appliance.tf)",
        "appliance",
    ),
];

#[test]
fn tf_managed_suffixes_match_the_tf_instance_templates() {
    // Every tf instance template is excluded...
    for (resource, suffix) in TF_INSTANCE_TEMPLATES {
        assert!(
            TF_MANAGED_SUFFIXES.contains(suffix),
            "{resource}: tf names its instance lrd-<run-id>-{suffix} but \
             TF_MANAGED_SUFFIXES does not exclude it — the reaper would sweep \
             a tf-managed resource tofu destroy owns"
        );
    }
    // ...and the exclusion list carries nothing stale (an entry with
    // no tf resource behind it would silently narrow the sweep).
    for suffix in TF_MANAGED_SUFFIXES {
        assert!(
            TF_INSTANCE_TEMPLATES.iter().any(|(_, s)| *s == suffix),
            "TF_MANAGED_SUFFIXES carries {suffix:?} which matches no known tf \
             instance template — stale entry?"
        );
    }
}

#[test]
fn sweep_decision_is_the_cross_run_guard_stack() {
    // (name, swept run id, live runs, expected) — the trust-relevant
    // table. The sweep prefix is the DISJOINT SUBJECT NAMESPACE
    // `lrd-<run>-t-`; run ids may contain hyphens, so a run whose id
    // starts with `<run>-t` (e.g. `foo-t`) has its environment
    // inside it — the tf-shape and live-run guards, not the
    // namespace alone, are the isolation there.
    for (name, run_id, live, expected) in [
        // Guard 1: outside the subject namespace — never swept. This
        // includes the run's OWN tf trio (the round-6 disjointness:
        // no tf name carries a `t-` segment after the run id), the
        // stem-sharing-but-not-matching shapes, and every other
        // run's environment.
        ("lrd-runner-vm", "foo", &[][..], SweepDecision::NoMatch),
        ("lrd-foo", "foo", &[], SweepDecision::NoMatch),
        ("lrd-abd-t-x", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-vm", "foo", &[], SweepDecision::NoMatch),
        // `target-1` shares the `lrd-foo-t` stem but not the
        // namespace: the `-` after `t` is load-bearing.
        ("lrd-foo-target-1", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-appliance", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-t", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-ta-subj", "foo", &[], SweepDecision::NoMatch),
        // Another run's environment, trio AND subjects, outside the
        // namespace: `reap foo` never even matches run `foo-2`'s
        // resources (the pre-round-6 hyphen-continuation hazard is
        // gone with the namespace).
        ("lrd-foo-2-vm", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-2-target-1", "foo", &[], SweepDecision::NoMatch),
        ("lrd-foo-2-appliance", "foo", &[], SweepDecision::NoMatch),
        (
            "lrd-foo-2-t-subj",
            "foo",
            &["foo-2".to_string()],
            SweepDecision::NoMatch,
        ),
        // Guard 2 (the tf-shape parse, defense in depth kept after
        // round 6 — and load-bearing at the `-t` id boundary): a
        // tf-shaped name INSIDE the namespace parses as another
        // run's tf resource and is excluded STRUCTURALLY, live or
        // dead. `lrd-foo-t-vm` is run `foo-t`'s dev VM — or run
        // foo's agent coincidentally naming a subject with a tf
        // suffix; conservative either way.
        (
            "lrd-foo-t-vm",
            "foo",
            &[],
            SweepDecision::OtherRunTf("foo-t".to_string()),
        ),
        (
            "lrd-foo-t-target-1",
            "foo",
            &[],
            SweepDecision::OtherRunTf("foo-t".to_string()),
        ),
        (
            "lrd-foo-t-appliance",
            "foo",
            &[],
            SweepDecision::OtherRunTf("foo-t".to_string()),
        ),
        // ...even when the tf-shape run id only exists as a shape
        // (run foo-t-bar not in the live set — dead or never
        // dispatched)...
        (
            "lrd-foo-t-bar-vm",
            "foo",
            &[],
            SweepDecision::OtherRunTf("foo-t-bar".to_string()),
        ),
        // ...and the tf shape wins over the live prefix (more
        // specific: it names the structural reason).
        (
            "lrd-foo-t-vm",
            "foo",
            &["foo-t".to_string()],
            SweepDecision::OtherRunTf("foo-t".to_string()),
        ),
        // Guard 3: another LIVE run's prefix — excluded while that
        // run lives. Only a run whose id starts with `<run>-t` can
        // own names inside the namespace: `foo-t`'s resource prefix
        // `lrd-foo-t-` IS run `foo`'s subject namespace.
        (
            "lrd-foo-t-t-subj",
            "foo",
            &["foo-t".to_string()],
            SweepDecision::OtherRunLive("foo-t".to_string()),
        ),
        // The LONGEST matching live prefix names the most specific
        // owner.
        (
            "lrd-foo-t-bar-t-subj",
            "foo",
            &["foo-t".to_string(), "foo-t-bar".to_string()],
            SweepDecision::OtherRunLive("foo-t-bar".to_string()),
        ),
        // The swept run's own id in the live set is not "another"
        // run (its dispatch is often still nominally live while its
        // own after_script reaps).
        (
            "lrd-foo-t-subj",
            "foo",
            &["foo".to_string()],
            SweepDecision::Sweep,
        ),
        // The EXACT boundary, conservative both ways: while a run
        // named exactly `<run>-t` is live, its resource prefix IS
        // the swept subject namespace, so even the swept run's OWN
        // subjects are excluded (ambiguous boundary — fail safe;
        // the dispatch guard refuses the concurrent pair).
        (
            "lrd-foo-t-subj",
            "foo",
            &["foo-t".to_string()],
            SweepDecision::OtherRunLive("foo-t".to_string()),
        ),
        // Guard 4: what remains is swept — the run's own
        // agent-created subjects...
        ("lrd-foo-t-subj", "foo", &[], SweepDecision::Sweep),
        ("lrd-foo-t-subj-2", "foo", &[], SweepDecision::Sweep),
        ("lrd-foo-t-disk-1", "foo", &[], SweepDecision::Sweep),
        // ...INCLUDING a dead `-t`-boundary run's subjects (run
        // foo-t-bar's leftovers with foo-t-bar absent from the live
        // set — the documented residual: they are orphans nothing
        // else owns).
        ("lrd-foo-t-bar-t-subj", "foo", &[], SweepDecision::Sweep),
        ("lrd-foo-t-2-t-subj", "foo", &[], SweepDecision::Sweep),
        // Not tf-shaped: the run-id part must be VALID (an invalid
        // part means the name merely resembles the tf shape — swept,
        // the launcher's own namespace discipline could not have
        // created it for another run).
        ("lrd-foo-t--vm", "foo", &[], SweepDecision::Sweep),
        ("lrd-foo-t-UP-vm", "foo", &[], SweepDecision::Sweep),
    ] {
        assert_eq!(
            reap::sweep_decision(name, run_id, live),
            expected,
            "name {name} run {run_id} live {live:?}"
        );
    }
}

// --- argv construction ---

#[test]
fn gcloud_argv_is_exact() {
    let vm = instance("lrd-abc-vm-2");
    assert_eq!(
        gcloud_list_argv(ResourceKind::Instance, "REPLACE_ME_PROJECT"),
        vec![
            "gcloud",
            "compute",
            "instances",
            "list",
            "--project",
            "REPLACE_ME_PROJECT",
            "--format=json",
        ]
    );
    assert_eq!(
        gcloud_list_argv(ResourceKind::Disk, "REPLACE_ME_PROJECT"),
        vec![
            "gcloud",
            "compute",
            "disks",
            "list",
            "--project",
            "REPLACE_ME_PROJECT",
            "--format=json",
        ]
    );
    assert_eq!(
        gcloud_delete_argv(&vm, "REPLACE_ME_PROJECT"),
        vec![
            "gcloud",
            "compute",
            "instances",
            "delete",
            "lrd-abc-vm-2",
            "--zone",
            "us-east1-b",
            "--project",
            "REPLACE_ME_PROJECT",
            "--quiet",
        ]
    );
    // The disk argv targets the disks collection.
    assert_eq!(
        gcloud_delete_argv(&disk("lrd-abc-d1"), "REPLACE_ME_PROJECT"),
        vec![
            "gcloud",
            "compute",
            "disks",
            "delete",
            "lrd-abc-d1",
            "--zone",
            "us-east1-b",
            "--project",
            "REPLACE_ME_PROJECT",
            "--quiet",
        ]
    );
}

// --- gcloud list JSON parsing ---

#[test]
fn parse_listed_reads_the_gcloud_shape() {
    // The shape gcloud compute instances/disks list --format=json
    // actually returns (verified against the live project): name,
    // zone as a fully-qualified URL, RFC3339 creationTimestamp.
    let json: serde_json::Value = serde_json::from_str(
        r#"[
            {
                "name": "lrd-abc-vm-2",
                "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b",
                "creationTimestamp": "2026-11-24T10:37:17.764-08:00"
            },
            {
                "name": "lrd-runner-vm",
                "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-c"
            }
        ]"#,
    )
    .unwrap();
    let (resources, malformed) = parse_listed(ResourceKind::Instance, &json);
    assert_eq!(malformed, 0);
    assert_eq!(
        resources,
        vec![
            ListedResource {
                kind: ResourceKind::Instance,
                name: "lrd-abc-vm-2".to_string(),
                zone: "us-east1-b".to_string(),
                creation_timestamp: Some("2026-11-24T10:37:17.764-08:00".to_string()),
            },
            ListedResource {
                kind: ResourceKind::Instance,
                name: "lrd-runner-vm".to_string(),
                zone: "us-east1-c".to_string(),
                // A missing timestamp is display-only degradation,
                // not a malformed entry.
                creation_timestamp: None,
            },
        ]
    );
}

#[test]
fn parse_listed_counts_malformed_entries() {
    for (doc, expected_malformed) in [
        // Missing name.
        (r#"[{"zone": "https://x/zones/z"}]"#, 1),
        // Missing zone.
        (r#"[{"name": "n"}]"#, 1),
        // A zone that is not a URL: a format change, not a zone.
        (r#"[{"name": "n", "zone": "us-east1-b"}]"#, 1),
        (r#"[{"name": "n", "zone": "https://x/notzones/z"}]"#, 1),
        // Two good, one bad.
        (
            r#"[
                {"name": "a", "zone": "https://x/zones/z"},
                {"name": "b", "zone": "https://x/zones/z"},
                {"no": "name"}
            ]"#,
            1,
        ),
        // A non-array document is one malformed thing, never a
        // silently empty sweep.
        ("null", 1),
        ("{}", 1),
    ] {
        let json: serde_json::Value = serde_json::from_str(doc).unwrap();
        let (resources, malformed) = parse_listed(ResourceKind::Disk, &json);
        assert_eq!(malformed, expected_malformed, "doc {doc}");
        assert_eq!(
            resources.len() + malformed,
            json.as_array().map_or(1, std::vec::Vec::len),
            "doc {doc}"
        );
    }
    // The empty project.
    let (resources, malformed) = parse_listed(ResourceKind::Disk, &serde_json::json!([]));
    assert_eq!((resources.len(), malformed), (0, 0));
}

// --- project resolution ---

#[test]
fn project_resolution_order_is_flag_then_tfvars_then_default() {
    for (flag, tfvars, expected) in [
        (None, None, "REPLACE_ME_PROJECT"),
        (None, Some("from-tfvars"), "from-tfvars"),
        (Some("explicit"), None, "explicit"),
        (Some("explicit"), Some("from-tfvars"), "explicit"),
    ] {
        assert_eq!(
            resolve_project(flag, tfvars),
            expected,
            "flag {flag:?} tfvars {tfvars:?}"
        );
    }
}

// --- the sweep driver, over fake GceCompute / LiveRunScan ---

/// A fake GCE surface: canned listings that mutate on delete (so a
/// re-list reflects deletion), plus recordings of every delete call.
struct FakeGce {
    live: Vec<ListedResource>,
    deletes: Vec<(ResourceKind, String)>,
    /// (name, zone) pairs whose gcloud delete FAILS while the
    /// resource remains listed: a real failure.
    fail_delete: Vec<(String, String)>,
    /// (name, zone) pairs whose gcloud delete FAILS and the resource
    /// vanishes anyway: the concurrent-deletion (not-found)
    /// tolerance case.
    vanish_on_delete: Vec<(String, String)>,
    /// Kinds whose listing fails outright.
    fail_listing: Vec<ResourceKind>,
    /// Malformed entries to report per listing.
    malformed: usize,
}

/// The delete-targeting key: instance/disk names are unique per
/// zone, not project, so a delete (and a simulated failure of one)
/// targets the (name, zone) pair.
fn key(resource: &ListedResource) -> (String, String) {
    (resource.name.clone(), resource.zone.clone())
}

impl FakeGce {
    fn with(live: Vec<ListedResource>) -> Self {
        Self {
            live,
            deletes: Vec::new(),
            fail_delete: Vec::new(),
            vanish_on_delete: Vec::new(),
            fail_listing: Vec::new(),
            malformed: 0,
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
            malformed_skipped: self.malformed,
        })
    }

    fn delete(&mut self, resource: &ListedResource) -> Result<(), ReapError> {
        self.deletes.push((resource.kind, resource.name.clone()));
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

/// A fake [`LiveRunScan`]: canned ids or a simulated failure.
struct FakeScan {
    ids: Vec<String>,
    fail: bool,
}

impl LiveRunScan for FakeScan {
    fn live_run_ids(&mut self) -> Result<Vec<String>, ReapError> {
        if self.fail {
            Err(ReapError::new("live-run scan", "simulated scan failure"))
        } else {
            Ok(self.ids.clone())
        }
    }
}

fn no_scan() -> Option<Box<dyn LiveRunScan>> {
    None
}

fn scan(ids: &[&str]) -> Box<dyn LiveRunScan> {
    Box::new(FakeScan {
        ids: ids.iter().map(|s| (*s).to_string()).collect(),
        fail: false,
    })
}

fn failing_scan() -> Box<dyn LiveRunScan> {
    Box::new(FakeScan {
        ids: Vec::new(),
        fail: true,
    })
}

/// A realistic mixed project for one run id `abc`: the tf-managed
/// trio, an agent-created subject instance + standalone disk, and
/// other runs'/stacks' resources.
fn mixed_project() -> Vec<ListedResource> {
    vec![
        instance("lrd-abc-vm"),
        instance("lrd-abc-target-1"),
        instance("lrd-abc-appliance"),
        instance("lrd-abc-t-subj-7"),
        disk("lrd-abc-vm"),
        disk("lrd-abc-t-disk-2"),
        instance("lrd-runner-vm"),
        instance("lrd-other-run-vm"),
        disk("lrd-runner-vm"),
    ]
}

#[test]
fn dry_run_deletes_nothing_and_reports_every_verdict() {
    let mut gce = FakeGce::with(mixed_project());
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", false);
    assert_eq!(gce.deletes, Vec::<(ResourceKind, String)>::new());
    assert!(report.is_success(), "{:?}", report.failures);

    // Every listed resource is reported with its classification:
    // the sweep's evidence is the operator's audit trail.
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.resource.name == name)
            .unwrap_or_else(|| panic!("no entry for {name}"))
    };
    // The tf trio and its same-named boot disk are NO MATCH now:
    // the disjoint subject namespace excludes them before any
    // tf-shape logic runs (round 6 — previously TfManaged).
    for tf_name in ["lrd-abc-vm", "lrd-abc-target-1", "lrd-abc-appliance"] {
        assert_eq!(by_name(tf_name).decision, SweepDecision::NoMatch);
        assert_eq!(by_name(tf_name).outcome, SweepOutcome::Untouched);
    }
    assert_eq!(by_name("lrd-abc-t-subj-7").decision, SweepDecision::Sweep);
    assert_eq!(
        by_name("lrd-abc-t-subj-7").outcome,
        SweepOutcome::WouldDelete
    );
    assert_eq!(
        by_name("lrd-abc-t-disk-2").outcome,
        SweepOutcome::WouldDelete
    );
    for foreign in ["lrd-runner-vm", "lrd-other-run-vm"] {
        assert_eq!(by_name(foreign).decision, SweepDecision::NoMatch);
        assert_eq!(by_name(foreign).outcome, SweepOutcome::Untouched);
    }

    // The live-run set is derived from the listing itself (the tf
    // trio names run abc) and reported with its source.
    assert_eq!(report.live_run_ids, vec!["abc".to_string()]);
    assert_eq!(
        report.live_run_sources.len(),
        2,
        "{:?}",
        report.live_run_sources
    );
    assert!(report.live_run_sources[0].contains("gcloud instance listing"));
    assert!(report.live_run_sources[1].contains("no token"));

    // The rendered report carries the dry-run marker, the
    // would-delete verdicts, the namespace exclusion, and the
    // no-match lines.
    let lines = format_report_lines("abc", "REPLACE_ME_PROJECT", false, &report);
    let joined = lines.join("\n");
    assert!(joined.contains("DRY RUN (deletion requires --apply)"));
    assert!(joined.contains("sweep prefix lrd-abc-t-"));
    assert!(joined.contains("live runs: abc (sources:"));
    assert!(joined.contains("instance lrd-abc-t-subj-7 (us-east1-b"));
    assert!(joined.contains("): would delete"));
    assert!(joined.contains("no match (outside this run's subject namespace)"));
    assert!(joined.contains("would delete 1 instance(s), 1 disk(s)"));
    // 7, not 3: the tf-managed trio plus the dev VM's same-named
    // boot disk (initialize_params disks take the instance's name)
    // are no-match, exactly like the foreign resources — the
    // namespace does not distinguish them.
    assert!(joined.contains("7 no match"));
}

#[test]
fn apply_sweeps_agent_resources_instances_before_disks() {
    let mut gce = FakeGce::with(mixed_project());
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", true);
    assert!(report.is_success(), "{:?}", report.failures);

    // Exactly the agent-created subjects are deleted.
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec!["lrd-abc-t-subj-7".to_string()]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec!["lrd-abc-t-disk-2".to_string()]
    );

    // tf-managed and foreign resources are untouched — the exclusion
    // is the trust boundary of this command.
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-abc-vm"));
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-abc-target-1"));
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-abc-appliance"));
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-runner-vm"));
    assert!(!gce.deletes.iter().any(|(_, n)| n == "lrd-other-run-vm"));

    // Ordering: every instance deletion precedes every disk deletion
    // (attached disks cannot be deleted first; the instance's
    // auto-delete boot disks then vanish with it).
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

    // The apply report names what was deleted.
    let lines = format_report_lines("abc", "REPLACE_ME_PROJECT", true, &report);
    let joined = lines.join("\n");
    assert!(joined.contains("— APPLY"));
    assert!(joined.contains("): deleted"));
    assert!(joined.contains("deleted 1 instance(s), 1 disk(s), 0 already gone; 0 failure(s)"));
}

#[test]
fn t_boundary_runs_are_never_swept() {
    // THE boundary shape of the subject namespace (round 6): a run
    // whose id starts with `<swept>-t` — here `foo-t-bar`, live —
    // has its environment inside run `foo`'s sweep prefix
    // `lrd-foo-t-`. The trio is excluded STRUCTURALLY by the
    // tf-shape guard (live or dead, no scan needed); the subjects by
    // the live-run guard while the run lives — here via the
    // pipeline-scan source. Run foo's OWN subjects (outside
    // `lrd-foo-t-bar-`) still sweep: only the boundary run's slice
    // is excluded. The EXACT boundary (`foo-t` itself, whose prefix
    // equals the whole namespace) is the conservative all-or-nothing
    // case, pinned in the pure table above. Run `foo-2`, the
    // pre-round-6 hyphen-continuation hazard, is now OUTSIDE the
    // namespace entirely: nothing of its environment even matches
    // the sweep prefix.
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-2-vm"),
        instance("lrd-foo-2-t-subj"),
        instance("lrd-foo-t-bar-vm"),
        instance("lrd-foo-t-bar-target-1"),
        instance("lrd-foo-t-bar-appliance"),
        instance("lrd-foo-t-bar-t-subj"),
        disk("lrd-foo-t-bar-t-disk"),
        instance("lrd-foo-t-subj"),
        disk("lrd-foo-t-disk"),
    ]);
    let mut scan = Some(scan(&["foo-t-bar"]));
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    assert!(report.is_success(), "{:?}", report.failures);

    // Run foo's own subjects are deleted; the boundary run's
    // environment — trio AND subjects — and run foo-2's entire
    // environment are untouched.
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec!["lrd-foo-t-subj".to_string()]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec!["lrd-foo-t-disk".to_string()]
    );

    // The report says why, per resource.
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.resource.name == name)
            .unwrap_or_else(|| panic!("no entry for {name}"))
    };
    for tf_name in [
        "lrd-foo-t-bar-vm",
        "lrd-foo-t-bar-target-1",
        "lrd-foo-t-bar-appliance",
    ] {
        assert_eq!(
            by_name(tf_name).decision,
            SweepDecision::OtherRunTf("foo-t-bar".to_string()),
            "{tf_name}"
        );
    }
    assert_eq!(
        by_name("lrd-foo-t-bar-t-subj").decision,
        SweepDecision::OtherRunLive("foo-t-bar".to_string())
    );
    assert_eq!(
        by_name("lrd-foo-t-bar-t-disk").decision,
        SweepDecision::OtherRunLive("foo-t-bar".to_string())
    );
    // Run foo-2's resources are NO MATCH: the namespace, not the
    // guard stack, refuses them.
    assert_eq!(by_name("lrd-foo-2-vm").decision, SweepDecision::NoMatch);
    assert_eq!(by_name("lrd-foo-2-t-subj").decision, SweepDecision::NoMatch);
    let joined = format_report_lines("foo", "REPLACE_ME_PROJECT", true, &report).join("\n");
    assert!(joined.contains("another run's tf-managed shape (run foo-t-bar) — not swept"));
    assert!(joined.contains("another live run's prefix (run foo-t-bar) — not swept"));
    // The live set is reported with BOTH sources (the scan
    // contributed foo-t-bar; the listing derived foo, foo-2, and
    // foo-t-bar).
    assert!(report.live_run_ids.contains(&"foo-t-bar".to_string()));
    assert!(report.live_run_ids.contains(&"foo".to_string()));

    // Once the boundary run is DEAD (absent from the listing and the
    // scan), its slice is unambiguous orphans: swept alongside foo's
    // own subjects — while a dead run's TRIO stays structurally
    // protected (its own destroy can still run; also pinned by the
    // pure guard-stack table).
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-t-bar-t-subj"),
        instance("lrd-foo-t-subj"),
    ]);
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec![
            "lrd-foo-t-bar-t-subj".to_string(),
            "lrd-foo-t-subj".to_string(),
        ]
    );
}

#[test]
fn live_runs_derive_from_the_listing_without_a_scan() {
    // The no-token path (and the scan-window patch): the boundary
    // run's VM in the listing itself makes it live — the derived set
    // needs no GitLab token, so the boundary exclusion holds even
    // with no scan at all.
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-t-bar-vm"),
        instance("lrd-foo-t-bar-t-subj"),
        instance("lrd-foo-t-subj"),
    ]);
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(
        report.live_run_ids,
        vec!["foo".to_string(), "foo-t-bar".to_string()]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec!["lrd-foo-t-subj".to_string()]
    );
    let entry = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-foo-t-bar-t-subj")
        .unwrap();
    assert_eq!(
        entry.decision,
        SweepDecision::OtherRunLive("foo-t-bar".to_string())
    );

    // And the DEAD-run residual, pinned: the boundary run's VM
    // absent (its teardown ran) means its subjects are orphans —
    // swept by run foo's reap, correct-but-notable.
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-t-bar-t-subj"),
        instance("lrd-foo-t-subj"),
    ]);
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    assert!(report.is_success(), "{:?}", report.failures);
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec![
            "lrd-foo-t-bar-t-subj".to_string(),
            "lrd-foo-t-subj".to_string(),
        ]
    );
}

#[test]
fn scan_error_downgrades_apply_to_the_gcloud_derived_set() {
    // The downgrade rule (round-1 lesson: the CI job token cannot
    // read pipeline variables, so the scan 403s — a fail-closed reap
    // here would never sweep anything, as the first proving run's
    // teardown showed): a scan that was attempted and ERRORED does
    // NOT refuse --apply. The gcloud-derived set classifies alone,
    // and it suffices — a run that owns agent-created resources has
    // its tf instances up — while the failure list carries the loud
    // warning (nonzero exit).
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-t-bar-vm"),
        instance("lrd-foo-t-bar-t-subj"),
        instance("lrd-foo-t-subj"),
        disk("lrd-foo-t-disk"),
    ]);
    let mut scan = Some(failing_scan());
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    // NOT a success — the scan failure stays a loud warning — but
    // the apply was NOT refused.
    assert!(!report.is_success());
    assert!(report.apply_refused.is_none(), "{:?}", report.apply_refused);
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("live-run scan failed") && f.contains("downgraded")),
        "{:?}",
        report.failures
    );
    // The exclusion stack still applies on the gcloud-derived set
    // alone: foo-t-bar's VM in the listing makes foo-t-bar live, so
    // its subjects are untouched...
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec!["lrd-foo-t-subj".to_string()]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec!["lrd-foo-t-disk".to_string()]
    );
    let entry = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-foo-t-bar-t-subj")
        .unwrap();
    assert_eq!(
        entry.decision,
        SweepDecision::OtherRunLive("foo-t-bar".to_string())
    );
    assert_eq!(entry.outcome, SweepOutcome::Untouched);
    // ...and the own run's agent-created subjects were DELETED (not
    // Refused).
    let entry = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-foo-t-subj")
        .unwrap();
    assert_eq!(entry.outcome, SweepOutcome::Deleted);
    // The report names the failed source; no refusal banner.
    let joined = format_report_lines("foo", "REPLACE_ME_PROJECT", true, &report).join("\n");
    assert!(joined.contains("gitlab pipeline scan FAILED — gcloud-derived set only"));
    assert!(!joined.contains("APPLY REFUSED"));

    // Dry run: the same scan failure is the same loud warning
    // (nonzero exit via the failure list), and nothing is deleted.
    let mut gce = FakeGce::with(vec![
        instance("lrd-foo-vm"),
        instance("lrd-foo-t-bar-vm"),
        instance("lrd-foo-t-subj"),
    ]);
    let mut scan = Some(failing_scan());
    let report = run_sweep(&mut gce, &mut scan, "foo", false);
    assert!(!report.is_success());
    assert!(report.apply_refused.is_none());
    assert_eq!(gce.deletes, Vec::<(ResourceKind, String)>::new());
    let entry = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-foo-t-subj")
        .unwrap();
    assert_eq!(entry.outcome, SweepOutcome::WouldDelete);
}

#[test]
fn instance_listing_failure_refuses_apply_too() {
    // The gcloud-derived live set comes from the instance listing:
    // with that listing failed, the derived set would be EMPTY — the
    // sweep must never delete blind, so --apply is refused outright
    // (the ONLY refusal left: a failed remote scan downgrades, see
    // the test above) — no deletion at all, even though the disk
    // listing succeeds.
    let mut gce = FakeGce::with(vec![disk("lrd-foo-t-disk")]);
    gce.fail_listing = vec![ResourceKind::Instance];
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "foo", true);
    assert!(!report.is_success());
    assert!(report.apply_refused.is_some());
    assert_eq!(gce.deletes, Vec::<(ResourceKind, String)>::new());
    // The disk phase still listed and classified (Refused, not
    // deleted) — the report says what happened.
    let entry = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-foo-t-disk")
        .unwrap();
    assert_eq!(entry.outcome, SweepOutcome::Refused);
}

#[test]
fn apply_is_idempotent_already_gone_is_success() {
    // A re-reap after a successful one: nothing left to sweep, exit
    // success (the nothing-to-do case is not an error).
    let mut gce = FakeGce::with(mixed_project());
    let mut scan = no_scan();
    let first = run_sweep(&mut gce, &mut scan, "abc", true);
    assert!(first.is_success());
    let second = run_sweep(&mut gce, &mut scan, "abc", true);
    assert!(second.is_success(), "{:?}", second.failures);
    assert!(
        second
            .entries
            .iter()
            .all(|e| e.decision != SweepDecision::Sweep)
    );

    // The not-found tolerance: a delete whose gcloud call fails BUT
    // whose resource vanished (the agent deleted it concurrently) is
    // AlreadyGone, not a failure. Zone-precise: the project also
    // holds a SAME-NAMED instance in another zone (instance names
    // are unique per zone, not project) — it must not mask this
    // zone's disappearance, and the sweep deletes it separately.
    let other_zone = ListedResource {
        zone: "us-east1-c".to_string(),
        ..instance("lrd-abc-t-subj-7")
    };
    let mut gce = FakeGce::with(vec![
        instance("lrd-abc-t-subj-7"),
        other_zone,
        disk("lrd-abc-t-disk-2"),
    ]);
    gce.vanish_on_delete = vec![key(&instance("lrd-abc-t-subj-7"))];
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", true);
    assert!(report.is_success(), "{:?}", report.failures);
    let vm = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-abc-t-subj-7" && e.resource.zone == "us-east1-b")
        .unwrap();
    assert_eq!(vm.outcome, SweepOutcome::AlreadyGone);
    let other = report
        .entries
        .iter()
        .find(|e| e.resource.name == "lrd-abc-t-subj-7" && e.resource.zone == "us-east1-c")
        .unwrap();
    assert_eq!(other.outcome, SweepOutcome::Deleted);
    // The disk still went.
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec!["lrd-abc-t-disk-2".to_string()]
    );
    let lines = format_report_lines("abc", "REPLACE_ME_PROJECT", true, &report);
    assert!(
        lines
            .join("\n")
            .contains("already gone (deleted concurrently; tolerated)")
    );
}

#[test]
fn per_resource_failures_do_not_abort_the_sweep() {
    let mut gce = FakeGce::with(vec![
        instance("lrd-abc-t-subj-7"),
        instance("lrd-abc-t-subj-8"),
        disk("lrd-abc-t-disk-2"),
        disk("lrd-abc-t-disk-3"),
    ]);
    gce.fail_delete = vec![
        key(&instance("lrd-abc-t-subj-8")),
        key(&disk("lrd-abc-t-disk-2")),
    ];
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", true);

    // Every sweep-classified resource was ATTEMPTED (the fake
    // records delete calls whatever their outcome): a failed delete
    // does not abort the sweep, and the disk phase still runs after
    // a failed instance delete.
    assert_eq!(
        gce.deleted_names(ResourceKind::Instance),
        vec![
            "lrd-abc-t-subj-7".to_string(),
            "lrd-abc-t-subj-8".to_string()
        ]
    );
    assert_eq!(
        gce.deleted_names(ResourceKind::Disk),
        vec![
            "lrd-abc-t-disk-2".to_string(),
            "lrd-abc-t-disk-3".to_string()
        ]
    );

    // The outcomes say which actually went: the failures are
    // recorded per resource (this is what run_reap exits nonzero
    // on), the successes around them completed.
    let outcome_of = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.resource.name == name)
            .unwrap_or_else(|| panic!("no entry for {name}"))
            .outcome
            .clone()
    };
    assert_eq!(outcome_of("lrd-abc-t-subj-7"), SweepOutcome::Deleted);
    assert_eq!(outcome_of("lrd-abc-t-subj-8"), SweepOutcome::Failed);
    assert_eq!(outcome_of("lrd-abc-t-disk-2"), SweepOutcome::Failed);
    assert_eq!(outcome_of("lrd-abc-t-disk-3"), SweepOutcome::Deleted);

    // ...and the command is a failure, with the failure list naming
    // each failed resource in sweep order.
    assert!(!report.is_success());
    assert_eq!(report.failures.len(), 2, "{:?}", report.failures);
    assert!(
        report.failures[0].contains("instance lrd-abc-t-subj-8"),
        "{:?}",
        report.failures
    );
    assert!(
        report.failures[1].contains("disk lrd-abc-t-disk-2"),
        "{:?}",
        report.failures
    );
    let lines = format_report_lines("abc", "REPLACE_ME_PROJECT", true, &report);
    assert!(lines.join("\n").contains("): DELETE FAILED"));
    assert!(
        lines
            .join("\n")
            .contains("deleted 1 instance(s), 1 disk(s), 0 already gone; 2 failure(s)")
    );
}

#[test]
fn listing_failure_fails_the_sweep_but_other_phase_still_runs() {
    let mut gce = FakeGce::with(mixed_project());
    gce.fail_listing = vec![ResourceKind::Instance];
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", false);

    // The instance phase failed as a whole (nothing verifiable
    // there) — recorded, not propagated...
    assert!(!report.is_success());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("instance listing failed")),
        "{:?}",
        report.failures
    );
    assert!(
        report
            .entries
            .iter()
            .all(|e| e.resource.kind == ResourceKind::Disk)
    );

    // ...and the disk phase still swept what it could (dry run: it
    // would have).
    assert!(
        report.entries.iter().any(
            |e| e.resource.name == "lrd-abc-t-disk-2" && e.outcome == SweepOutcome::WouldDelete
        )
    );
}

#[test]
fn malformed_listing_entries_fail_the_sweep_loudly() {
    // A gcloud format change must never turn into a quietly empty
    // sweep: malformed entries are a failure, nonzero exit. The fake
    // reports 2 malformed entries per listing and the sweep lists
    // twice (instances, then disks): 4 total.
    let mut gce = FakeGce::with(mixed_project());
    gce.malformed = 2;
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", false);
    assert!(!report.is_success());
    assert_eq!(report.malformed_skipped, 4);
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("malformed")
                && f.contains("refusing to treat that as an empty sweep")),
        "{:?}",
        report.failures
    );
}

#[test]
fn dry_run_issues_no_deletes_even_with_failures_configured() {
    // The gate is structural: without --apply the sweep never calls
    // delete at all, whatever the fake would have done with it.
    let mut gce = FakeGce::with(vec![instance("lrd-abc-t-subj-7")]);
    let mut scan = no_scan();
    let report = run_sweep(&mut gce, &mut scan, "abc", false);
    assert!(gce.deletes.is_empty(), "empty");
    assert!(report.is_success());
    assert_eq!(report.entries[0].outcome, SweepOutcome::WouldDelete);
}

// --- the real subprocess adapter, via a PATH-injected fake gcloud ---

/// A fake `gcloud` (the iap-ssh test pattern): records its argv,
/// prints a canned JSON listing for `list`, exits with a chosen code
/// for `delete`.
struct FakeGcloudBin {
    dir: tempfile::TempDir,
}

impl FakeGcloudBin {
    fn new(delete_exit: i32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("gcloud");
        // argv positions after argv[0]: $1=compute $2=collection
        // $3=verb. The listing carries one well-formed entry plus
        // one malformed (no zone), pinning the parse + the malformed
        // count through the REAL subprocess path.
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {argv}\nif [ \"$3\" = list ]; then cat <<'EOF'\n[\n  {{\n    \"name\": \"lrd-abc-t-subj-7\",\n    \"zone\": \"https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b\",\n    \"creationTimestamp\": \"2026-11-24T10:37:17.764-08:00\"\n  }},\n  {{\"name\": \"zoneless\"}}\n]\nEOF\nfi\nexit {delete_exit}\n",
                argv = dir.path().join("argv").display()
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

    /// The PATH selecting the fake `gcloud` (the fake dir first, so
    /// `gcloud` resolves to it) with the system paths appended: this
    /// fake's script needs `cat` for the listing body, unlike the
    /// iap-ssh `FakeGcloud` whose script only used the `printf`
    /// builtin.
    fn path(&self) -> String {
        format!("{}:/bin:/usr/bin", self.dir.path().display())
    }

    fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn gcloud_compute_lists_and_deletes_through_the_real_subprocess_path() {
    // list: the real Command + JSON parse + malformed accounting.
    let fake = FakeGcloudBin::new(0);
    let path = fake.path();
    let mut gce = reap::GcloudCompute::new("REPLACE_ME_PROJECT", &path);
    let listing = gce.list(ResourceKind::Instance).unwrap();
    assert_eq!(listing.malformed_skipped, 1);
    assert_eq!(listing.resources.len(), 1);
    assert_eq!(listing.resources[0].name, "lrd-abc-t-subj-7");
    assert_eq!(listing.resources[0].zone, "us-east1-b");
    assert_eq!(
        fake.argv(),
        vec![
            "compute",
            "instances",
            "list",
            "--project",
            "REPLACE_ME_PROJECT",
            "--format=json",
        ]
    );

    // delete: argv recorded, success mapped.
    let target = &listing.resources[0];
    gce.delete(target).unwrap();
    assert_eq!(
        fake.argv(),
        vec![
            "compute",
            "instances",
            "delete",
            "lrd-abc-t-subj-7",
            "--zone",
            "us-east1-b",
            "--project",
            "REPLACE_ME_PROJECT",
            "--quiet",
        ]
    );
}

#[test]
fn gcloud_compute_maps_subprocess_failure_to_an_error() {
    let fake = FakeGcloudBin::new(3);
    let path = fake.path();
    let mut gce = reap::GcloudCompute::new("REPLACE_ME_PROJECT", &path);
    let err = gce.delete(&instance("lrd-abc-t-subj-7")).unwrap_err();
    assert_eq!(err.step, "delete");
    assert!(err.message.contains("exited"), "{}", err.message);

    // A failing LIST is a phase failure with the step named too.
    let err = gce.list(ResourceKind::Disk).unwrap_err();
    assert_eq!(err.step, "list");
    assert!(err.message.contains("disk"), "{}", err.message);
}
