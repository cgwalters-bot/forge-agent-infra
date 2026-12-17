//! Integration tests for the worker subcommands (`lrd list`,
//! `status`, `attach`, `outputs`, `destroy`): the PURE parts only,
//! per the testing contract — argument parsing, lockfile parsing,
//! `.lrd-runs` enumeration, tfstate extraction, and the
//! attach/destroy refusal rules, all as data over local fixtures.
//! Subprocess execution (tofu, gcloud, /bin/ps) is verified by
//! real runs, never faked here.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::Path;
use std::process::{Command, Stdio};

use lrd::run;
use lrd::worker::{self, DestroyArgs, ListArgs, LockInfo, WorkerParseError};

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn lock(pid: Option<u32>, started: Option<&str>) -> LockInfo {
    LockInfo {
        pid,
        started: started.map(str::to_string),
        generation: None,
    }
}

// --- argument parsing ---

#[test]
fn parse_list_takes_no_arguments() {
    assert_eq!(worker::parse_list_args(&[]).unwrap(), ListArgs {});
    assert_eq!(
        worker::parse_list_args(&owned(&["-h"])).unwrap_err(),
        WorkerParseError::HelpRequested
    );
    assert_eq!(
        worker::parse_list_args(&owned(&["--help"])).unwrap_err(),
        WorkerParseError::HelpRequested
    );
    assert_eq!(
        worker::parse_list_args(&owned(&["--bogus"])).unwrap_err(),
        WorkerParseError::UnknownArgument("--bogus".to_string())
    );
    // A stray run id is not silently ignored.
    assert_eq!(
        worker::parse_list_args(&owned(&["mr123-p456"])).unwrap_err(),
        WorkerParseError::UnknownArgument("mr123-p456".to_string())
    );
}

#[test]
fn parse_run_id_arg_requires_exactly_one_valid_run_id() {
    // status/attach/outputs share this grammar.
    assert_eq!(
        worker::parse_run_id_arg(&owned(&["mr123-p456"])).unwrap(),
        "mr123-p456"
    );
    assert_eq!(
        worker::parse_run_id_arg(&owned(&["-h"])).unwrap_err(),
        WorkerParseError::HelpRequested
    );
    assert_eq!(
        worker::parse_run_id_arg(&[]).unwrap_err(),
        WorkerParseError::RunIdRequired
    );
    assert_eq!(
        worker::parse_run_id_arg(&owned(&["Bad!"])).unwrap_err(),
        WorkerParseError::InvalidRunId("Bad!".to_string())
    );
    let long = "x".repeat(lrd::resolve::MAX_RUN_ID_LEN + 1);
    assert_eq!(
        worker::parse_run_id_arg(&owned(&[&long])).unwrap_err(),
        WorkerParseError::RunIdTooLong(long)
    );
    // Exactly one: a second positional is refused, and so is any
    // flag (there are none to take a value).
    assert_eq!(
        worker::parse_run_id_arg(&owned(&["a", "b"])).unwrap_err(),
        WorkerParseError::UnexpectedArgument("b".to_string())
    );
    assert_eq!(
        worker::parse_run_id_arg(&owned(&["--force"])).unwrap_err(),
        WorkerParseError::UnknownArgument("--force".to_string())
    );
}

#[test]
fn parse_destroy_takes_run_id_and_force() {
    assert_eq!(
        worker::parse_destroy_args(&owned(&["mr123-p456"])).unwrap(),
        DestroyArgs {
            run_id: "mr123-p456".to_string(),
            force: false,
        }
    );
    assert_eq!(
        worker::parse_destroy_args(&owned(&["--force", "mr123-p456"])).unwrap(),
        DestroyArgs {
            run_id: "mr123-p456".to_string(),
            force: true,
        }
    );
    // The flag composes in any position and never takes a value.
    assert!(
        worker::parse_destroy_args(&owned(&["mr123-p456", "--force"]))
            .unwrap()
            .force
    );
    // Repeated --force is idempotent, not an error (an operator
    // scripting defensively should not be punished).
    assert!(
        worker::parse_destroy_args(&owned(&["--force", "--force", "mr123-p456"]))
            .unwrap()
            .force
    );
    assert_eq!(
        worker::parse_destroy_args(&owned(&["-h"])).unwrap_err(),
        WorkerParseError::HelpRequested
    );
    assert_eq!(
        worker::parse_destroy_args(&[]).unwrap_err(),
        WorkerParseError::RunIdRequired
    );
    assert_eq!(
        worker::parse_destroy_args(&owned(&["Bad!"])).unwrap_err(),
        WorkerParseError::InvalidRunId("Bad!".to_string())
    );
    assert_eq!(
        worker::parse_destroy_args(&owned(&["a", "b"])).unwrap_err(),
        WorkerParseError::UnexpectedArgument("b".to_string())
    );
    assert_eq!(
        worker::parse_destroy_args(&owned(&["--bogus", "a"])).unwrap_err(),
        WorkerParseError::UnknownArgument("--bogus".to_string())
    );
}

// --- lockfile parsing ---

#[test]
fn lock_body_parsing_is_tolerant() {
    // The canonical body written by acquire_run_lock.
    assert_eq!(
        worker::parse_lock_body(
            "pid=123 started=2026-11-23T10:00:00Z generation=deadbeef-00001234\n"
        ),
        LockInfo {
            pid: Some(123),
            started: Some("2026-11-23T10:00:00Z".to_string()),
            generation: Some("deadbeef-00001234".to_string()),
        }
    );
    // Partial and unknown keys: forward-compatible, never an error.
    assert_eq!(
        worker::parse_lock_body("pid=123"),
        LockInfo {
            pid: Some(123),
            started: None,
            generation: None,
        }
    );
    assert_eq!(
        worker::parse_lock_body("started=2026-01-01T00:00:00Z other=x"),
        LockInfo {
            pid: None,
            started: Some("2026-01-01T00:00:00Z".to_string()),
            generation: None,
        }
    );
    // Garbage, non-numeric pids, and empty bodies yield Nones: the
    // FILE's presence is the lock, the metadata is advisory.
    assert_eq!(worker::parse_lock_body(""), LockInfo::default());
    assert_eq!(
        worker::parse_lock_body("pid=not-a-number"),
        LockInfo::default()
    );
    assert_eq!(worker::parse_lock_body("garbage"), LockInfo::default());
}

// --- run enumeration (local fixtures, no subprocesses) ---

/// A runs-root fixture with two live-shaped runs and some noise.
/// Returns the root path plus the `TempDir` that owns it (removed on
/// drop when the caller is done with the fixture).
fn runs_root() -> (std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    // A detached run: state, no lock.
    let detached = root.join("mr123-p456");
    std::fs::create_dir_all(&detached).unwrap();
    std::fs::write(detached.join(worker::TFSTATE_NAME), "{\"version\":4}").unwrap();
    // A live run: lock (naming a pid) and state.
    let live = root.join("mr9-p9");
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(
        live.join(run::RUN_LOCK_NAME),
        "pid=999999 started=2026-11-23T00:00:00Z\n",
    )
    .unwrap();
    std::fs::write(live.join(worker::TFSTATE_NAME), "{\"version\":4}").unwrap();
    // Noise that is NOT a run id: skipped, not an error.
    std::fs::create_dir_all(root.join("NotA-Run")).unwrap();
    std::fs::create_dir_all(root.join(".hidden")).unwrap();
    std::fs::write(root.join("stray-file"), "").unwrap();
    (root, tmp)
}

#[test]
fn unreadable_lockfile_counts_as_held_not_free() {
    // An unreadable lockfile (EACCES — permissions changed under us,
    // or a foreign owner) must report the run as HELD with no owner
    // facts, never as free: `lrd destroy` skips its live-owner
    // refusal for anything reported free, so "unreadable = free"
    // would be the destroy-someone-else footgun. (NotFound is the
    // only "free".)
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let scratch = root.join("mr9-p9");
    std::fs::create_dir_all(&scratch).unwrap();
    let lock_path = scratch.join(run::RUN_LOCK_NAME);
    std::fs::write(&lock_path, "pid=1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    // Root (the CI containers) bypasses file permissions entirely,
    // so the 0o000 trick cannot produce an unreadable file there —
    // detect that and exercise only what this environment can.
    if std::fs::read_to_string(&lock_path).is_ok() {
        eprintln!("running as root: permission-based unreadability not testable here");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        return;
    }
    let entry = worker::run_entry(&scratch, "mr9-p9");
    assert_eq!(
        entry.lock,
        Some(LockInfo::default()),
        "unreadable lock is held"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn list_runs_reads_lock_and_state_per_run() {
    let (root, _tmp) = runs_root();
    let entries = worker::list_runs_from(&root).unwrap();
    // Sorted by run id; noise is skipped.
    let ids: Vec<&str> = entries.iter().map(|e| e.run_id.as_str()).collect();
    assert_eq!(ids, ["mr123-p456", "mr9-p9"], "{ids:?}");
    let detached = &entries[0];
    assert_eq!(detached.lock, None);
    assert!(detached.state.is_some());
    let live = &entries[1];
    assert_eq!(
        live.lock,
        Some(lock(Some(999_999), Some("2026-11-23T00:00:00Z")))
    );
    assert!(live.state.is_some());
}

#[test]
fn list_runs_missing_root_is_no_runs() {
    let tmp = tempfile::tempdir().unwrap();
    // The root must stay MISSING (this test's contract), so a
    // never-created child of the TempDir stands in.
    let root = tmp.path().join("absent");
    assert!(worker::list_runs_from(&root).unwrap().is_empty(), "empty");
}

#[test]
fn list_override_derives_the_run_id_from_the_tfvars() {
    // With $LRD_TF_DIR the scratch is a single operator-chosen
    // directory; the run id comes from the tfvars file inside it.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let entries = worker::list_override_from(root.to_str().unwrap()).unwrap();
    // No tfvars yet: the directory name is the (label-only) id.
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].run_id,
        root.file_name().unwrap().to_str().unwrap()
    );
    assert_eq!(entries[0].lock, None);
    assert_eq!(entries[0].state, None);

    std::fs::write(root.join("mr123-p456.tfvars.json"), "{}").unwrap();
    std::fs::write(root.join(run::RUN_LOCK_NAME), "pid=1\n").unwrap();
    let entries = worker::list_override_from(root.to_str().unwrap()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].run_id, "mr123-p456");
    assert_eq!(entries[0].lock, Some(lock(Some(1), None)));

    // A nonexistent override directory is simply no runs.
    let found = worker::list_override_from("/no/such/lrd-scratch").unwrap();
    assert!(
        found.is_empty(),
        "no overrides from a missing scratch: {found:?}"
    );
}

// --- tfstate extraction (data, not GCP) ---

fn tfstate_fixture() -> serde_json::Value {
    serde_json::from_str(
        r#"{
        "version": 4,
        "resources": [
            {
                "mode": "managed",
                "type": "google_compute_network",
                "name": "net",
                "instances": [{"attributes": {"name": "lrd-mr123-p456-net"}}]
            },
            {
                "mode": "managed",
                "type": "google_compute_instance",
                "name": "dev",
                "instances": [
                    {"attributes": {"name": "lrd-mr123-p456-vm", "status": "RUNNING"}}
                ]
            },
            {
                "mode": "data",
                "type": "google_compute_instance",
                "name": "boot_image_source",
                "instances": [{"attributes": {"name": "someone-elses-vm", "status": "RUNNING"}}]
            },
            {
                "mode": "data",
                "type": "google_compute_image",
                "name": "rhel",
                "instances": [{"attributes": {"name": "rhel-10"}}]
            }
        ],
        "outputs": {"dev_ip": {"value": "10.0.0.2"}, "dev_name": {"value": "x"}}
    }"#,
    )
    .unwrap()
}

#[test]
fn tfstate_instances_extracts_managed_compute_instances() {
    let instances = worker::tfstate_instances(&tfstate_fixture());
    assert_eq!(instances.len(), 1, "{instances:?}");
    assert_eq!(
        instances[0],
        lrd::worker::TfInstance {
            address: "google_compute_instance.dev".to_string(),
            name: Some("lrd-mr123-p456-vm".to_string()),
            status: Some("RUNNING".to_string()),
        }
    );
}

#[test]
fn tfstate_extraction_tolerates_missing_and_malformed_shapes() {
    // No resources at all, non-array resources, instances without
    // attributes, non-string fields: all yield empty/None, never an
    // error — the state schema is versioned, status only reports
    // what is there.
    assert!(
        worker::tfstate_instances(&serde_json::json!({})).is_empty(),
        "empty"
    );
    assert!(
        worker::tfstate_instances(&serde_json::json!({"resources": 4})).is_empty(),
        "empty"
    );
    let partial = serde_json::json!({
        "resources": [{
            "type": "google_compute_instance",
            "instances": [{}]
        }]
    });
    let instances = worker::tfstate_instances(&partial);
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].name, None);
    assert_eq!(instances[0].status, None);
    assert_eq!(instances[0].address, "google_compute_instance.?");
}

#[test]
fn tfstate_output_keys_lists_keys_only() {
    let keys = worker::tfstate_output_keys(&tfstate_fixture());
    assert_eq!(keys, ["dev_ip", "dev_name"]);
    assert!(
        worker::tfstate_output_keys(&serde_json::json!({})).is_empty(),
        "empty"
    );
    assert!(
        worker::tfstate_output_keys(&serde_json::json!({"outputs": {}})).is_empty(),
        "empty"
    );
}

#[test]
fn project_zone_comes_from_the_tfvars() {
    let tfvars = serde_json::json!({
        "project": "REPLACE_ME_PROJECT",
        "zone": "us-east1-b",
        "prefix": "lrd-mr123-p456-"
    });
    assert_eq!(
        worker::project_zone_from_tfvars(&tfvars),
        Some(("REPLACE_ME_PROJECT".to_string(), "us-east1-b".to_string()))
    );
    // Missing or non-string keys: nothing derivable.
    assert_eq!(
        worker::project_zone_from_tfvars(&serde_json::json!({"project": "p"})),
        None
    );
    assert_eq!(
        worker::project_zone_from_tfvars(&serde_json::json!({"project": 4, "zone": "z"})),
        None
    );
}

// --- pid liveness (the /proc-shaped pure half) ---

#[test]
fn procfs_liveness_is_a_directory_check() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::create_dir_all(root.join("123")).unwrap();
    assert!(worker::procfs_pid_is_live(&root, 123));
    assert!(!worker::procfs_pid_is_live(&root, 456));
}

// --- refusal rules (pure) ---

#[test]
fn attach_refuses_only_when_nothing_ties_the_run_id_to_a_run() {
    // No lock AND no state: refused, naming both facts.
    let refusal = worker::presence_refusal(None, false).unwrap();
    assert!(refusal.contains("no run found"), "{refusal}");
    assert!(refusal.contains(run::RUN_LOCK_NAME), "{refusal}");
    assert!(refusal.contains(worker::TFSTATE_NAME), "{refusal}");
    // Either one alone is enough to proceed: a lock with no state is
    // a run mid-apply, a state with no lock is the detached case.
    assert!(worker::presence_refusal(Some(&lock(None, None)), false).is_none());
    assert!(worker::presence_refusal(None, true).is_none());
    assert!(worker::presence_refusal(Some(&lock(Some(1), None)), true).is_none());
}

#[test]
fn destroy_refuses_a_live_owner_unless_forced() {
    let live = lock(Some(4242), Some("2026-11-23T00:00:00Z"));
    // Live owner, no --force: refused, naming the pid and --force.
    let refusal = worker::live_owner_refusal(Some(live.clone()), false, true).unwrap();
    assert!(refusal.contains("4242"), "{refusal}");
    assert!(refusal.contains("--force"), "{refusal}");
    // --force overrides.
    assert!(worker::live_owner_refusal(Some(live.clone()), true, true).is_none());
    // A dead owner (stale lock) does not refuse — that is the
    // normal destroy case.
    assert!(worker::live_owner_refusal(Some(live), false, false).is_none());
    // No lock, or a lock without a parseable pid: nothing to check.
    assert!(worker::live_owner_refusal(None, false, true).is_none());
    assert!(worker::live_owner_refusal(Some(lock(None, None)), false, true).is_none());
}

// --- the legacy stack's reserved run id (roadmap 1h) ---

#[test]
fn worker_subcommands_refuse_the_reserved_ssh_poc_run_id() {
    // `lrd destroy ssh-poc` (even --force: the reservation is not a
    // liveness question) would aim a scratch-based state authority
    // at the legacy stack's GCP names. The refusal fires before any
    // filesystem or subprocess work, so it is testable directly.
    for force in [false, true] {
        let e = worker::run_destroy(&DestroyArgs {
            run_id: "ssh-poc".to_string(),
            force,
        })
        .unwrap_err();
        assert!(e.to_string().contains("reserved"), "{e}");
        assert!(
            e.to_string()
                .contains("reserved for the checked-in reference stack"),
            "{e}"
        );
    }
    // The observation subcommands refuse it the same way (there is
    // no scratch for the legacy stack to observe).
    let attach = worker::AttachArgs {
        run_id: "ssh-poc".to_string(),
        mode: worker::AttachMode::Seat,
    };
    for e in [
        worker::run_status("ssh-poc").unwrap_err(),
        worker::run_attach(&attach).unwrap_err(),
        worker::run_outputs("ssh-poc").unwrap_err(),
    ] {
        assert!(e.to_string().contains("reserved"), "{e}");
    }
    // `lrd list` takes no run id and enumerates only scratch dirs,
    // so it needs no reservation.
}

// --- shared teardown argv (destroy reuses the one builder) ---

#[test]
fn destroy_reuses_the_single_destroy_argv_builder() {
    // `lrd destroy` goes through run::destroy_scratch, which builds
    // its argv with run::tofu_destroy_argv — the same builder the
    // cleanup-watch child uses, so there is exactly one destroy
    // argv shape in the tree.
    assert_eq!(
        run::tofu_destroy_argv("mr123-p456.tfvars.json"),
        owned(&[
            "tofu",
            "destroy",
            "-auto-approve",
            "-var-file=mr123-p456.tfvars.json"
        ])
    );
    assert_eq!(
        run::run_tfvars_filename("mr123-p456"),
        "mr123-p456.tfvars.json"
    );
    assert_eq!(worker::TFSTATE_NAME, "terraform.tfstate");
}

// --- remote routing (coordinator seat): decisions as data ---

#[test]
fn routing_is_local_when_a_scratch_exists_remote_otherwise() {
    // The presence refusal became the routing trigger: whoever holds
    // the scratch gets the local view, everyone else (the
    // coordinator) gets the GitLab/gcloud view.
    assert_eq!(
        worker::route_from_presence(true, false),
        worker::Route::Local
    );
    assert_eq!(
        worker::route_from_presence(false, false),
        worker::Route::Remote
    );
    // A destroyed scratch must NOT shadow a newer remote run of the
    // same id: the marker flips routing to the GitLab-side view.
    assert_eq!(
        worker::route_from_presence(true, true),
        worker::Route::Remote
    );
}

#[test]
fn gcloud_lookup_argv_takes_the_derived_vm_name() {
    // The remote attach path's lookup: one argv shape, built from
    // the run-id-derived instance name (no shell, no untrusted
    // input beyond the already-validated run id).
    assert_eq!(
        worker::gcloud_instances_list_argv("lrd-mr123-p456-vm"),
        owned(&[
            "gcloud",
            "compute",
            "instances",
            "list",
            "--filter=name=lrd-mr123-p456-vm",
            "--format=json"
        ])
    );
}

#[test]
fn instance_project_zone_parses_the_gcloud_list_document() {
    let doc = serde_json::json!([
        {
            "name": "lrd-mr123-p456-vm",
            "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b",
            "status": "RUNNING"
        },
        {
            "name": "lrd-other-vm",
            "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b",
            "status": "RUNNING"
        }
    ]);
    assert_eq!(
        worker::instance_project_zone(&doc, "lrd-mr123-p456-vm"),
        Some(("REPLACE_ME_PROJECT".to_string(), "us-east1-b".to_string()))
    );
    // No exact-name match (the filter's job, re-checked here):
    // nothing to route at.
    assert_eq!(worker::instance_project_zone(&doc, "lrd-gone-vm"), None);
    // Tolerant: not an array, or an entry missing the zone URL,
    // yields None rather than an error.
    assert_eq!(
        worker::instance_project_zone(&serde_json::json!({}), "lrd-mr123-p456-vm"),
        None
    );
    let no_zone = serde_json::json!([{"name": "lrd-mr123-p456-vm"}]);
    assert_eq!(
        worker::instance_project_zone(&no_zone, "lrd-mr123-p456-vm"),
        None
    );
    let bad_zone = serde_json::json!([
        {"name": "lrd-mr123-p456-vm", "zone": "not-a-url"}
    ]);
    assert_eq!(
        worker::instance_project_zone(&bad_zone, "lrd-mr123-p456-vm"),
        None
    );
}

// --- the registry resolver + lease-facts banner (attach design §3-4) ---

use lrd::registry::{IssuePointer, LeaseRecord, RecordState};
use lrd::worker::{AttachRoute, LeaseResolution, PipelineFacts};

/// A lease fixture relative to a fixed wall clock: acquired 14m ago,
/// expiring in 11h46m (the design's own banner example numbers).
const BANNER_NOW: i64 = 1_800_000_000;

fn lease_fixture() -> LeaseRecord {
    LeaseRecord {
        run_id: "cve-1234".to_string(),
        generation: "gen-a".to_string(),
        state: RecordState::Live,
        created: lrd::registry::format_rfc3339_utc(BANNER_NOW - 14 * 60),
        expires_at: lrd::registry::format_rfc3339_utc(BANNER_NOW + 11 * 3_600 + 46 * 60),
        pipeline_id: Some(3_106_349_240),
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: "lrd-cve-1234-vm".to_string(),
        prefix: "lrd-cve-1234-".to_string(),
        issue: Some(IssuePointer {
            project: "owner/repo".to_string(),
            iid: 57,
        }),
    }
}

#[test]
fn attach_route_from_lease_routes_every_resolution_shape() {
    // The design's §4 decision table: only a RESOLVED lease routes
    // through the registry; every other state is today's ladder
    // behind a one-line notice naming why.
    let lease = lease_fixture();
    assert_eq!(
        worker::attach_route_from_lease(LeaseResolution::Resolved(Box::new(lease.clone()))),
        AttachRoute::Lease(Box::new(lease))
    );
    for (resolution, needle) in [
        (
            LeaseResolution::Unconfigured,
            format!("{} unset", run::LRD_REGISTRY_BUCKET_ENV),
        ),
        (
            LeaseResolution::NoLease,
            "no lease for this run id".to_string(),
        ),
        (
            LeaseResolution::Unavailable("simulated outage".to_string()),
            "simulated outage".to_string(),
        ),
        (
            LeaseResolution::Unparseable("not a valid lease body".to_string()),
            "not a valid lease body".to_string(),
        ),
    ] {
        let AttachRoute::Fallback(notice) = worker::attach_route_from_lease(resolution) else {
            panic!("every degraded shape must route to the fallback ladder");
        };
        assert!(
            notice.contains(&needle),
            "notice {notice:?} lacks {needle:?}"
        );
        assert!(
            notice.contains("local scratch / gcloud fallbacks"),
            "notice {notice:?} must name the ladder"
        );
    }
}

#[test]
fn lease_banner_matches_the_designs_shape() {
    // The design's §3 example, pinned byte for byte: liveness line,
    // pipeline line with status and link, the VM's routing facts,
    // and the reporting pointer.
    let lines = worker::lease_banner_lines(
        &lease_fixture(),
        BANNER_NOW,
        &PipelineFacts::Fetched {
            status: "running".to_string(),
            web_url: "https://gitlab.com/owner/repo/-/pipelines/3106349240".to_string(),
        },
    );
    assert_eq!(
        lines,
        vec![
            "run cve-1234: live — lease acquired 14m ago, expires in 11h46m".to_string(),
            "  pipeline 3106349240 [running] https://gitlab.com/owner/repo/-/pipelines/3106349240"
                .to_string(),
            "  vm lrd-cve-1234-vm (REPLACE_ME_PROJECT/us-east1-b), prefix lrd-cve-1234-"
                .to_string(),
            "  reports to owner/repo#57".to_string(),
        ]
    );
}

#[test]
fn lease_banner_prints_the_honest_degraded_shapes() {
    let lease = lease_fixture();

    // An expired lease says so and still points at the seat attempt
    // (the VM may be up inside the reclaim window).
    let mut expired = lease.clone();
    expired.expires_at = lrd::registry::format_rfc3339_utc(BANNER_NOW - 2 * 3_600);
    let lines = worker::lease_banner_lines(
        &expired,
        BANNER_NOW,
        &PipelineFacts::Fetched {
            status: "running".to_string(),
            web_url: "u".to_string(),
        },
    );
    assert_eq!(
        lines[0],
        "run cve-1234: lease expired 2h ago — the run is dead or dying (the sweep will \
         reclaim it); the VM may still be up inside the reclaim window"
    );

    // An unparseable expires_at stays live, loudly (the registry's
    // conservative rule, carried into the banner).
    let mut unparseable = lease.clone();
    unparseable.expires_at = "not-a-time".to_string();
    let lines = worker::lease_banner_lines(
        &unparseable,
        BANNER_NOW,
        &PipelineFacts::Fetched {
            status: "running".to_string(),
            web_url: "u".to_string(),
        },
    );
    assert!(lines[0].contains("WARNING"), "{}", lines[0]);
    assert!(lines[0].contains("treated as unexpired"), "{}", lines[0]);

    // A terminal pipeline: the dead-or-dying honesty rides the
    // pipeline line (the terminality mapping is the registry's own
    // verdict function).
    let lines = worker::lease_banner_lines(
        &lease,
        BANNER_NOW,
        &PipelineFacts::Fetched {
            status: "success".to_string(),
            web_url: "u".to_string(),
        },
    );
    assert!(
        lines[1]
            .contains("[success — terminal: the run is dead or dying, the sweep will reclaim it]"),
        "{}",
        lines[1]
    );

    // An unfetchable pipeline status degrades one line (the banner
    // is information, never a gate) and still links the pipeline.
    let lines = worker::lease_banner_lines(
        &lease,
        BANNER_NOW,
        &PipelineFacts::Unknown {
            reason: "no gitlab.com token".to_string(),
        },
    );
    assert!(
        lines[1].starts_with("  pipeline 3106349240 [status unknown: no gitlab.com token] "),
        "{}",
        lines[1]
    );
    assert!(
        lines[1].ends_with("/-/pipelines/3106349240"),
        "the unknown line still links the pipeline: {}",
        lines[1]
    );

    // A lease with no pipeline behind it (an operator run) and no
    // issue pointer: those lines say so / drop out.
    let mut bare = lease_fixture();
    bare.pipeline_id = None;
    bare.issue = None;
    let lines = worker::lease_banner_lines(&bare, BANNER_NOW, &PipelineFacts::None);
    assert_eq!(
        lines[1],
        "  pipeline none (an operator run — no dispatch behind this lease)"
    );
    assert_eq!(lines.len(), 3, "no issue pointer, no reports line");

    // An unparseable created timestamp keeps the raw value (the age
    // is unknown, not guessed).
    let mut raw_created = lease_fixture();
    raw_created.created = "yesterday-ish".to_string();
    let lines = worker::lease_banner_lines(&raw_created, BANNER_NOW, &PipelineFacts::None);
    assert!(
        lines[0].contains("lease created yesterday-ish (unparseable age)"),
        "{}",
        lines[0]
    );
}

#[test]
fn duration_compact_formats_the_banners_units() {
    // The design's examples (14m, 11h46m) plus the unit boundaries.
    for (secs, want) in [
        (0, "0s"),
        (45, "45s"),
        (59, "59s"),
        (60, "1m"),
        (14 * 60, "14m"),
        (59 * 60 + 59, "59m"),
        (3_600, "1h"),
        (11 * 3_600 + 46 * 60, "11h46m"),
        (86_400 - 1, "23h59m"),
        (86_400, "1d"),
        (86_400 + 3 * 3_600, "1d3h"),
        (-5, "0s"),
    ] {
        assert_eq!(worker::format_duration_compact(secs), want, "{secs}s");
    }
}

// --- the real binary against a fake gcloud (the lease.rs pattern) ---

/// The fake `gcloud` for the attach resolution tests: the storage
/// verb family over a directory (the registry fake's shape), the
/// `compute instances list` JSON document, and the legacy
/// `beta compute ssh` seat (argv recorded, exit 0 — the seat "opened
/// and closed"). The bin dir is FIRST on the child's PATH, so every
/// leg is deterministic and offline.
struct FakeAttachBins {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl FakeAttachBins {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("objects")).unwrap();
        std::fs::create_dir_all(dir.path().join("gens")).unwrap();
        std::fs::write(dir.path().join("instances.json"), "[]").unwrap();
        let root = dir.path().display();
        std::fs::write(
            dir.path().join("gcloud"),
            format!(
                "#!/bin/sh\n\
                 ROOT={root}\n\
                 printf '%s\\n' \"$@\" >> $ROOT/argv\n\
                 if [ -f $ROOT/fail-storage ]; then\n\
                 case \"$1\" in storage) exit 1;; esac\n\
                 fi\n\
                 url=\n\
                 for arg in \"$@\"; do\n\
                 case \"$arg\" in gs://*) url=\"$arg\";; esac\n\
                 done\n\
                 key=${{url#gs://test-bucket/}}\n\
                 case \"$1 $2\" in\n\
                 'storage cat')\n\
                 if [ -f \"$ROOT/objects/$key\" ]; then cat \"$ROOT/objects/$key\"; exit 0; fi\n\
                 exit 1\n\
                 ;;\n\
                 'storage ls')\n\
                 case \"$url\" in\n\
                 */) find \"$ROOT/objects/$key\" -type f 2>/dev/null | sed \"s|^$ROOT/objects/|gs://test-bucket/|\" | sort\n\
                 exit 0\n\
                 ;;\n\
                 *) if [ -f \"$ROOT/objects/$key\" ]; then echo \"$url\"; exit 0; fi\n\
                 exit 1\n\
                 ;;\n\
                 esac\n\
                 ;;\n\
                 'storage objects')\n\
                 if [ -f \"$ROOT/gens/$key\" ]; then\n\
                 printf '{{\"name\": \"%s\", \"generation\": \"%s\"}}\\n' \"$url\" \"$(cat \"$ROOT/gens/$key\")\"\n\
                 exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
                 esac\n\
                 case \"$1 $2 $3\" in\n\
                 'compute instances list')\n\
                 cat \"$ROOT/instances.json\"\n\
                 exit 0\n\
                 ;;\n\
                 'beta compute ssh')\n\
                 printf '%s\\n' \"$@\" > $ROOT/ssh-argv\n\
                 exit 0\n\
                 ;;\n\
                 esac\n\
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
        Self { dir, home }
    }

    /// Make every subsequent `gcloud storage` verb fail (the
    /// unreadable-bucket shape: cat fails, the ls oracles fail, the
    /// prefix listing fails).
    fn fail_storage(&self) {
        std::fs::write(self.dir.path().join("fail-storage"), "").unwrap();
    }

    /// Plant a lease object (a fresh generation), the shape the
    /// registry's own writer produces.
    fn put_lease(&self, run_id: &str, body: &str) {
        let key = format!("runs/{run_id}/lease");
        let object = self.dir.path().join("objects").join(&key);
        std::fs::create_dir_all(object.parent().unwrap()).unwrap();
        std::fs::write(&object, body).unwrap();
        let gen_file = self.dir.path().join("gens").join(&key);
        std::fs::create_dir_all(gen_file.parent().unwrap()).unwrap();
        std::fs::write(&gen_file, "7").unwrap();
    }

    /// Plant the `gcloud compute instances list` answer.
    fn put_instances(&self, json: &str) {
        std::fs::write(self.dir.path().join("instances.json"), json).unwrap();
    }

    /// The PATH selecting the fakes.
    fn path(&self) -> String {
        format!("{}:/bin:/usr/bin", self.dir.path().display())
    }

    /// Every recorded argv line (all verbs, invocation order).
    fn argv_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The recorded seat argv (the legacy `gcloud beta compute ssh`
    /// the no-private-key path takes), or none when no seat opened.
    fn ssh_argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("ssh-argv"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

/// The real binary with a SCRUBBED environment: no reserved or
/// dispatch variables, no registry bucket (tests set it per leg), no
/// gitlab.com token, HOME pointed at an empty directory (so the
/// glab-config fallback resolves nothing and the banner's pipeline
/// GET degrades offline-deterministically), a controlled cwd, and
/// the fake bins' PATH.
fn scrubbed_attach_lrd(cwd: &Path, bins: &FakeAttachBins) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lrd"));
    for (key, _) in std::env::vars() {
        if lrd::trust::is_reserved_name(&key) {
            command.env_remove(&key);
        }
    }
    for key in [
        "CI_PIPELINE_ID",
        "CI_PROJECT_PATH",
        "AGENT_TARGET_ISSUE",
        "AGENT_TARGET_PROJECT",
        "AGENT_COORDINATOR_SSH_KEY",
        "LRD_REGISTRY_BUCKET",
        "LRD_LEASE_TTL",
        "LRD_TF_DIR",
        "GITLAB_COM_TOKEN",
    ] {
        command.env_remove(key);
    }
    command.env("HOME", bins.home.path().display().to_string());
    command.current_dir(cwd);
    command.env("PATH", bins.path());
    command.stdin(Stdio::null());
    command
}

/// A scratch directory for `run_id` carrying a tfvars with a
/// DELIBERATELY wrong project/zone: any resolution that reads it (as
/// today's ladder does) is distinguishable from the lease's facts.
fn plant_scratch_with_wrong_tfvars(cwd: &Path, run_id: &str) {
    let scratch = cwd.join(".lrd-runs").join(run_id);
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(
        scratch.join(format!("{run_id}.tfvars.json")),
        serde_json::json!({"project": "wrong-project", "zone": "wrong-zone"}).to_string(),
    )
    .unwrap();
    std::fs::write(scratch.join(run::RUN_LOCK_NAME), "pid=999999\n").unwrap();
    std::fs::write(scratch.join(worker::TFSTATE_NAME), "{\"version\":4}").unwrap();
}

/// The instance-listing answer naming `name` in project/zone (the
/// remote ladder's lookup target).
fn instances_json(name: &str) -> String {
    serde_json::json!([{
        "name": name,
        "zone": "https://www.googleapis.com/compute/v1/projects/REPLACE_ME_PROJECT/zones/us-east1-b",
        "status": "RUNNING"
    }])
    .to_string()
}

/// The wall clock as unix seconds for lease fixtures whose ages
/// must render relative to "now".
fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed()
}

/// A lease body for `run_id` whose created/expires bracket the real
/// wall clock (age/expiry render non-trivially), with the fixture
/// routing facts. The +60s on `expires_at` keeps the banner's
/// truncated rendering stable ("11h", never "10h59m") for the
/// sub-minute test runtime.
fn live_lease_body(run_id: &str) -> String {
    let now = now_unix_secs();
    serde_json::to_string(&LeaseRecord {
        run_id: run_id.to_string(),
        generation: "gen-a".to_string(),
        state: RecordState::Live,
        created: lrd::registry::format_rfc3339_utc(now - 14 * 60),
        expires_at: lrd::registry::format_rfc3339_utc(now + 11 * 3_600 + 60),
        pipeline_id: None,
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: format!("lrd-{run_id}-vm"),
        prefix: format!("lrd-{run_id}-"),
        issue: Some(IssuePointer {
            project: "owner/repo".to_string(),
            iid: 57,
        }),
    })
    .unwrap()
}

#[test]
fn attach_resolves_through_the_lease_and_shadows_stale_scratch() {
    // The design's run-handle-ambiguity fix, end to end: local
    // scratch SURVIVES with wrong routing facts, but the lease is
    // generation-current — the seat must route by the lease, and the
    // banner must say whose run it is, before any connection.
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    bins.put_lease("lease-hit", &live_lease_body("lease-hit"));
    plant_scratch_with_wrong_tfvars(&cwd, "lease-hit");
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .args(["attach", "lease-hit"])
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // The banner: liveness (age/expiry are real-clock relative, so
    // prefix + unit asserted), routing facts, and the issue pointer.
    let mut lines = stdout.lines();
    let first = lines.next().unwrap();
    assert!(
        first.starts_with("run lease-hit: live — lease acquired ")
            && first.contains(" expires in 11h"),
        "{stdout}"
    );
    assert_eq!(
        lines.next(),
        Some("  pipeline none (an operator run — no dispatch behind this lease)")
    );
    assert_eq!(
        lines.next(),
        Some("  vm lrd-lease-hit-vm (REPLACE_ME_PROJECT/us-east1-b), prefix lrd-lease-hit-")
    );
    assert_eq!(lines.next(), Some("  reports to owner/repo#57"));
    assert_eq!(
        lines.next(),
        Some("attaching to lrd-lease-hit-vm (REPLACE_ME_PROJECT/us-east1-b)")
    );
    // The seat routed by the LEASE's facts, not the scratch's.
    let ssh = bins.ssh_argv();
    assert!(ssh.contains(&"lrd-lease-hit-vm".to_string()), "{ssh:?}");
    assert!(ssh.contains(&"REPLACE_ME_PROJECT".to_string()), "{ssh:?}");
    assert!(
        !ssh.contains(&"wrong-project".to_string()),
        "the stale scratch must not route the seat: {ssh:?}"
    );
    // The design's §4 lookup shape: the one get_with_generation
    // (cat, then describe) on the lease key — the scratch's tfvars
    // were never opened.
    let argv = bins.argv_log();
    let cat = argv.iter().position(|a| a == "cat").unwrap();
    let describe = argv.iter().position(|a| "objects" == a.as_str()).unwrap();
    assert!(cat < describe, "{argv:?}");
    assert!(
        argv.contains(&"gs://test-bucket/runs/lease-hit/lease".to_string()),
        "{argv:?}"
    );
}

#[test]
fn attach_ladder_is_unchanged_when_the_registry_is_unconfigured() {
    // The ladder's own lines are byte-identical to today's — the
    // only addition is the one-line unconfigured notice: no storage
    // verb runs at all, and the remote ladder prints its exact
    // lines (the coordinator seat: no scratch, instance lookup,
    // seat).
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    bins.put_instances(&instances_json("lrd-unconf-1-vm"));
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .args(["attach", "unconf-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "no local scratch for run \"unconf-1\" (looked at .lrd-runs/unconf-1) — looking \
             up lrd-unconf-1-vm via gcloud (your own credentials; attach needs IAP-capable, \
             operator-grade gcloud)"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("attaching to lrd-unconf-1-vm (REPLACE_ME_PROJECT/us-east1-b)"),
        "{stdout}"
    );
    assert!(
        !bins.argv_log().iter().any(|a| a == "storage"),
        "no registry read may happen unconfigured: {:?}",
        bins.argv_log()
    );
    assert!(bins.ssh_argv().contains(&"REPLACE_ME_PROJECT".to_string()));
}

#[test]
fn attach_notices_and_falls_back_when_the_registry_has_no_lease() {
    // No lease for the id: one notice line, then today's ladder.
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    bins.put_instances(&instances_json("lrd-nolease-1-vm"));
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .args(["attach", "nolease-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with(
            "no lease for this run id in the registry — resolving via the local scratch \
             / gcloud fallbacks\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("attaching to lrd-nolease-1-vm (REPLACE_ME_PROJECT/us-east1-b)"),
        "{stdout}"
    );
}

#[test]
fn attach_degrades_loudly_when_the_registry_is_unreadable() {
    // An unreadable bucket (the operator's credential cannot see it,
    // or gcloud is broken) must not masquerade as "no lease" — the
    // notice names the failure, then the ladder runs.
    let bins = FakeAttachBins::new();
    bins.fail_storage();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    bins.put_instances(&instances_json("lrd-unread-1-vm"));
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .args(["attach", "unread-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("the run registry could not be read ("),
        "{stdout}"
    );
    assert!(
        stdout.contains("local scratch / gcloud fallbacks"),
        "{stdout}"
    );
    assert!(
        stdout.contains("attaching to lrd-unread-1-vm (REPLACE_ME_PROJECT/us-east1-b)"),
        "{stdout}"
    );
}

#[test]
fn attach_degrades_loudly_on_an_unparseable_lease() {
    // A lease body that fails the registry's cross-checks: loud
    // notice with the reason, then the ladder.
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    bins.put_lease("unpars-1", "not a lease body");
    bins.put_instances(&instances_json("lrd-unpars-1-vm"));
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .args(["attach", "unpars-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("the run's lease body failed its cross-checks (not a valid lease body"),
        "{stdout}"
    );
    assert!(
        stdout.contains("attaching to lrd-unpars-1-vm (REPLACE_ME_PROJECT/us-east1-b)"),
        "{stdout}"
    );
}

#[test]
fn attach_prints_the_expired_banner_and_still_attempts_the_seat() {
    // An expired lease is honest about it and still lets the
    // operator try (the VM may be up inside the reclaim window —
    // debugging a zombie beats staring at one).
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let now = now_unix_secs();
    let body = serde_json::to_string(&LeaseRecord {
        run_id: "expired-1".to_string(),
        generation: "gen-a".to_string(),
        state: RecordState::Live,
        created: lrd::registry::format_rfc3339_utc(now - 14 * 3_600),
        expires_at: lrd::registry::format_rfc3339_utc(now - 2 * 3_600),
        pipeline_id: None,
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: "lrd-expired-1-vm".to_string(),
        prefix: "lrd-expired-1-".to_string(),
        issue: None,
    })
    .unwrap();
    bins.put_lease("expired-1", &body);
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .args(["attach", "expired-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("run expired-1: lease expired 2h ago — the run is dead or dying"),
        "{stdout}"
    );
    assert!(
        stdout.contains("attaching to lrd-expired-1-vm (REPLACE_ME_PROJECT/us-east1-b)"),
        "{stdout}"
    );
    assert!(!bins.ssh_argv().is_empty(), "the seat was still attempted");
}

#[test]
fn attach_banner_degrades_the_pipeline_line_without_a_token() {
    // A lease naming a pipeline + no resolvable token: the banner
    // still prints (information, never a gate) with the honest
    // unknown and the constructed link.
    let bins = FakeAttachBins::new();
    let cwd = bins.home.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let now = now_unix_secs();
    let mut lease = serde_json::from_str::<LeaseRecord>(&live_lease_body("notoken-1")).unwrap();
    lease.pipeline_id = Some(3_106_349_240);
    bins.put_lease("notoken-1", &serde_json::to_string(&lease).unwrap());
    let _ = now;
    let output = scrubbed_attach_lrd(&cwd, &bins)
        .env("LRD_REGISTRY_BUCKET", "test-bucket")
        .args(["attach", "notoken-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("  pipeline 3106349240 [status unknown: "),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "{}/-/pipelines/3106349240",
            lrd::gitlab::PROJECT_WEB_URL
        )),
        "{stdout}"
    );
    // The seat opened regardless.
    assert!(!bins.ssh_argv().is_empty(), "empty");
}

// --- attach argument parsing (the modes) ---

#[test]
fn parse_attach_args_takes_one_run_id_and_at_most_one_mode() {
    use lrd::worker::{AttachArgs, AttachMode};
    let parse = |v: &[&str]| worker::parse_attach_args(&owned(v));
    // The default is the seat; the modes are flags in any order and
    // idempotent when repeated (the --force precedent).
    assert_eq!(
        parse(&["cve-1234"]).unwrap(),
        AttachArgs {
            run_id: "cve-1234".to_string(),
            mode: AttachMode::Seat,
        }
    );
    assert_eq!(
        parse(&["cve-1234", "--trace"]).unwrap().mode,
        AttachMode::Trace
    );
    assert_eq!(
        parse(&["--serial", "cve-1234"]).unwrap().mode,
        AttachMode::Serial { appliance: false }
    );
    assert_eq!(
        parse(&["cve-1234", "--serial", "--appliance"])
            .unwrap()
            .mode,
        AttachMode::Serial { appliance: true }
    );
    assert_eq!(
        parse(&["--appliance", "--serial", "cve-1234", "--serial"])
            .unwrap()
            .mode,
        AttachMode::Serial { appliance: true }
    );
    // The modes are exclusive: an interactive shell and a streaming
    // trace cannot share one terminal honestly.
    assert_eq!(
        parse(&["cve-1234", "--trace", "--serial"]).unwrap_err(),
        WorkerParseError::IncompatibleModes
    );
    assert_eq!(
        parse(&["--serial", "--trace", "cve-1234"]).unwrap_err(),
        WorkerParseError::IncompatibleModes
    );
    // --appliance only modifies --serial.
    assert_eq!(
        parse(&["cve-1234", "--appliance"]).unwrap_err(),
        WorkerParseError::ApplianceWithoutSerial
    );
    // The shared grammar: help, exactly one run id, validity.
    assert_eq!(parse(&["-h"]).unwrap_err(), WorkerParseError::HelpRequested);
    assert_eq!(parse(&[]).unwrap_err(), WorkerParseError::RunIdRequired);
    assert_eq!(
        parse(&["Bad!"]).unwrap_err(),
        WorkerParseError::InvalidRunId("Bad!".to_string())
    );
    assert_eq!(
        parse(&["a", "b"]).unwrap_err(),
        WorkerParseError::UnexpectedArgument("b".to_string())
    );
    assert_eq!(
        parse(&["cve-1234", "--bogus"]).unwrap_err(),
        WorkerParseError::UnknownArgument("--bogus".to_string())
    );
}
