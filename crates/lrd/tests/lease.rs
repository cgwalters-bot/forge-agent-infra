//! Tests for the run registry lease wiring (work item #20,
//! build-list item 2 of docs/research/lifecycle-binding.md): the
//! lease `lrd run` acquires as its FIRST cloud effect and the
//! release on every teardown path.
//!
//! Two layers, per the repo's testing contract:
//!
//! - The PURE rows: the TTL derivation (including the pin against
//!   the REAL `.gitlab-ci.yml` phase timeouts the design derives
//!   `expires_at` from), the opt-in gate's env resolution, the
//!   lease record's field population, and the dispatch-variable
//!   parses.
//! - The REAL-BINARY rows: the actual `lrd` driven as a subprocess
//!   (the `CARGO_BIN_EXE_lrd` pattern) with a PATH-injected fake
//!   `gcloud` (the iap-ssh/reap/registry fake pattern) and a fake
//!   `tofu` — so the run flow itself is exercised offline: the
//!   lease is the first cloud effect (a fenced create creates
//!   NOTHING — no scratch, no lock, no tfvars), the loser's 412
//!   renders the winner's facts in the run's own output, every
//!   teardown path releases (a failed destroy keeps the lease, the
//!   design's rule), and an UNCONFIGURED registry behaves exactly
//!   as today (zero storage calls, the same failure shape).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use lrd::registry::{self, IssuePointer, LeaseRecord, RecordState, TeardownOutcome};
use lrd::run;

// --- the pure rows ---

#[test]
fn lease_ttl_parses_the_ci_duration_shapes() {
    assert_eq!(run::parse_lease_ttl("3600").unwrap(), 3_600);
    assert_eq!(run::parse_lease_ttl("90m").unwrap(), 5_400);
    assert_eq!(run::parse_lease_ttl("12h").unwrap(), 43_200);
    assert_eq!(run::parse_lease_ttl("7d").unwrap(), 604_800);
    assert_eq!(run::parse_lease_ttl("45s").unwrap(), 45);
    // Zero would make the lease dead on arrival.
    assert!(run::parse_lease_ttl("0").is_err());
    assert!(run::parse_lease_ttl("0h").is_err());
    // Garbage and negative shapes are refused, naming the variable.
    for bad in ["", "abc", "3x", "-5", "m3", "999999999999999999999999"] {
        let err = run::parse_lease_ttl(bad).unwrap_err();
        assert!(err.contains(run::LRD_LEASE_TTL_ENV), "{bad}: {err}");
    }
}

#[test]
fn lease_ttl_derives_from_the_dispatch_shape() {
    // A dispatched run (a pipeline id is present exactly when the
    // run rides one): the phase-timeout-sum default, doubled for
    // margin — 12h.
    assert_eq!(
        run::lease_ttl_secs(Some(3_146_150_194), None),
        run::DISPATCHED_LEASE_TTL_SECS
    );
    assert_eq!(run::DISPATCHED_LEASE_TTL_SECS, 12 * 60 * 60);
    // An operator run: 7 days.
    assert_eq!(
        run::lease_ttl_secs(None, None),
        run::OPERATOR_LEASE_TTL_SECS
    );
    assert_eq!(run::OPERATOR_LEASE_TTL_SECS, 7 * 24 * 60 * 60);
    // An override (the --lease-ttl flag or the dispatch's smaller
    // value) wins over both defaults.
    assert_eq!(run::lease_ttl_secs(Some(1), Some(90)), 90);
    assert_eq!(run::lease_ttl_secs(None, Some(90)), 90);
}

#[test]
fn lease_bucket_env_is_the_opt_in_gate() {
    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };
    // Absent, empty, and whitespace-only: OFF — today's behavior.
    assert_eq!(run::lease_bucket_from_env(&env(&[])).unwrap(), None);
    assert_eq!(
        run::lease_bucket_from_env(&env(&[(run::LRD_REGISTRY_BUCKET_ENV, "")])).unwrap(),
        None
    );
    assert_eq!(
        run::lease_bucket_from_env(&env(&[(run::LRD_REGISTRY_BUCKET_ENV, "  ")])).unwrap(),
        None
    );
    // Set and valid: the bucket, trimmed.
    assert_eq!(
        run::lease_bucket_from_env(&env(&[(run::LRD_REGISTRY_BUCKET_ENV, "lrd-run-registry")]))
            .unwrap(),
        Some("lrd-run-registry".to_string())
    );
    assert_eq!(
        run::lease_bucket_from_env(&env(&[(run::LRD_REGISTRY_BUCKET_ENV, " b2c ")])).unwrap(),
        Some("b2c".to_string())
    );
    // Invalid shapes are refused (a configured registry must be
    // addressable; a typo fails here, not as a deep gcloud 404).
    for bad in ["x", "A-B", "-abc", "abc-", "a_b!", "UPPER", "a b"] {
        assert!(
            run::lease_bucket_from_env(&env(&[(run::LRD_REGISTRY_BUCKET_ENV, bad)])).is_err(),
            "{bad} must be refused"
        );
    }
}

#[test]
fn pipeline_and_issue_pointer_parse_from_the_dispatch_env() {
    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    };
    // No CI: an operator run, no pipeline, no pointer.
    assert_eq!(run::pipeline_id_from_env(&env(&[])).unwrap(), None);
    assert_eq!(run::issue_pointer_from_env(&env(&[])).unwrap(), None);
    // A dispatched run: the pipeline routes the fast path, the
    // target issue points the sweep's note, the target project
    // defaults to the dispatching project.
    assert_eq!(
        run::pipeline_id_from_env(&env(&[("CI_PIPELINE_ID", "3146150194")])).unwrap(),
        Some(3_146_150_194)
    );
    assert_eq!(
        run::issue_pointer_from_env(&env(&[
            ("AGENT_TARGET_ISSUE", "20"),
            ("CI_PROJECT_PATH", "REPLACE_ME_GROUP/forge-agent-infra"),
        ]))
        .unwrap(),
        Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        })
    );
    // AGENT_TARGET_PROJECT wins over CI_PROJECT_PATH (the
    // cross-reference-issue shape).
    assert_eq!(
        run::issue_pointer_from_env(&env(&[
            ("AGENT_TARGET_ISSUE", "15"),
            ("AGENT_TARGET_PROJECT", "users/example-user/fork"),
            ("CI_PROJECT_PATH", "redhat/other"),
        ]))
        .unwrap()
        .map(|p| p.project),
        Some("users/example-user/fork".to_string())
    );
    // A no-target dispatch (--no-target, or an MR-targeted one):
    // no pointer, not an error.
    assert_eq!(
        run::issue_pointer_from_env(&env(&[("CI_PROJECT_PATH", "redhat/other")])).unwrap(),
        None
    );
    // Confused shapes fail fast, naming the variable.
    assert!(run::pipeline_id_from_env(&env(&[("CI_PIPELINE_ID", "abc")])).is_err());
    assert!(run::issue_pointer_from_env(&env(&[("AGENT_TARGET_ISSUE", "xx")])).is_err());
    assert!(run::issue_pointer_from_env(&env(&[("AGENT_TARGET_ISSUE", "5")])).is_err());
    assert!(
        run::issue_pointer_from_env(&env(&[
            ("AGENT_TARGET_ISSUE", "5"),
            ("AGENT_TARGET_PROJECT", "not a path"),
        ]))
        .is_err()
    );
}

#[test]
fn build_lease_record_populates_every_field_and_the_expiry() {
    // The design's record shape, verbatim: run_id, generation,
    // state, created, expires_at, pipeline_id, project, zone, vm,
    // prefix, issue.
    let now = registry::parse_rfc3339_utc("2026-12-05T09:00:00Z").unwrap();
    let record = run::build_lease_record(&run::LeaseFacts {
        run_id: "lifecycle-1".to_string(),
        generation: "0f3a1b2c3d4e5f60-0000abcd".to_string(),
        pipeline_id: Some(3_146_150_194),
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        issue: Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        }),
        ttl_secs: 43_200,
        now_unix: now,
    })
    .unwrap();
    assert_eq!(record.run_id, "lifecycle-1");
    assert_eq!(record.generation, "0f3a1b2c3d4e5f60-0000abcd");
    assert_eq!(record.state, RecordState::Live);
    assert_eq!(record.created, "2026-12-05T09:00:00Z");
    assert_eq!(record.expires_at, "2026-12-05T21:00:00Z");
    assert_eq!(record.pipeline_id, Some(3_146_150_194));
    assert_eq!(record.project, "REPLACE_ME_PROJECT");
    assert_eq!(record.zone, "us-east1-b");
    assert_eq!(record.vm, "lrd-lifecycle-1-vm");
    assert_eq!(record.prefix, "lrd-lifecycle-1-");
    assert_eq!(
        record.issue,
        Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        })
    );
    // The timestamps round-trip through the registry's parser (the
    // readers' format), and the expiry is created + TTL exactly.
    let created = registry::parse_rfc3339_utc(&record.created).unwrap();
    let expires = registry::parse_rfc3339_utc(&record.expires_at).unwrap();
    assert_eq!(expires - created, 43_200);
    // The format/parse pair is dual over a spread that crosses
    // month, year, and leap-day boundaries.
    for stamp in [
        "1970-01-01T00:00:00Z",
        "2026-12-31T23:59:59Z",
        "2027-01-01T00:00:00Z",
        "2028-02-29T12:34:56Z",
        "2026-03-01T00:00:00Z",
    ] {
        let unix = registry::parse_rfc3339_utc(stamp).unwrap();
        assert_eq!(registry::format_rfc3339_utc(unix), stamp);
    }
    // A TTL no clock can represent is refused at the door (an
    // unparseable expires_at would read as never-expiring — the
    // opposite of the bound's meaning).
    assert!(
        run::build_lease_record(&run::LeaseFacts {
            run_id: "lifecycle-1".to_string(),
            generation: "g1".to_string(),
            pipeline_id: None,
            project: "p".to_string(),
            zone: "z".to_string(),
            issue: None,
            ttl_secs: u64::MAX,
            now_unix: now,
        })
        .is_err()
    );
}

// --- the real binary, offline (fake gcloud + fake tofu on PATH) ---

/// A minimal VALID Nickel spec (the tests/resolve.rs fixture shape:
/// no output targets, so no bounds file is read; the in-process
/// interpreter resolves it offline).
const SPEC: &str = r#"{
  schema_version = 0,
  name = "lease-test",
  description = "The lease wiring test spec.",
  forge_token_enabled = false,
  egress = {
    mode = 'get-proxy,
    allowlist = [],
    dns = "appliance-only",
  },
  gcp = {
    project = "REPLACE_ME_PROJECT",
    region = "us-east1",
    zone = "us-east1-b",
    labels = { app = "lrd" },
  },
  instances = {
    dev = {
      machine_type = "e2-small",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = null,
      tools = ["opencode"],
    },
    "target-1" = {
      machine_type = "n2-standard-2",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = null,
      disk_gb = 50,
    },
    appliance = {
      machine_type = "e2-small",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = "lrd-appliance",
      services = [ { name = "l7-proxy", kind = "squid", port = 3128 } ],
    },
  },
  capabilities = {
    "inference.example" = { models = ["zai-org/glm-5-3"], api = "chat-completions" },
  },
  access = {
    transport = "iap-ssh-oslogin",
    administrators = ["user:REPLACE_ME_ADMIN@example.com"],
  },
  lifecycle = { ttl_hours = null },
}"#;

/// The bucket every fake-bin leg configures (a valid name, the
/// module default's shape).
const BUCKET: &str = "test-bucket";

/// A throwaway directory removed on drop (`tempfile::TempDir`).
struct TempDir(tempfile::TempDir);

impl TempDir {
    fn new() -> Self {
        Self(tempfile::tempdir().expect("create temp dir"))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

/// The fake binaries: a `gcloud` implementing the storage verb
/// family over a directory (the registry/reap fake pattern — real
/// subprocesses, offline) and a `tofu` whose exit code a marker file
/// controls. The bin dir is FIRST on the child's PATH, so the fake
/// `tofu` shadows any real one and every leg is deterministic.
struct FakeBins {
    dir: tempfile::TempDir,
}

impl FakeBins {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("objects")).unwrap();
        std::fs::create_dir_all(dir.path().join("gens")).unwrap();
        let root = dir.path().display();
        // The fake gcloud: cp-from-stdin under the precondition-0
        // fence (a fresh object generation per write), cat, the
        // exact-URL ls (the not-found oracle), objects describe
        // (the generation number), and rm under the read
        // generation. Every verb appends its argv to the log, in
        // invocation order — the ordering pins read it.
        std::fs::write(
            dir.path().join("gcloud"),
            format!(
                "#!/bin/sh\n\
                 ROOT={root}\n\
                 printf '%s\\n' \"$@\" >> $ROOT/argv\n\
                 url=\n\
                 for arg in \"$@\"; do\n\
                 case \"$arg\" in gs://*) url=\"$arg\";; esac\n\
                 done\n\
                 key=${{url#gs://{BUCKET}/}}\n\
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
                 if [ -f \"$ROOT/objects/$key\" ]; then echo \"$url\"; exit 0; fi\n\
                 exit 1\n\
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
                 if [ \"$cur\" = \"$prematch\" ]; then\n\
                 mkdir -p \"$(dirname \"$ROOT/trash/$key\")\"\n\
                 mv \"$ROOT/objects/$key\" \"$ROOT/trash/$key\"\n\
                 rm -f \"$ROOT/gens/$key\"\n\
                 exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
                 *) exit 1;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        // The fake tofu: exit 0 by default, exit 1 with the marker
        // (the failed-destroy leg). Shadowing any real tofu on the
        // machine keeps every leg deterministic.
        std::fs::write(
            dir.path().join("tofu"),
            "#!/bin/sh\nif [ -f \"$(dirname \"$0\")/tofu-fail\" ]; then exit 1; fi\nexit 0\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["gcloud", "tofu"] {
                std::fs::set_permissions(
                    dir.path().join(name),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap();
            }
        }
        Self { dir }
    }

    /// Make every subsequent `tofu` invocation fail (the
    /// infra-failure teardown shape).
    fn fail_tofu(&self) {
        std::fs::write(self.dir.path().join("tofu-fail"), "").unwrap();
    }

    /// The PATH selecting the fakes (the fake dir first, so `tofu`
    /// resolves to the fake everywhere).
    fn path(&self) -> String {
        format!("{}:/bin:/usr/bin", self.dir.path().display())
    }

    /// The recorded argv, one arg per line, in invocation order.
    fn argv_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The index of the first logged line equal to `arg`.
    fn arg_position(&self, arg: &str) -> Option<usize> {
        self.argv_log().iter().position(|line| line == arg)
    }

    /// An object body from the fake store.
    fn object(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.path().join("objects").join(key)).ok()
    }

    /// Whether an object exists in the fake store.
    fn has_object(&self, key: &str) -> bool {
        self.dir.path().join("objects").join(key).is_file()
    }

    /// An object body from the fake's trash (a released lease's
    /// body — the fake's rm moves instead of unlinking, so the
    /// release assertions can still read what was held).
    fn trash_object(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.path().join("trash").join(key)).ok()
    }

    /// Plant an object with a FRESH generation (a pre-existing
    /// winner, or a concurrent writer).
    fn put_object(&self, key: &str, body: &str) {
        let object = self.dir.path().join("objects").join(key);
        std::fs::create_dir_all(object.parent().unwrap()).unwrap();
        std::fs::write(&object, body).unwrap();
        let gen_file = self.dir.path().join("gens").join(key);
        std::fs::create_dir_all(gen_file.parent().unwrap()).unwrap();
        let next = std::fs::read_to_string(self.dir.path().join("counter"))
            .ok()
            .and_then(|c| c.trim().parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        std::fs::write(self.dir.path().join("counter"), next.to_string()).unwrap();
        std::fs::write(&gen_file, next.to_string()).unwrap();
    }
}

/// The real binary with a SCRUBBED environment: no reserved
/// variables (so the trust guard sees only what a leg plants), no
/// dispatch variables (so the lease fields come only from what the
/// leg sets), a controlled cwd and the fake bins' PATH.
fn scrubbed_lrd(cwd: &Path, bins: &FakeBins) -> Command {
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
    ] {
        command.env_remove(key);
    }
    command.current_dir(cwd);
    command.env("PATH", bins.path());
    command.stdin(Stdio::null());
    command
}

/// Write the spec fixture and a minimal tf module under `root`;
/// returns (spec path, tf dir path).
fn spec_and_tf_dir(root: &Path) -> (PathBuf, PathBuf) {
    let spec = root.join("spec.ncl");
    std::fs::write(&spec, SPEC).unwrap();
    let tf_dir = root.join("tf");
    std::fs::create_dir_all(&tf_dir).unwrap();
    std::fs::write(
        tf_dir.join("main.tf"),
        "resource \"google_compute_instance\" \"dev\" {}\n",
    )
    .unwrap();
    std::fs::write(tf_dir.join("variables.tf"), "variable \"x\" {}\n").unwrap();
    (spec, tf_dir)
}

/// A valid winner lease body for `run_id`, for pre-planting the 412
/// leg's holding racer.
fn winner_lease_body(run_id: &str) -> String {
    serde_json::to_string(&LeaseRecord {
        run_id: run_id.to_string(),
        generation: "winner0000beef-0000abcd".to_string(),
        state: RecordState::Live,
        created: "2026-12-04T09:00:00Z".to_string(),
        expires_at: "2026-12-04T21:00:00Z".to_string(),
        pipeline_id: Some(3_095_000_001),
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: format!("lrd-{run_id}-vm"),
        prefix: format!("lrd-{run_id}-"),
        issue: None,
    })
    .unwrap()
}

/// Run `lrd run --detach` to its (offline, deterministic) failure at
/// `tofu init` — the fake tofu fails — and return the output. Every
/// pre-apply step (trust guard, resolve, lease, scratch, lock,
/// tfvars) runs for real.
fn run_detached(
    cwd: &Path,
    bins: &FakeBins,
    run_id: &str,
    bucket: Option<&str>,
    extra: &[&str],
) -> Output {
    let (spec, tf_dir) = spec_and_tf_dir(cwd);
    bins.fail_tofu();
    let mut command = scrubbed_lrd(cwd, bins);
    if let Some(bucket) = bucket {
        command.env(run::LRD_REGISTRY_BUCKET_ENV, bucket);
    }
    command
        .args([
            "run",
            spec.to_str().unwrap(),
            "--run-id",
            run_id,
            "--detach",
            "--tf-dir",
            tf_dir.to_str().unwrap(),
        ])
        .args(extra)
        .output()
        .expect("run lrd run")
}

#[test]
fn an_unconfigured_registry_behaves_exactly_as_today() {
    // The opt-in gate's no-behavior-change guarantee: with
    // LRD_REGISTRY_BUCKET unset, a run that fails before the apply
    // (the fake tofu fails init) behaves as the pre-lease code did —
    // the same failure, the same local effects (scratch, tfvars,
    // generation file, lock released), and ZERO gcloud storage
    // calls (the argv log is empty: no lease was acquired, nothing
    // was released, no cloud effect happened at all).
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let output = run_detached(tmp.path(), &bins, "gate-1", None, &[]);

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("tofu init"), "{stderr}");
    assert!(
        !stderr.contains("lease"),
        "no lease output may appear unconfigured: {stderr}"
    );
    // The pre-apply local effects are today's: the scratch with its
    // tfvars and generation file, the lock released by the
    // early-exit path.
    let scratch = tmp.path().join(".lrd-runs").join("gate-1");
    assert!(scratch.join("gate-1.tfvars.json").is_file());
    assert!(scratch.join(run::GENERATION_NAME).is_file());
    assert!(!scratch.join(run::RUN_LOCK_NAME).exists());
    // ZERO storage calls.
    assert!(
        bins.argv_log().is_empty(),
        "unconfigured must not touch gcloud storage: {:?}",
        bins.argv_log()
    );
}

/// The dispatched lease's field population: every record-shape
/// field, from the resolved spec and the dispatch environment, and
/// the dispatched default TTL (created + 12h — the phase-timeout
/// derivation, end to end).
fn assert_dispatched_lease_fields(lease: &LeaseRecord, generation: &str) {
    assert_eq!(lease.run_id, "lease-1");
    assert_eq!(lease.generation, generation);
    assert_eq!(lease.state, RecordState::Live);
    assert_eq!(lease.pipeline_id, Some(3_146_150_194));
    assert_eq!(lease.project, "REPLACE_ME_PROJECT");
    assert_eq!(lease.zone, "us-east1-b");
    assert_eq!(lease.vm, "lrd-lease-1-vm");
    assert_eq!(lease.prefix, "lrd-lease-1-");
    assert_eq!(
        lease.issue,
        Some(IssuePointer {
            project: "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
            iid: 20,
        })
    );
    let created = registry::parse_rfc3339_utc(&lease.created).unwrap();
    let expires = registry::parse_rfc3339_utc(&lease.expires_at).unwrap();
    assert_eq!(
        expires - created,
        i64::try_from(run::DISPATCHED_LEASE_TTL_SECS).unwrap()
    );
}

#[test]
fn a_configured_dispatched_run_leases_then_releases_on_early_exit() {
    // The full acquire row: a dispatched run (pipeline + target
    // issue in the environment) acquires the lease as its FIRST
    // cloud effect — before the scratch, the lock, and the tfvars —
    // with every field populated, and the pre-apply failure path
    // (the fake tofu fails init, --detach so this process owns the
    // releases) releases it in the record-first order.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let mut command = scrubbed_lrd(cwd, &bins);
    let (spec, tf_dir) = spec_and_tf_dir(cwd);
    bins.fail_tofu();
    let output = command
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .env("CI_PIPELINE_ID", "3146150194")
        .env("AGENT_TARGET_ISSUE", "20")
        .env("AGENT_TARGET_PROJECT", "REPLACE_ME_GROUP/forge-agent-infra")
        .args([
            "run",
            spec.to_str().unwrap(),
            "--run-id",
            "lease-1",
            "--detach",
            "--tf-dir",
            tf_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run lrd run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("tofu init"), "{stderr}");

    // THE ORDERING PIN: the first cloud effect of the whole run is
    // the lease's precondition-0 create (the first gs:// URL the
    // fake saw), which happens before the scratch exists — and the
    // scratch/lock/tfvars DO exist by the failure, so the create
    // precedes them.
    let log = bins.argv_log();
    let first_url = log.iter().find(|line| line.starts_with("gs://"));
    assert_eq!(
        first_url.map(String::as_str),
        Some("gs://test-bucket/runs/lease-1/lease"),
        "the lease create must be the first cloud effect: {log:?}"
    );

    // The lease body carries every field, from the resolved spec
    // and the dispatch environment.
    let scratch = cwd.join(".lrd-runs").join("lease-1");
    let generation = std::fs::read_to_string(scratch.join(run::GENERATION_NAME))
        .unwrap()
        .trim()
        .to_string();
    let lease = registry::parse_lease_body(
        "lease-1",
        &bins
            .object("runs/lease-1/lease")
            .or_else(|| bins.trash_object("runs/lease-1/lease"))
            .unwrap(),
    )
    .unwrap();
    assert_dispatched_lease_fields(&lease, &generation);

    // The early-exit release: the terminal record (`failed` — the
    // run died mid-bring-up, nothing was applied) exists, the lease
    // object is gone, and the RECORD was written BEFORE the lease
    // delete (the crash-safe order).
    let record_key = format!("runs/lease-1/records/{generation}.json");
    let record =
        registry::parse_record_body("lease-1", &generation, &bins.object(&record_key).unwrap())
            .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Failed);
    assert!(!bins.has_object("runs/lease-1/lease"));
    let record_pos = bins
        .arg_position(&format!("gs://{BUCKET}/{record_key}"))
        .expect("the record create is in the log");
    let rm_pos = bins
        .arg_position("rm")
        .expect("the lease delete is in the log");
    assert!(
        record_pos < rm_pos,
        "record-first: the record create must precede the lease delete: {:?}",
        bins.argv_log()
    );
    // The release is reported in the run's own output.
    assert!(
        stderr.contains("run-registry lease for \"lease-1\" released"),
        "{stderr}"
    );

    // The id is free again: a same-id acquire (the tombstone-frees-
    // id rule, through the real subprocess path) succeeds.
    let path = bins.path();
    let mut store = registry::GcloudStorage::new(BUCKET, &path);
    let replacement = run::build_lease_record(&run::LeaseFacts {
        run_id: "lease-1".to_string(),
        generation: "replacement00-00000001".to_string(),
        pipeline_id: None,
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        issue: None,
        ttl_secs: 3_600,
        now_unix: registry::parse_rfc3339_utc("2026-12-05T09:00:00Z").unwrap(),
    })
    .unwrap();
    registry::acquire(&mut store, &replacement).unwrap();
}

#[test]
fn the_lease_ttl_flag_overrides_the_derivation() {
    // `--lease-ttl` (the operator's channel) reaches the lease body
    // end to end: 37m instead of the dispatched 12h.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let output = run_detached(
        tmp.path(),
        &bins,
        "ttl-1",
        Some(BUCKET),
        &["--lease-ttl", "37m"],
    );

    assert!(!output.status.success());
    let lease = registry::parse_lease_body(
        "ttl-1",
        &bins
            .object("runs/ttl-1/lease")
            .or_else(|| bins.trash_object("runs/ttl-1/lease"))
            .unwrap(),
    )
    .unwrap();
    let created = registry::parse_rfc3339_utc(&lease.created).unwrap();
    let expires = registry::parse_rfc3339_utc(&lease.expires_at).unwrap();
    assert_eq!(expires - created, 2_220);
}

#[test]
fn a_held_lease_fails_the_run_fast_with_the_winners_facts() {
    // The 412 row: a pre-planted winner holds the id, the racer's
    // precondition-0 create is fenced, and the run fails FAST —
    // with the winner's facts rendered in the run's own output, and
    // NOTHING created (no scratch, no lock, no tfvars: the lease is
    // the first cloud effect, so its refusal precedes every local
    // effect too).
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    bins.put_object("runs/held-1/lease", &winner_lease_body("held-1"));
    let cwd = tmp.path();
    let (spec, tf_dir) = spec_and_tf_dir(cwd);
    bins.fail_tofu();
    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args([
            "run",
            spec.to_str().unwrap(),
            "--run-id",
            "held-1",
            "--detach",
            "--tf-dir",
            tf_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run lrd run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The winner's facts, usefully rendered (the design's fail-fast
    // message): the holding pipeline, the expiry, the generation,
    // and the remedies.
    assert!(stderr.contains("acquire run lease"), "{stderr}");
    assert!(stderr.contains("already leased"), "{stderr}");
    assert!(stderr.contains("3095000001"), "{stderr}");
    assert!(stderr.contains("2026-12-04T21:00:00Z"), "{stderr}");
    assert!(stderr.contains("winner0000beef"), "{stderr}");
    assert!(stderr.contains("wait out the lease"), "{stderr}");
    // NOTHING was created: no scratch, no lock, no tfvars — the
    // ordering guarantee from the loser's side.
    assert!(
        !cwd.join(".lrd-runs").join("held-1").exists(),
        "the loser must create nothing"
    );
    // And the winner's lease is untouched (no release ran).
    assert!(bins.has_object("runs/held-1/lease"));
    assert!(bins.arg_position("rm").is_none());
}

#[test]
fn a_successful_destroy_releases_the_lease() {
    // The normal teardown path: `lrd destroy` (the shared
    // destroy_scratch body — the same one the cleanup-watch child
    // and the teardown phase rode) releases the lease AFTER the
    // destroy, record-first, with the terminal record `destroyed`.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let scratch = prepare_scratch(cwd, "dest-1", "genok0000cafe-00000001");
    bins.put_object(
        "runs/dest-1/lease",
        &leased_body("dest-1", "genok0000cafe-00000001"),
    );

    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args(["destroy", "--force", "dest-1"])
        .output()
        .expect("run lrd destroy");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("run-registry lease for \"dest-1\" released"),
        "{stderr}"
    );
    assert!(stderr.contains("terminal record: destroyed"), "{stderr}");
    // Record-first, the record keyed by the actor's generation.
    let record_key = "runs/dest-1/records/genok0000cafe-00000001.json";
    let record = registry::parse_record_body(
        "dest-1",
        "genok0000cafe-00000001",
        &bins.object(record_key).unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Destroyed);
    assert!(!bins.has_object("runs/dest-1/lease"));
    assert!(!scratch.join(run::RUN_LOCK_NAME).exists());
    let record_pos = bins
        .arg_position(&format!("gs://{BUCKET}/{record_key}"))
        .unwrap();
    let rm_pos = bins.arg_position("rm").unwrap();
    assert!(record_pos < rm_pos, "{:?}", bins.argv_log());
}

#[test]
fn a_failed_destroy_keeps_the_lease_held() {
    // The infra-failure teardown path: the destroy itself fails
    // (the fake tofu exits 1), so the run id must NOT be
    // re-claimable while its environment may still exist — the
    // lockfile is kept, the lease is KEPT, no terminal record is
    // written (the design: "a failed teardown leaves the lease
    // held, exactly like run.lock today"; the TTL reclaims).
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let scratch = prepare_scratch(cwd, "dest-2", "genbad0000cafe-00000002");
    bins.put_object(
        "runs/dest-2/lease",
        &leased_body("dest-2", "genbad0000cafe-00000002"),
    );
    bins.fail_tofu();

    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args(["destroy", "--force", "dest-2"])
        .output()
        .expect("run lrd destroy");

    assert!(!output.status.success());
    // Both holds survive the failed destroy.
    assert!(
        bins.has_object("runs/dest-2/lease"),
        "the lease must stay held"
    );
    assert!(
        !bins.has_object("runs/dest-2/records/genbad0000cafe-00000002.json"),
        "no terminal record may be written for a live environment"
    );
    assert!(scratch.join(run::RUN_LOCK_NAME).exists());
    assert!(bins.arg_position("rm").is_none());
}

#[test]
fn a_failed_destroy_names_the_kept_lease_alongside_the_kept_lock() {
    // NIT 1's pin: the failed-destroy warning tells the operator
    // BOTH holds — the lockfile (today's message) and the lease
    // (the id stays leased, same-id re-dispatches 412, until the
    // destroy completes or the TTL reclaims).
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    prepare_scratch(cwd, "dest-3", "gennote0000-00000006");
    bins.put_object(
        "runs/dest-3/lease",
        &leased_body("dest-3", "gennote0000-00000006"),
    );
    bins.fail_tofu();

    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args(["destroy", "--force", "dest-3"])
        .output()
        .expect("run lrd destroy");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("the lockfile"), "{stderr}");
    assert!(
        stderr.contains("run-registry lease for \"dest-3\" stays held"),
        "{stderr}"
    );
    assert!(stderr.contains("TTL"), "{stderr}");
    // The lease is in fact still held.
    assert!(bins.has_object("runs/dest-3/lease"));
}

#[test]
fn an_unconfigured_destroy_notes_that_a_prior_lease_cannot_be_released() {
    // NIT 3's pin: the gate turned off between acquire and teardown
    // must not no-op SILENTLY — the destroy says, conditionally
    // (this actor cannot know whether the run leased), that a
    // prior lease waits out its TTL. And the unconfigured destroy
    // still makes ZERO storage calls.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    prepare_scratch(cwd, "dest-4", "genunco0000-00000007");

    let output = scrubbed_lrd(cwd, &bins)
        .args(["destroy", "--force", "dest-4"])
        .output()
        .expect("run lrd destroy");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the run registry is not configured"),
        "{stderr}"
    );
    assert!(
        stderr.contains("waits out its TTL for the reconcile pass's reclaim"),
        "{stderr}"
    );
    assert!(
        bins.argv_log().is_empty(),
        "unconfigured destroy must not touch gcloud storage: {:?}",
        bins.argv_log()
    );
}

#[test]
fn the_destroy_no_tfvars_refusal_points_at_the_lease_release_before_the_rm() {
    // SF1's pin: the no-tfvars refusal's manual-recovery guidance
    // names `lrd registry release` BEFORE removing the scratch —
    // the scratch's generation file is the release's receipt, and
    // deleting it first locks the id until the lease's TTL.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let scratch = prepare_scratch(cwd, "dest-5", "gentfvs0000-00000008");
    std::fs::remove_file(scratch.join("dest-5.tfvars.json")).unwrap();

    let output = scrubbed_lrd(cwd, &bins)
        .args(["destroy", "--force", "dest-5"])
        .output()
        .expect("run lrd destroy");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nothing to destroy"), "{stderr}");
    assert!(
        stderr.contains("lrd registry release dest-5"),
        "the refusal must name the lease release: {stderr}"
    );
    let release_pos = stderr.find("lrd registry release").unwrap();
    let receipt_pos = stderr.find(run::GENERATION_NAME).unwrap();
    let removal_pos = stderr.find("remove the directory").unwrap();
    assert!(
        release_pos < removal_pos && receipt_pos < removal_pos,
        "the release (and its receipt) must be named BEFORE the directory removal: {stderr}"
    );
    // The refusal is pure: no lease work ran (the bucket is unset
    // here, and the refusal precedes the release derivation).
    assert!(bins.argv_log().is_empty(), "empty");
}

#[test]
fn a_garbage_lease_ttl_env_fails_the_run_before_any_work_even_ungated() {
    // NIT 2's pin: LRD_LEASE_TTL gets the same early shape check
    // --lease-ttl gets in the parser — pre-build, pre-gate — so a
    // typo'd dispatch variable surfaces NOW, before the registry
    // is ever configured, instead of failing every post-cutover
    // run at the acquire. Nothing is created and no storage call
    // runs.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let (spec, tf_dir) = spec_and_tf_dir(cwd);
    bins.fail_tofu();
    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_LEASE_TTL_ENV, "13m1")
        .args([
            "run",
            spec.to_str().unwrap(),
            "--run-id",
            "ttl-2",
            "--detach",
            "--tf-dir",
            tf_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run lrd run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("acquire run lease"), "{stderr}");
    assert!(stderr.contains(run::LRD_LEASE_TTL_ENV), "{stderr}");
    assert!(
        !cwd.join(".lrd-runs").join("ttl-2").exists(),
        "the refusal must precede every local effect"
    );
    assert!(bins.argv_log().is_empty(), "empty");

    // An EMPTY value reads as unset (the gate's convention): the
    // run proceeds exactly as an unconfigured one (here: to the
    // offline tofu-init failure), not to the TTL refusal.
    let tmp2 = TempDir::new();
    let bins2 = FakeBins::new();
    let cwd2 = tmp2.path();
    let (spec2, tf_dir2) = spec_and_tf_dir(cwd2);
    bins2.fail_tofu();
    let output = scrubbed_lrd(cwd2, &bins2)
        .env(run::LRD_LEASE_TTL_ENV, "")
        .args([
            "run",
            spec2.to_str().unwrap(),
            "--run-id",
            "ttl-3",
            "--detach",
            "--tf-dir",
            tf_dir2.to_str().unwrap(),
        ])
        .output()
        .expect("run lrd run");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("tofu init"), "{stderr}");
    // Not the TTL refusal — the trust guard's audit line names the
    // variable (by name only, as designed), so pin the refusal's
    // text instead: the empty value read as unset and the run
    // proceeded exactly as an unconfigured one.
    assert!(!stderr.contains("is not a duration"), "{stderr}");
    assert!(!stderr.contains("acquire run lease"), "{stderr}");
}

#[test]
fn the_cleanup_watch_child_releases_on_the_nothing_to_destroy_path() {
    // The pipe-watcher child's own early exit: the parent died
    // before `tofu init` completed (no .terraform in the scratch),
    // so there is provably nothing to destroy — the child releases
    // the lock AND the lease directly, fenced on its generation
    // token.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let scratch = prepare_scratch(cwd, "watch-1", "genwatch0000-00000003");
    bins.put_object(
        "runs/watch-1/lease",
        &leased_body("watch-1", "genwatch0000-00000003"),
    );

    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .env(run::LRD_RUN_GENERATION_ENV, "genwatch0000-00000003")
        .stdin(Stdio::null()) // EOF immediately: the parent is dead.
        .args([
            run::CLEANUP_WATCH_SUBCOMMAND,
            scratch.to_str().unwrap(),
            "watch-1.tfvars.json",
        ])
        .output()
        .expect("run lrd __cleanup-watch");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nothing was initialized"), "{stderr}");
    assert!(
        stderr.contains("run-registry lease for \"watch-1\" released"),
        "{stderr}"
    );
    let record = registry::parse_record_body(
        "watch-1",
        "genwatch0000-00000003",
        &bins
            .object("runs/watch-1/records/genwatch0000-00000003.json")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Failed);
    assert!(!bins.has_object("runs/watch-1/lease"));
    assert!(!scratch.join(run::RUN_LOCK_NAME).exists());
}

#[test]
fn registry_release_is_the_no_destroy_teardown_path() {
    // `lrd registry release` — the CI no-tfvars path's tool: a run
    // that died between the lease acquire and the tfvars write
    // holds a lease over zero resources; the release is keyed on
    // the scratch's generation file (the receipt fence), the
    // terminal record reads `failed`.
    let tmp = TempDir::new();
    let bins = FakeBins::new();
    let cwd = tmp.path();
    let scratch = prepare_scratch(cwd, "rel-1", "genrel00000-00000004");
    // The run died before the tfvars write: remove them (the
    // prepare helper writes them for the destroy legs).
    std::fs::remove_file(scratch.join("rel-1.tfvars.json")).unwrap();
    bins.put_object(
        "runs/rel-1/lease",
        &leased_body("rel-1", "genrel00000-00000004"),
    );

    let output = scrubbed_lrd(cwd, &bins)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args(["registry", "release", "rel-1"])
        .output()
        .expect("run lrd registry release");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let record = registry::parse_record_body(
        "rel-1",
        "genrel00000-00000004",
        &bins
            .object("runs/rel-1/records/genrel00000-00000004.json")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(record.teardown_outcome, TeardownOutcome::Failed);
    assert!(!bins.has_object("runs/rel-1/lease"));

    // The gate: an UNCONFIGURED registry is a clean no-op (exit 0,
    // zero storage calls) — the CI script calls this
    // unconditionally.
    let tmp2 = TempDir::new();
    let bins2 = FakeBins::new();
    prepare_scratch(tmp2.path(), "rel-2", "genrel00000-00000005");
    let output = scrubbed_lrd(tmp2.path(), &bins2)
        .args(["registry", "release", "rel-2"])
        .output()
        .expect("run lrd registry release");
    assert!(output.status.success());
    assert!(
        bins2.argv_log().is_empty(),
        "unconfigured must not touch gcloud storage: {:?}",
        bins2.argv_log()
    );

    // A configured registry with NO generation file in the scratch
    // (the run died before the scratch existed — only the lease
    // body names the generation): the release REFUSES, loudly,
    // naming the reconcile pass's reclaim — never a release under a
    // guessed token.
    let tmp3 = TempDir::new();
    let bins3 = FakeBins::new();
    let cwd3 = tmp3.path();
    std::fs::create_dir_all(cwd3.join(".lrd-runs").join("rel-3")).unwrap();
    let output = scrubbed_lrd(cwd3, &bins3)
        .env(run::LRD_REGISTRY_BUCKET_ENV, BUCKET)
        .args(["registry", "release", "rel-3"])
        .output()
        .expect("run lrd registry release");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("reconcile"), "{stderr}");
    assert!(bins3.argv_log().is_empty(), "empty");
}

/// Prepare a run's scratch for the teardown legs: the lock (a dead
/// pid), the generation file, and the tfvars — the state a run that
/// reached `tofu init` leaves behind (the fake tofu is never
/// invoked by the prepare; the destroy legs run it).
fn prepare_scratch(root: &Path, run_id: &str, generation: &str) -> PathBuf {
    let scratch = root.join(".lrd-runs").join(run_id);
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(
        scratch.join(run::RUN_LOCK_NAME),
        format!("pid=999999999 started=2026-12-04T09:00:00Z generation={generation}\n"),
    )
    .unwrap();
    std::fs::write(
        scratch.join(run::GENERATION_NAME),
        format!("{generation}\n"),
    )
    .unwrap();
    std::fs::write(
        scratch.join(format!("{run_id}.tfvars.json")),
        "{\"project\":\"REPLACE_ME_PROJECT\",\"zone\":\"us-east1-b\"}",
    )
    .unwrap();
    // The tf module the scratch's destroy runs (the fake tofu)
    // against — copy_tf_module's file set.
    std::fs::write(
        scratch.join("main.tf"),
        "resource \"google_compute_instance\" \"dev\" {}\n",
    )
    .unwrap();
    std::fs::write(scratch.join("variables.tf"), "variable \"x\" {}\n").unwrap();
    scratch
}

/// A lease body for a run the teardown legs pre-plant (a live lease
/// held by `generation`).
fn leased_body(run_id: &str, generation: &str) -> String {
    serde_json::to_string(&LeaseRecord {
        run_id: run_id.to_string(),
        generation: generation.to_string(),
        state: RecordState::Live,
        created: "2026-12-04T09:00:00Z".to_string(),
        expires_at: "2026-12-04T21:00:00Z".to_string(),
        pipeline_id: Some(3_146_150_194),
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
        vm: format!("lrd-{run_id}-vm"),
        prefix: format!("lrd-{run_id}-"),
        issue: None,
    })
    .unwrap()
}
