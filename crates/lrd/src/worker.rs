//! The run-observation and lifecycle subcommands: `lrd list`,
//! `lrd status`, `lrd attach`, `lrd outputs`, and `lrd destroy`
//! (roadmap 1f — "talk to a live worker").
//!
//! `lrd run --detach` leaves an environment running with no owner
//! process attached; these subcommands are the operator's surface
//! for finding such runs, inspecting them, attaching an interactive
//! SSH seat, collecting the safe-outputs hand-back, and tearing
//! them down BY RUN ID (instead of hand-assembling a `tofu destroy`
//! against the right scratch directory — which, on the shared-state
//! world, was the destroy-someone-else footgun the persona
//! walkthrough flagged).
//!
//! # Testing contract
//!
//! Same rule as `run`: subprocess execution (`tofu`, `gcloud`,
//! `/bin/kill`) is REAL and verified by real runs, never faked in
//! tests. Everything unit-tested here is pure data — argument
//! parsing, lockfile parsing, `.lrd-runs` enumeration, tfstate
//! extraction, the attach/destroy refusal rules, pid liveness over
//! a proc root — and the effectful runners are thin wrappers over
//! those pure pieces plus the existing `run`/`cli` machinery.
//!
//! # Honesty
//!
//! `list` and `status`'s LOCAL view read the run's scratch
//! directory (lockfile, tfvars, `terraform.tfstate`) and never talk
//! to GCP. The tfstate is a snapshot from the LAST apply, so a VM
//! destroyed from elsewhere or stopped in the cloud console still
//! shows its last recorded status — `status` says what the state
//! file says, and its help says so too.
//!
//! When NO local scratch exists (the coordinator seat — the machine
//! that dispatched the run), `status`/`outputs`/`attach` do NOT
//! refuse: they route to remote views (the run-records design §3).
//! `status`/`outputs` walk the GitLab API (the agent-status.sh
//! pattern, in-process via ureq); `attach` looks the run's VM up
//! via `gcloud` under the operator's own credentials. Residuals:
//! the GitLab view only sees the last 30 api-source pipelines on
//! main, and artifacts live as long as GitLab keeps them (1 week);
//! `attach` needs IAP-capable gcloud on the coordinator machine.
//!
//! `attach` resolves in a better order since the registry landed
//! (docs/research/attach.md §4): when `LRD_REGISTRY_BUCKET` is
//! configured it reads the run's LEASE first — one
//! `get_with_generation` on the lease key under the operator's own
//! gcloud credentials — and a resolved lease wins over both the
//! local scratch and the gcloud instance lookup: it carries the
//! routing facts (`project`/`zone`/`vm`) directly, it names the
//! dispatch pipeline and the reporting issue for the banner, and it
//! is generation-current by construction where the scratch
//! heuristics answer presence badly (local scratch surviving a
//! destroy shadowing a newer remote run of the same id). Every
//! other registry state — unconfigured, no lease, unreadable —
//! degrades to today's exact ladder behind a one-line notice; the
//! lease is a resolver, never a gate.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::cli;
use crate::registry;
use crate::registry::RegistryStore;
use crate::resolve;
use crate::run;

/// The `OpenTofu` state file name inside a run's scratch directory
/// (defined by the run side, which also reads it for the teardown
/// rules; re-exported here because the worker subcommands report on
/// it).
pub use crate::run::TFSTATE_NAME;

// --- pure data: lockfiles, runs, tfstate ---

/// The parsed contents of a run's `run.lock` (written by
/// [`run::acquire_run_lock`]): the owner's pid, the acquisition
/// timestamp, and the run GENERATION token (the teardown fence's
/// identity, roadmap 1h). Missing fields mean the lockfile exists
/// but could not be interpreted (e.g. an empty or hand-edited file)
/// — the lock is still HELD, only its metadata is unknown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockInfo {
    /// The pid that acquired the lock, when parseable.
    pub pid: Option<u32>,
    /// The RFC3339 acquisition timestamp, when parseable.
    pub started: Option<String>,
    /// The generation token written at acquisition, when present.
    /// A replacement run re-acquiring the freed scratch mints a
    /// different one — that difference is the ABA fence.
    pub generation: Option<String>,
}

/// Parse a `run.lock` body: whitespace-separated `key=value` pairs,
/// of which `pid` and `started` are meaningful. Unknown keys are
/// ignored (forward compatibility); a non-numeric pid or a body with
/// no recognizable keys yields their `None`s, not an error — the
/// caller treats presence of the FILE as the lock, and only the
/// metadata as advisory.
#[must_use]
pub fn parse_lock_body(body: &str) -> LockInfo {
    let mut info = LockInfo::default();
    for token in body.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "pid" => {
                if let Ok(pid) = value.parse::<u32>() {
                    info.pid = Some(pid);
                }
            }
            "started" => info.started = Some(value.to_string()),
            "generation" => info.generation = Some(value.to_string()),
            _ => {}
        }
    }
    info
}

/// One run as `lrd list` sees it: local scratch data only, no GCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEntry {
    /// The run id (the scratch subdirectory name under
    /// `.lrd-runs/`, or derived from the tfvars file name when
    /// `$LRD_TF_DIR` redirects the scratch elsewhere).
    pub run_id: String,
    /// The parsed lockfile when one is held, `None` when the run id
    /// is free (or the run was destroyed).
    pub lock: Option<LockInfo>,
    /// The scratch's `terraform.tfstate`: `(size in bytes, mtime as
    /// UTC RFC3339)` when it exists. Its presence means tofu applied
    /// something under this run id at some point.
    pub state: Option<(u64, String)>,
}

/// Read one run's scratch directory into a [`RunEntry`]. The run id
/// is assumed already validated (it became a path component); an
/// unreadable lockfile still counts as held (metadata unknown —
/// `LockInfo::default`), and an unreadable state file as absent.
#[must_use]
pub fn run_entry(scratch: &Path, run_id: &str) -> RunEntry {
    let lock = match std::fs::read_to_string(scratch.join(run::RUN_LOCK_NAME)) {
        Ok(body) => Some(parse_lock_body(&body)),
        // A lockfile that exists but cannot be read is still HELD:
        // treating it as free would let `lrd destroy` skip the
        // live-owner refusal for exactly the runs whose metadata is
        // unknown. `LockInfo::default` marks it held with no owner
        // facts, so the refusal fires conservatively.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(LockInfo::default()),
    };
    let state = std::fs::metadata(scratch.join(TFSTATE_NAME))
        .ok()
        .map(|meta| {
            (
                meta.len(),
                crate::bootstrap::utc_rfc3339(meta.modified().unwrap_or(std::time::UNIX_EPOCH)),
            )
        });
    RunEntry {
        run_id: run_id.to_string(),
        lock,
        state,
    }
}

/// Enumerate the runs under `runs_root` (`.lrd-runs/`): every
/// subdirectory whose name is a valid run id, sorted by name. A
/// missing root is simply no runs. Read-only: no subprocesses, no
/// GCP.
///
/// # Errors
///
/// A [`WorkerError`] when the root exists but cannot be read, or an
/// entry's metadata cannot be read.
pub fn list_runs_from(runs_root: &Path) -> Result<Vec<RunEntry>, WorkerError> {
    let entries = match std::fs::read_dir(runs_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(WorkerError::new(
                "list runs",
                format!("failed to read {}: {e}", runs_root.display()),
            ));
        }
    };
    let mut ids: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| WorkerError::new("list runs", format!("{}: {e}", runs_root.display())))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !resolve::is_valid_run_id(name) || !entry.path().is_dir() {
            continue;
        }
        ids.push(name.to_string());
    }
    ids.sort();
    Ok(ids
        .iter()
        .map(|id| run_entry(&runs_root.join(id), id))
        .collect())
}

/// [`list_runs_from`] for the `$LRD_TF_DIR` override: the override
/// replaces `.lrd-runs/<run-id>` wholesale, so only that one
/// scratch can be listed. The run id is taken from the tfvars file
/// inside it (`<run-id>.tfvars.json`, the file the run wrote); if
/// there is none (provisioning never started), the directory's own
/// name is used as a LABEL only (documented: it is not necessarily a
/// run id).
///
/// # Errors
///
/// A [`WorkerError`] when the directory exists but cannot be read.
pub fn list_override_from(override_dir: &str) -> Result<Vec<RunEntry>, WorkerError> {
    let dir = Path::new(override_dir);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    // The tfvars file name carries the trusted run id; the
    // directory name under $LRD_TF_DIR is the operator's choice.
    let mut run_id = None;
    let entries = std::fs::read_dir(dir).map_err(|e| {
        WorkerError::new(
            "list runs",
            format!("failed to read {}: {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry =
            entry.map_err(|e| WorkerError::new("list runs", format!("{}: {e}", dir.display())))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(id) = name
            .strip_suffix(".tfvars.json")
            .filter(|id| resolve::is_valid_run_id(id))
        {
            run_id = Some(id.to_string());
            break;
        }
    }
    let label = run_id.unwrap_or_else(|| {
        dir.file_name().map_or_else(
            || override_dir.to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    });
    Ok(vec![run_entry(dir, &label)])
}

/// One managed compute instance extracted from a tfstate snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TfInstance {
    /// The Terraform resource address, e.g. `google_compute_instance.dev`.
    pub address: String,
    /// The provider-side instance name, when recorded.
    pub name: Option<String>,
    /// The provider-side status (`"RUNNING"`, ...), when recorded —
    /// AS OF THE LAST APPLY, not live.
    pub status: Option<String>,
}

/// Extract the managed `google_compute_instance` resources from a
/// parsed `terraform.tfstate`: their addresses, instance names, and
/// recorded statuses. Tolerant by design — the state schema is
/// versioned and provider-dependent, so anything unexpected yields
/// `None` fields rather than an error; the caller prints what is
/// there.
#[must_use]
pub fn tfstate_instances(value: &serde_json::Value) -> Vec<TfInstance> {
    let Some(resources) = value.get("resources").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for resource in resources {
        if resource.get("type").and_then(|t| t.as_str()) != Some("google_compute_instance") {
            continue;
        }
        // `mode` "data" is a read, not something this run owns —
        // skip it. A MISSING mode (older state schemas) is treated
        // as managed: tolerance beats strictness for a display-only
        // extraction.
        if resource.get("mode").and_then(|m| m.as_str()) == Some("data") {
            continue;
        }
        let tf_name = resource.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        let Some(instances) = resource.get("instances").and_then(|i| i.as_array()) else {
            continue;
        };
        for instance in instances {
            let attrs = instance.get("attributes");
            let field = |key: &str| {
                attrs
                    .and_then(|a| a.get(key))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            };
            out.push(TfInstance {
                address: format!("google_compute_instance.{tf_name}"),
                name: field("name"),
                status: field("status"),
            });
        }
    }
    out
}

/// The output KEYS recorded in a tfstate snapshot (values are
/// provider-shaped and often huge; the keys are the honest summary).
#[must_use]
pub fn tfstate_output_keys(value: &serde_json::Value) -> Vec<String> {
    value
        .get("outputs")
        .and_then(|o| o.as_object())
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

/// The `project`/`zone` pair from a run's tfvars JSON (the file the
/// run wrote into its scratch) — what `attach`/`outputs` need to
/// route the iap-ssh machinery at the right VM. `None` when either
/// key is missing or not a string.
#[must_use]
pub fn project_zone_from_tfvars(value: &serde_json::Value) -> Option<(String, String)> {
    let project = value.get("project")?.as_str()?.to_string();
    let zone = value.get("zone")?.as_str()?.to_string();
    Some((project, zone))
}

/// The `gcloud compute instances list` argv (including argv[0]) for
/// the REMOTE attach path's project/zone lookup: find the run's VM
/// by its derived name, machine-readable. `--format=json` over the
/// human table so the parse is stable; `--uri` would not carry both
/// the zone and the project for a zone-scoped listing, and `gcloud
/// compute instances describe` needs project AND zone up front —
/// exactly what is missing. The name is derived from a validated
/// run id, so the filter value carries no untrusted shell metata
/// (and argv is data anyway: no shell is involved).
#[must_use]
pub fn gcloud_instances_list_argv(name: &str) -> Vec<String> {
    vec![
        "gcloud".to_string(),
        "compute".to_string(),
        "instances".to_string(),
        "list".to_string(),
        format!("--filter=name={name}"),
        "--format=json".to_string(),
    ]
}

/// The `project`/`zone` pair for `name` from a `gcloud compute
/// instances list --format=json` document: the first entry whose
/// `name` matches exactly (the filter should have selected it; the
/// exact-match re-check is defense in depth against a prefix-y
/// filter), with the zone taken from its `zone` URL
/// (`.../projects/<project>/zones/<zone>`) — one URL carrying both
/// facts. `None` when no matching entry exists: the caller treats
/// that as "the run's VM is not up (or already torn down)".
#[must_use]
pub fn instance_project_zone(
    instances: &serde_json::Value,
    name: &str,
) -> Option<(String, String)> {
    let entry = instances
        .as_array()?
        .iter()
        .find(|i| i.get("name").and_then(|n| n.as_str()) == Some(name))?;
    // `zone` is a fully-qualified URL in list output.
    let zone_url = entry.get("zone")?.as_str()?;
    let mut segments = zone_url.rsplit('/');
    let zone = segments.next()?.to_string();
    if segments.next()? != "zones" {
        return None;
    }
    let project = segments.next()?.to_string();
    if segments.next()? != "projects" {
        return None;
    }
    Some((project, zone))
}

/// Whether `pid` has a directory under `proc_root` (Linux's `/proc`
/// semantics): the pure, testable half of [`pid_is_live`].
#[must_use]
pub fn procfs_pid_is_live(proc_root: &Path, pid: u32) -> bool {
    proc_root.join(pid.to_string()).exists()
}

/// Whether the process `pid` is alive. On Linux (and the CI
/// containers) `/proc/<pid>` is authoritative and free; elsewhere
/// (macOS development machines) `/bin/ps -p <pid> -o pid=` is used —
/// exit 0 iff the process exists, REGARDLESS of owner, unlike
/// `kill -0` which reports EPERM (failure) for a live process owned
/// by another user: that would mark a foreign owner's live run as
/// dead and let `lrd destroy` skip its refusal. `ps` is a real
/// effect verified by real runs, like every subprocess here. Note
/// the answer is inherently racy: the owner may die (or a pid may
/// be recycled) right after the check; the lockfile itself is the
/// source of truth for run-id ownership, this is only the "is the
/// owner plausibly still working" heuristic for `destroy`.
#[must_use]
pub fn pid_is_live(pid: u32) -> bool {
    if Path::new("/proc").is_dir() {
        return procfs_pid_is_live(Path::new("/proc"), pid);
    }
    Command::new("/bin/ps")
        .arg("-p")
        .arg(pid.to_string())
        .arg("-o")
        .arg("pid=")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

// --- refusal rules (pure) ---

/// How a worker subcommand reaches a run: LOCAL when a scratch
/// directory exists for the run id (the operator seat — whoever's
/// machine holds `.lrd-runs/<run-id>/`), REMOTE when it does not
/// (the coordinator seat — the machine that DISPATCHED the run and
/// holds no scratch). The former presence refusal becomes the
/// remote-routing TRIGGER for `status`/`outputs`/`attach` (the
/// run-records design §3): local data wins when it exists, and its
/// absence routes to the GitLab API / gcloud instead of refusing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The local scratch view (the operator-seat path).
    Local,
    /// The remote view: GitLab API for status/outputs, gcloud
    /// instance lookup for attach.
    Remote,
}

/// The routing decision, as pure data: local LIVE scratch →
/// [`Route::Local`], absent or DESTROYED scratch → [`Route::Remote`].
/// A successful destroy writes a `destroyed` marker next to the
/// state (the state is kept as evidence), and a destroyed scratch
/// must not shadow a newer remote run of the same id — the
/// GitLab-side view is the newer truth. Scratches destroyed before
/// the marker existed route Local (with a stale-scratch warning at
/// the call sites when the lock is free); removing the scratch dir
/// clears those too.
#[must_use]
pub fn route_from_presence(scratch_exists: bool, scratch_destroyed: bool) -> Route {
    if scratch_exists && !scratch_destroyed {
        Route::Local
    } else {
        Route::Remote
    }
}

/// Filename of the marker `destroy_scratch` writes on success, so
/// routing (and humans) can tell "evidence of a destroyed run"
/// from "a live run's scratch".
pub const DESTROYED_MARKER: &str = "destroyed";

/// Whether `scratch` carries the successful-destroy marker.
#[must_use]
pub fn scratch_is_destroyed(scratch: &Path) -> bool {
    scratch.join(DESTROYED_MARKER).is_file()
}

/// The `attach`/`outputs` refusal rule: when the run's lockfile is
/// absent AND no state file exists, nothing ties this run id to an
/// environment — refuse rather than dial a VM that cannot exist.
/// Either one alone is enough to proceed (a lock with no state is a
/// run mid-apply; a state with no lock is a detached or crashed
/// run, the exact case `attach` exists for).
#[must_use]
pub fn presence_refusal(lock: Option<&LockInfo>, has_state: bool) -> Option<String> {
    if lock.is_none() && !has_state {
        Some(format!(
            "no run found: no {} and no {} — nothing ties this run id to an \
             environment (see `lrd list`)",
            run::RUN_LOCK_NAME,
            TFSTATE_NAME
        ))
    } else {
        None
    }
}

/// The `destroy` refusal rule: when the lockfile names a pid that is
/// LIVE, the run's owner process is still working — destroying
/// under it would yank the environment (and the per-run networks)
/// out from under a live `lrd run`. `--force` overrides; a dead or
/// unknown pid does not refuse (a stale lock is exactly what
/// `destroy` is for).
#[must_use]
pub fn live_owner_refusal(lock: Option<LockInfo>, force: bool, pid_live: bool) -> Option<String> {
    if force {
        return None;
    }
    match lock.and_then(|l| l.pid) {
        Some(pid) if pid_live => Some(format!(
            "the run's owner (pid {pid}) appears to be alive — the run is still going. \
             Pass --force to destroy anyway"
        )),
        _ => None,
    }
}

// --- the registry resolver and the lease-facts banner (attach design §3-4) ---

/// How one attach invocation's lease resolution landed, as pure
/// data: every variant except [`Resolved`](Self::Resolved) means
/// "degrade to today's ladder behind a one-line notice" — the lease
/// is a resolver, never a gate.
#[derive(Debug, Clone, PartialEq)]
pub enum LeaseResolution {
    /// The registry gate is off: `LRD_REGISTRY_BUCKET` unset or
    /// empty (the opt-in default — today's exact behavior).
    Unconfigured,
    /// The gate is on but the resolution could not complete (an
    /// invalid bucket name, a failed storage read, credentials that
    /// cannot see the bucket); the reason is carried for the notice.
    Unavailable(String),
    /// The bucket is readable and holds no lease for this run id —
    /// the run never leased (registry off at acquire time), or it
    /// already released (the teardown's delete freed the id).
    NoLease,
    /// A lease object exists but its body failed the registry's
    /// cross-checks; the reason is carried for the notice.
    Unparseable(String),
    /// A lease resolved: its facts route the seat and fill the
    /// banner.
    Resolved(Box<crate::registry::LeaseRecord>),
}

/// What the lease resolution means for attach, as a pure routing
/// decision: the lease's facts, or today's fallback ladder preceded
/// by its one-line notice.
#[derive(Debug, Clone, PartialEq)]
pub enum AttachRoute {
    /// Attach through the lease's routing facts (the banner prints
    /// first). The lease wins over both the local scratch and the
    /// gcloud instance lookup — it is generation-current where the
    /// scratch heuristics are not.
    Lease(Box<crate::registry::LeaseRecord>),
    /// Today's exact ladder (local scratch → gcloud instance
    /// lookup), preceded by this one-line notice.
    Fallback(String),
}

/// Route one lease resolution (the design's §4 decision, pure data).
#[must_use]
pub fn attach_route_from_lease(resolution: LeaseResolution) -> AttachRoute {
    match resolution {
        LeaseResolution::Resolved(lease) => AttachRoute::Lease(lease),
        LeaseResolution::Unconfigured => AttachRoute::Fallback(format!(
            "the run registry is not configured ({} unset) — resolving via the local \
             scratch / gcloud fallbacks",
            run::LRD_REGISTRY_BUCKET_ENV
        )),
        LeaseResolution::NoLease => AttachRoute::Fallback(
            "no lease for this run id in the registry — resolving via the local scratch \
             / gcloud fallbacks"
                .to_string(),
        ),
        LeaseResolution::Unavailable(reason) => AttachRoute::Fallback(format!(
            "the run registry could not be read ({reason}) — resolving via the local \
             scratch / gcloud fallbacks"
        )),
        LeaseResolution::Unparseable(reason) => AttachRoute::Fallback(format!(
            "the run's lease body failed its cross-checks ({reason}) — resolving via the \
             local scratch / gcloud fallbacks"
        )),
    }
}

/// The pipeline line's facts for the lease banner: the single
/// pipeline GET's answer, or the honest reason it is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineFacts {
    /// The lease names no dispatch pipeline (an operator run).
    None,
    /// The GET succeeded: the pipeline's status and web URL.
    Fetched {
        /// The pipeline's status string (`running`, `success`, ...).
        status: String,
        /// The pipeline's web URL.
        web_url: String,
    },
    /// The lease names a pipeline but its status could not be
    /// fetched (no token, forge unreachable, deleted pipeline); the
    /// one-line reason. The banner still links the pipeline.
    Unknown {
        /// Why the fetch failed, one line.
        reason: String,
    },
}

/// Map a fetched (or failed) pipeline brief to the banner's facts —
/// the shared rendering step for every caller that has a brief
/// (the seat's direct client and the watch modes' forge).
#[must_use]
pub fn pipeline_facts_from(fetched: Result<crate::gitlab::PipelineBrief, String>) -> PipelineFacts {
    match fetched {
        Ok(brief) => PipelineFacts::Fetched {
            status: brief.status,
            web_url: brief.web_url,
        },
        Err(reason) => PipelineFacts::Unknown { reason },
    }
}

/// Format a duration compactly for the banner's age/expiry lines:
/// `45s`, `14m`, `11h46m`, `1d3h` — the design's own examples.
/// Whole units only, truncated never rounded ("expires in 11h46m"
/// must not read 11h47m while the clock says 11h46m59s); negative
/// inputs clamp to zero (a clock-skewed future timestamp reads as
/// "now", the least surprising direction for a display).
#[must_use]
pub fn format_duration_compact(secs: i64) -> String {
    let secs = secs.max(0);
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        if hours > 0 {
            format!("{days}d{hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if minutes > 0 {
            format!("{hours}h{minutes}m")
        } else {
            format!("{hours}h")
        }
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{seconds}s")
    }
}

/// The lease-facts banner (the design's §3 shape): whose run, how
/// old, how long it has left, the dispatch pipeline (with its
/// status and link), the VM's routing facts, and the reporting
/// pointer — what every attach mode prints BEFORE any connection is
/// attempted, so the operator knows what they are walking into.
///
/// Honesty rules baked into the shapes: an expired lease still gets
/// its seat attempt (the VM may genuinely be up inside the reclaim
/// window — debugging a zombie beats staring at one), an
/// unparseable `expires_at` stays live but flagged (the registry's
/// conservative rule), and a terminal pipeline says so with the
/// dead-or-dying wording. `expires_at` is policy not proof and the
/// pipeline status can lag; the attach attempt itself is the probe.
#[must_use]
pub fn lease_banner_lines(
    lease: &crate::registry::LeaseRecord,
    now: crate::registry::UnixSeconds,
    pipeline: &PipelineFacts,
) -> Vec<String> {
    let age = match crate::registry::parse_rfc3339_utc(&lease.created) {
        Some(created) => {
            format!(
                "lease acquired {} ago",
                format_duration_compact(now - created)
            )
        }
        None => format!("lease created {} (unparseable age)", lease.created),
    };
    let mut lines = vec![
        match crate::registry::parse_rfc3339_utc(&lease.expires_at) {
            Some(expires) if now >= expires => format!(
                "run {}: lease expired {} ago — the run is dead or dying (the sweep will \
             reclaim it); the VM may still be up inside the reclaim window",
                lease.run_id,
                format_duration_compact(now - expires)
            ),
            Some(expires) => format!(
                "run {}: live — {age}, expires in {}",
                lease.run_id,
                format_duration_compact(expires - now)
            ),
            None => format!(
                "run {}: live — {age}; WARNING: expires_at {:?} does not parse — treated as \
             unexpired",
                lease.run_id, lease.expires_at
            ),
        },
    ];
    if let Some(pipeline_id) = lease.pipeline_id {
        let line = match pipeline {
            PipelineFacts::Fetched { status, web_url } => {
                if matches!(
                    crate::registry::pipeline_status_verdict(Some(status)),
                    crate::registry::PipelineVerdict::Terminal
                ) {
                    format!(
                        "  pipeline {pipeline_id} [{status} — terminal: the run is dead or \
                         dying, the sweep will reclaim it] {web_url}"
                    )
                } else {
                    format!("  pipeline {pipeline_id} [{status}] {web_url}")
                }
            }
            PipelineFacts::Unknown { reason } => format!(
                "  pipeline {pipeline_id} [status unknown: {reason}] {}",
                crate::gitlab::pipeline_web_url(crate::gitlab::PROJECT_WEB_URL, pipeline_id)
            ),
            // Unreachable by construction (the facts' builder returns
            // None only when the lease names no pipeline); a caller
            // that breaks that invariant still gets an honest line.
            PipelineFacts::None => format!(
                "  pipeline {pipeline_id} [status unknown: no facts] {}",
                crate::gitlab::pipeline_web_url(crate::gitlab::PROJECT_WEB_URL, pipeline_id)
            ),
        };
        lines.push(line);
    } else {
        lines.push("  pipeline none (an operator run — no dispatch behind this lease)".to_string());
    }
    lines.push(format!(
        "  vm {} ({}/{}), prefix {}",
        lease.vm, lease.project, lease.zone, lease.prefix
    ));
    if let Some(issue) = &lease.issue {
        lines.push(format!("  reports to {}#{}", issue.project, issue.iid));
    }
    lines
}

// --- argument parsing ---

/// Parsed arguments for `lrd list` (it takes none).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListArgs {}

/// Parsed arguments for `lrd destroy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyArgs {
    /// The run id to tear down.
    pub run_id: String,
    /// `--force`: destroy even when the lockfile names a live pid.
    pub force: bool,
}

/// Parse failures for the worker subcommands' [`parse`] functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// An unknown flag was passed.
    UnknownArgument(String),
    /// A positional run id is required but was not given.
    RunIdRequired,
    /// The run id is not a safe name component.
    InvalidRunId(String),
    /// The run id exceeds [`resolve::MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
    /// An extra positional argument was given.
    UnexpectedArgument(String),
    /// Two mutually exclusive attach modes were requested.
    IncompatibleModes,
    /// `--appliance` was passed without `--serial`.
    ApplianceWithoutSerial,
}

impl std::fmt::Display for WorkerParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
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
            Self::IncompatibleModes => write!(
                f,
                "--trace and --serial are mutually exclusive — run two invocations in two \
                 terminals (two independent sessions; an interactive shell and a streaming \
                 trace cannot share one terminal honestly)"
            ),
            Self::ApplianceWithoutSerial => write!(
                f,
                "--appliance only modifies --serial (it selects the appliance's console over \
                 the dev VM's)"
            ),
        }
    }
}

/// Parse the argument list following `list` (no arguments).
///
/// # Errors
///
/// [`WorkerParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_list_args(args: &[String]) -> Result<ListArgs, WorkerParseError> {
    if let Some(arg) = args.first() {
        return match arg.as_str() {
            "-h" | "--help" => Err(WorkerParseError::HelpRequested),
            other => Err(WorkerParseError::UnknownArgument(other.to_string())),
        };
    }
    Ok(ListArgs {})
}

/// Validate one positional run id (shared by every subcommand that
/// takes exactly one).
fn checked_run_id(value: &str) -> Result<String, WorkerParseError> {
    if value.len() > resolve::MAX_RUN_ID_LEN {
        return Err(WorkerParseError::RunIdTooLong(value.to_string()));
    }
    if !resolve::is_valid_run_id(value) {
        return Err(WorkerParseError::InvalidRunId(value.to_string()));
    }
    Ok(value.to_string())
}

/// Parse the argument list following `status`, `attach`, or
/// `outputs`: exactly one positional run id.
///
/// # Errors
///
/// [`WorkerParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_run_id_arg(args: &[String]) -> Result<String, WorkerParseError> {
    let mut run_id: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(WorkerParseError::HelpRequested),
            other if other.starts_with('-') => {
                return Err(WorkerParseError::UnknownArgument(other.to_string()));
            }
            other => {
                if run_id.is_some() {
                    return Err(WorkerParseError::UnexpectedArgument(other.to_string()));
                }
                run_id = Some(checked_run_id(other)?);
            }
        }
    }
    run_id.ok_or(WorkerParseError::RunIdRequired)
}

/// Parse the argument list following `destroy`: one positional run
/// id plus the optional `--force` flag, in any order.
///
/// # Errors
///
/// [`WorkerParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_destroy_args(args: &[String]) -> Result<DestroyArgs, WorkerParseError> {
    let mut run_id: Option<String> = None;
    let mut force = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(WorkerParseError::HelpRequested),
            "--force" => force = true,
            other if other.starts_with('-') => {
                return Err(WorkerParseError::UnknownArgument(other.to_string()));
            }
            other => {
                if run_id.is_some() {
                    return Err(WorkerParseError::UnexpectedArgument(other.to_string()));
                }
                run_id = Some(checked_run_id(other)?);
            }
        }
    }
    Ok(DestroyArgs {
        run_id: run_id.ok_or(WorkerParseError::RunIdRequired)?,
        force,
    })
}

/// Which presence `lrd attach` opens (the design's §3): the default
/// interactive SSH seat, or one of the two exclusive read-only watch
/// modes. The modes are exclusive because an interactive shell and
/// a streaming trace cannot share one terminal honestly — the
/// operator who wants both runs two invocations in two terminals,
/// two independent sessions the VM's sshd takes happily. There is
/// deliberately no `--acp` mode: naming a mode after the protocol
/// would promise a second ACP client, which the topology (the
/// stdio-bound session driver) explicitly refuses; `--trace` names
/// what the operator actually gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachMode {
    /// The interactive SSH seat (the landed behavior).
    Seat,
    /// `--trace`: follow the dispatch pipeline's `dispatch` job
    /// trace (the rendered session log) as it grows.
    Trace,
    /// `--serial`: follow an instance's serial console — the dev
    /// VM's by default, the appliance's with the flag.
    Serial {
        /// Follow the appliance's console instead of the dev VM's.
        appliance: bool,
    },
}

/// Parsed arguments for `lrd attach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachArgs {
    /// The run id to attach to.
    pub run_id: String,
    /// The attach mode.
    pub mode: AttachMode,
}

/// Parse the argument list following `attach`: one positional run
/// id plus at most one watch mode flag, in any order (repeated
/// flags are idempotent, the `--force` precedent).
///
/// # Errors
///
/// [`WorkerParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_attach_args(args: &[String]) -> Result<AttachArgs, WorkerParseError> {
    let mut run_id: Option<String> = None;
    let mut trace = false;
    let mut serial = false;
    let mut appliance = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Err(WorkerParseError::HelpRequested),
            "--trace" => trace = true,
            "--serial" => serial = true,
            "--appliance" => appliance = true,
            other if other.starts_with('-') => {
                return Err(WorkerParseError::UnknownArgument(other.to_string()));
            }
            other => {
                if run_id.is_some() {
                    return Err(WorkerParseError::UnexpectedArgument(other.to_string()));
                }
                run_id = Some(checked_run_id(other)?);
            }
        }
    }
    if trace && serial {
        return Err(WorkerParseError::IncompatibleModes);
    }
    if appliance && !serial {
        return Err(WorkerParseError::ApplianceWithoutSerial);
    }
    let mode = if trace {
        AttachMode::Trace
    } else if serial {
        AttachMode::Serial { appliance }
    } else {
        AttachMode::Seat
    };
    Ok(AttachArgs {
        run_id: run_id.ok_or(WorkerParseError::RunIdRequired)?,
        mode,
    })
}

// --- runners (real effects; verified by real runs, not tests) ---

/// The shared worker-subcommand entry guard (runner-pivot phase
/// 0.5): the same supervisor trust boundary `lrd run` enforces.
/// Called by the CLI dispatch (main.rs) rather than inside each
/// `run_*` runner, so the pure runners stay directly testable
/// against any process environment. The mode comes from the
/// environment only — the phase-1 runner sets
/// [`crate::trust::UNTRUSTED_JOB_ENV`] around untrusted callers;
/// today nothing does, keeping default behavior unchanged.
///
/// # Errors
///
/// A [`WorkerError`] carrying the [`crate::trust`] refusal.
pub fn guard_worker_entry() -> Result<(), WorkerError> {
    crate::trust::guard_entry(false)
        .map(|_| ())
        .map_err(|e| WorkerError::new("trust boundary", e.0))
}

/// A worker-subcommand failure: the step that failed plus a specific
/// message, mirroring [`run::RunError`]'s step-name style.
#[derive(Debug)]
pub struct WorkerError {
    /// Name of the failed step, e.g. `list runs`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
}

impl WorkerError {
    pub(crate) fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

impl From<run::RunError> for WorkerError {
    fn from(e: run::RunError) -> Self {
        Self {
            step: e.step,
            message: e.message,
        }
    }
}

/// Validate `run_id` (defense in depth: every caller already
/// validated it, but it becomes a path component here) and refuse
/// the legacy stack's reserved id (roadmap 1h): `lrd destroy
/// ssh-poc` etc. would target the legacy tfstate's GCP names with a
/// scratch-based state authority — the collision the audit flagged.
fn checked_run_id_or_err(run_id: &str) -> Result<String, WorkerError> {
    if run_id.len() > resolve::MAX_RUN_ID_LEN {
        return Err(WorkerError::new(
            "run id",
            format!(
                "run id {run_id:?} is longer than {}",
                resolve::MAX_RUN_ID_LEN
            ),
        ));
    }
    if !resolve::is_valid_run_id(run_id) {
        return Err(WorkerError::new(
            "run id",
            format!("invalid run id {run_id:?}"),
        ));
    }
    if let Some(message) = run::run_id_reservation_refusal(run_id) {
        return Err(WorkerError::new("run id", message));
    }
    Ok(run_id.to_string())
}

/// The run's scratch directory and the lock/state facts the
/// subcommands share, with the common not-found refusal applied by
/// the caller. Returns an error when the run id is invalid.
fn scratch_and_facts(run_id: &str) -> Result<(PathBuf, Option<LockInfo>, bool), WorkerError> {
    let run_id = checked_run_id_or_err(run_id)?;
    let scratch = run::run_scratch_dir(&run_id);
    let lock = match std::fs::read_to_string(scratch.join(run::RUN_LOCK_NAME)) {
        Ok(body) => Some(parse_lock_body(&body)),
        // Same rule as `run_entry`: exists-but-unreadable is HELD
        // (conservative default facts), only NotFound is free.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(LockInfo::default()),
    };
    let has_state = scratch.join(TFSTATE_NAME).is_file();
    Ok((scratch, lock, has_state))
}

/// The `project`/`zone` pair from the run's tfvars in `scratch` —
/// what routes the iap-ssh machinery at the run's VM. Errors naming
/// the manual fallback when the tfvars is missing or unreadable
/// (the VM name is still derivable from the run id).
fn project_zone(scratch: &Path, run_id: &str) -> Result<(String, String), WorkerError> {
    let tfvars = scratch.join(run::run_tfvars_filename(run_id));
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&tfvars).map_err(|e| {
            WorkerError::new(
                "read tfvars",
                format!(
                    "cannot determine the run's project/zone: {} is missing or unreadable \
                     ({e}); the dev VM is {}, so `lrd iap-ssh --project P --zone Z \
                     --name {}` can be used directly",
                    tfvars.display(),
                    run::vm_name(run_id),
                    run::vm_name(run_id)
                ),
            )
        })?)
        .map_err(|e| {
            WorkerError::new(
                "read tfvars",
                format!("{}: not valid JSON: {e}", tfvars.display()),
            )
        })?;
    project_zone_from_tfvars(&parsed).ok_or_else(|| {
        WorkerError::new(
            "read tfvars",
            format!(
                "{} has no project/zone pair; the dev VM is {}",
                tfvars.display(),
                run::vm_name(run_id)
            ),
        )
    })
}

/// Run the `list` subcommand: enumerate the local runs and print
/// each one's id, lock (owner pid and start time when held), and
/// state file (size, mtime). Read-only: no subprocesses, no GCP.
///
/// # Errors
///
/// A [`WorkerError`] when the runs directory cannot be read.
pub fn run_list() -> Result<ExitCode, WorkerError> {
    let override_dir = std::env::var(run::LRD_TF_DIR_ENV).ok();
    let entries = if let Some(dir) = override_dir.as_deref() {
        println!("runs (scratch override {dir}):");
        list_override_from(dir)?
    } else {
        println!("runs ({}):", run::RUNS_DIR);
        list_runs_from(Path::new(run::RUNS_DIR))?
    };
    if entries.is_empty() {
        println!("  (none)");
        return Ok(ExitCode::SUCCESS);
    }
    for entry in entries {
        let lock = match &entry.lock {
            None => "lock=free".to_string(),
            Some(info) => {
                let pid = info.pid.map_or_else(|| "?".to_string(), |p| p.to_string());
                let started = info.started.clone().unwrap_or_else(|| "?".to_string());
                format!("lock=held(pid={pid} started={started})")
            }
        };
        let state = entry.state.as_ref().map_or_else(
            || "state=none".to_string(),
            |(size, mtime)| format!("state={size}B mtime={mtime}"),
        );
        println!("  {} {lock} {state}", entry.run_id);
    }
    Ok(ExitCode::SUCCESS)
}

/// Run the `status` subcommand for one run: print the lock state
/// (and whether the owner pid is live), the scratch path, the VM
/// name, the tfvars presence, and — WITHOUT touching GCP — what the
/// scratch's `terraform.tfstate` snapshot says (managed compute
/// instance names/statuses and output keys, when recorded). The
/// state is a LAST-APPLY snapshot; see the module docs.
///
/// # Errors
///
/// A [`WorkerError`] when the run id is invalid or no scratch
/// directory exists for it.
pub fn run_status(run_id: &str) -> Result<ExitCode, WorkerError> {
    let (scratch, lock, has_state) = scratch_and_facts(run_id)?;
    let run_id = checked_run_id_or_err(run_id)?;
    // No local scratch: the coordinator seat. Route to GitLab
    // instead of refusing (run-records design §3).
    if route_from_presence(scratch.is_dir(), scratch_is_destroyed(&scratch)) == Route::Remote {
        return run_status_remote(&run_id);
    }
    println!("run id: {run_id}");
    println!("scratch: {}", scratch.display());
    println!("vm: {}", run::vm_name(&run_id));
    if lock.is_none() && !scratch_is_destroyed(&scratch) {
        // Pre-marker debris (a scratch destroyed before the marker
        // existed) still routes Local and would shadow a newer
        // remote run of the same id — say so instead of silently
        // showing a stale snapshot.
        println!(
            "note: the lock is free and no {DESTROYED_MARKER} marker is present — if this \
             run was already destroyed, this scratch is debris shadowing any newer remote \
             run of the same id; remove {} (or re-destroy to write the marker)",
            scratch.display()
        );
    }
    match &lock {
        None => println!("lock: free (the run id is reusable)"),
        Some(info) => {
            let live = matches!(info.pid, Some(pid) if pid_is_live(pid));
            let pid = info.pid.map_or_else(|| "?".to_string(), |p| p.to_string());
            let started = info.started.clone().unwrap_or_else(|| "?".to_string());
            let owner = if live { "alive" } else { "not alive" };
            println!("lock: held (pid={pid} started={started}, owner {owner})");
        }
    }
    let tfvars = scratch.join(run::run_tfvars_filename(&run_id));
    println!(
        "tfvars: {}",
        if tfvars.is_file() {
            tfvars.display().to_string()
        } else {
            "none (provisioning never started)".to_string()
        }
    );
    let state_path = scratch.join(TFSTATE_NAME);
    if !has_state {
        println!("state: none (nothing was applied under this run id)");
        return Ok(ExitCode::SUCCESS);
    }
    let meta = std::fs::metadata(&state_path)
        .map_err(|e| WorkerError::new("status", format!("{}: {e}", state_path.display())))?;
    println!(
        "state: {} ({} bytes, mtime {}) — last-apply snapshot, not live GCP state",
        state_path.display(),
        meta.len(),
        crate::bootstrap::utc_rfc3339(meta.modified().unwrap_or(std::time::UNIX_EPOCH))
    );
    // The state is read whole into memory. Deliberate: it is a local,
    // operator-owned file whose size `lrd list`/`status` already
    // surface, and serde needs the full document to walk resources —
    // a bounded/streaming parse would buy nothing at these sizes.
    let parsed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&state_path)
            .map_err(|e| WorkerError::new("status", format!("{}: {e}", state_path.display())))?,
    )
    .map_err(|e| {
        WorkerError::new(
            "status",
            format!("{}: not valid JSON: {e}", state_path.display()),
        )
    })?;
    let instances = tfstate_instances(&parsed);
    if instances.is_empty() {
        println!("state: no managed google_compute_instance resources recorded");
    }
    for instance in instances {
        println!(
            "  {}: name={} status={}",
            instance.address,
            instance.name.as_deref().unwrap_or("?"),
            instance.status.as_deref().unwrap_or("?")
        );
    }
    let outputs = tfstate_output_keys(&parsed);
    if !outputs.is_empty() {
        println!("state outputs: {}", outputs.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}

/// The wall clock as unix seconds (the registry's currency).
pub(crate) fn now_unix() -> crate::registry::UnixSeconds {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(i64::MAX, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Read the run's lease through the real gcloud storage adapter —
/// the design's §4 lookup: one `get_with_generation` on the lease
/// key, under whatever ambient credential gcloud resolves (the
/// operator's own ADC on a laptop — the same credential posture as
/// `lrd destroy`'s release context and the remote attach's instance
/// lookup; the registry never handles a credential itself). A
/// `None` answer is disambiguated by one prefix listing of the
/// run's key space, so an unreadable bucket (no storage rights on
/// the operator's account) reports [`LeaseResolution::Unavailable`]
/// instead of masquerading as "no lease".
#[must_use]
pub fn resolve_lease(run_id: &str) -> LeaseResolution {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let bucket = match run::lease_bucket_from_env(&env) {
        Ok(None) => return LeaseResolution::Unconfigured,
        Ok(Some(bucket)) => bucket,
        Err(reason) => return LeaseResolution::Unavailable(reason),
    };
    let path = std::env::var("PATH").unwrap_or_default();
    let mut store = registry::GcloudStorage::new(&bucket, &path);
    let key = registry::lease_key(run_id);
    match store.get_with_generation(&key) {
        Ok(Some(object)) => match registry::parse_lease_body(run_id, &object.body) {
            Ok(lease) => LeaseResolution::Resolved(Box::new(lease)),
            Err(reason) => LeaseResolution::Unparseable(reason),
        },
        Ok(None) => {
            // The cat came back empty-handed: absent, or unreadable
            // by this credential? The adapter's not-found oracle
            // (an `ls` of the exact URL) cannot tell those apart,
            // but a prefix listing can — it fails on an unreadable
            // bucket and lists clean on an absent one (the same
            // fail-closed rule `registry::load` applies to the
            // whole registry).
            match store.list(&registry::run_prefix(run_id)) {
                Ok(keys) if keys.iter().any(|k| k == &key) => LeaseResolution::Unavailable(
                    "the lease listed but would not read (a concurrent release won the \
                     race)"
                        .to_string(),
                ),
                Ok(_) => LeaseResolution::NoLease,
                Err(e) => LeaseResolution::Unavailable(e.to_string()),
            }
        }
        Err(e) => LeaseResolution::Unavailable(e.to_string()),
    }
}

/// The banner's pipeline facts for one lease: the single-pipeline
/// GET when the lease names a pipeline (through the same client and
/// token resolution `lrd status` uses), the honest unknown when it
/// cannot (no token, forge unreachable, deleted pipeline). The
/// banner is information, never a gate: the SSH seat needs neither
/// the token nor the pipeline, so a missing token degrades one
/// banner line and changes nothing else.
fn banner_pipeline_facts(lease: &registry::LeaseRecord) -> PipelineFacts {
    let Some(pipeline_id) = lease.pipeline_id else {
        return PipelineFacts::None;
    };
    let fetched: Result<crate::gitlab::PipelineBrief, String> =
        crate::gitlab::GitLabClient::from_env()
            .map_err(|e| e.to_string())
            .and_then(|client| {
                client
                    .pipeline_brief(pipeline_id)
                    .map_err(|e| e.to_string())
            });
    pipeline_facts_from(fetched)
}

/// Run the `attach` subcommand: open the operator's presence on a
/// run — the interactive SSH seat by default, or one of the two
/// read-only watch modes (`--trace` follows the `dispatch` job's
/// GitLab trace, `--serial` follows an instance's serial console;
/// see [`crate::watch`]).
///
/// Resolution order (the design's §4): the run registry's lease
/// FIRST (when `LRD_REGISTRY_BUCKET` is configured) — it routes the
/// seat directly and prints the lease-facts banner — then today's
/// exact ladder (local scratch → gcloud instance lookup) behind a
/// one-line notice for every other registry state. A lease whose
/// `expires_at` has passed still gets its seat attempt (the banner
/// says so honestly); the pre-registry presence refusal (lock
/// absent AND no state) applies only on the fallback ladder, where
/// it always did — a present lease answers the presence question
/// the scratch heuristics answer badly.
///
/// # Errors
///
/// A [`WorkerError`] for an invalid/absent run (on the ladder), a
/// missing tfvars (no project/zone, ladder again), or a failure to
/// start the SSH session — plus the watch modes' own refusals (see
/// [`crate::watch`]).
pub fn run_attach(args: &AttachArgs) -> Result<ExitCode, WorkerError> {
    let run_id = checked_run_id_or_err(&args.run_id)?;
    let resolution = resolve_lease(&run_id);
    match args.mode {
        AttachMode::Seat => run_attach_seat(&run_id, resolution),
        AttachMode::Trace => crate::watch::run_trace(&run_id, resolution),
        AttachMode::Serial { appliance } => {
            crate::watch::run_serial(&run_id, resolution, appliance)
        }
    }
}

/// The seat mode: the registry-resolved route, else the ladder.
fn run_attach_seat(run_id: &str, resolution: LeaseResolution) -> Result<ExitCode, WorkerError> {
    match attach_route_from_lease(resolution) {
        AttachRoute::Lease(lease) => {
            let facts = banner_pipeline_facts(&lease);
            for line in lease_banner_lines(&lease, now_unix(), &facts) {
                println!("{line}");
            }
            println!(
                "attaching to {} ({}/{})",
                lease.vm, lease.project, lease.zone
            );
            let path = std::env::var("PATH").unwrap_or_default();
            let args = run::interactive_iap_args_for(&lease.project, &lease.zone, &lease.vm);
            let code = cli::run_iap_ssh(&args, &path).map_err(|e| {
                WorkerError::new("attach", format!("failed to start the SSH session: {e}"))
            })?;
            Ok(code)
        }
        AttachRoute::Fallback(notice) => {
            println!("{notice}");
            run_attach_ladder(run_id)
        }
    }
}

/// Today's pre-registry resolution ladder, unchanged: the local
/// scratch when one exists (operator seat), else the gcloud
/// instance lookup under the operator's own credentials (the
/// coordinator seat).
fn run_attach_ladder(run_id: &str) -> Result<ExitCode, WorkerError> {
    if ladder_routes_remote(run_id)? {
        return run_attach_remote(run_id);
    }
    let (scratch, (project, zone)) = ladder_local_facts(run_id)?;
    println!(
        "attaching to {} ({})",
        run::vm_name(run_id),
        scratch.display()
    );
    let path = std::env::var("PATH").unwrap_or_default();
    let code = cli::run_iap_ssh(&run::interactive_iap_args(&project, &zone, run_id), &path)
        .map_err(|e| WorkerError::new("attach", format!("failed to start the SSH session: {e}")))?;
    Ok(code)
}

/// Whether the fallback ladder routes REMOTE for this run id: no
/// local scratch, or one carrying the `destroyed` marker (destroyed
/// evidence must not shadow a newer remote run of the same id).
/// Shared by the seat and the `--serial` watch mode, which compose
/// the same ladder with their own mode-appropriate lines.
pub(crate) fn ladder_routes_remote(run_id: &str) -> Result<bool, WorkerError> {
    let (scratch, ..) = scratch_and_facts(run_id)?;
    Ok(route_from_presence(scratch.is_dir(), scratch_is_destroyed(&scratch)) == Route::Remote)
}

/// The fallback ladder's LOCAL leg (the operator seat): the
/// presence refusal when nothing ties the run id to an environment,
/// then the scratch's tfvars project/zone. The scratch path is
/// returned too (the seat's "attaching to (scratch)" line names it).
pub(crate) fn ladder_local_facts(run_id: &str) -> Result<(PathBuf, (String, String)), WorkerError> {
    let (scratch, lock, has_state) = scratch_and_facts(run_id)?;
    if let Some(message) = presence_refusal(lock.as_ref(), has_state) {
        return Err(WorkerError::new("attach", message));
    }
    if !scratch.is_dir() {
        return Err(WorkerError::new(
            "attach",
            format!(
                "no scratch directory for run {run_id:?} (looked at {}); see `lrd list`",
                scratch.display()
            ),
        ));
    }
    let pair = project_zone(&scratch, run_id)?;
    Ok((scratch, pair))
}

/// The fallback ladder's REMOTE leg (the coordinator seat): look the
/// run's VM up via `gcloud compute instances list` under the
/// OPERATOR's own credentials and return its project/zone — the
/// design's operator-grade assumption (this path needs gcloud on the
/// coordinator machine that can see the run's project). The refusal
/// when no instance is visible is the clean one the seat has always
/// printed (the step name is the caller's: `step`).
pub(crate) fn lookup_instance_project_zone(
    name: &str,
    path: &str,
    step: &'static str,
    run_id: &str,
) -> Result<(String, String), WorkerError> {
    let argv = gcloud_instances_list_argv(name);
    let output = Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| WorkerError::new(step, format!("failed to run gcloud: {e}")))?;
    if !output.status.success() {
        return Err(WorkerError::new(
            step,
            format!(
                "gcloud instance lookup failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        WorkerError::new(step, format!("gcloud instance lookup: not valid JSON: {e}"))
    })?;
    instance_project_zone(&parsed, name).ok_or_else(|| {
        WorkerError::new(
            step,
            format!(
                "no GCP instance named {name} is visible to your gcloud credentials — the \
                 run's VM is not up, was already torn down, or your credentials do not see \
                 its project; `lrd status {run_id}` shows the GitLab-side run state"
            ),
        )
    })
}

/// Run the `outputs` subcommand: fetch
/// `/outputs/safe-outputs.jsonl` from the run's dev VM through the
/// existing safe-outputs collection path (which caps and validates
/// the guest-controlled content and writes the local hand-back
/// file), then print the collected content. Refused under the same
/// presence rule as `attach`.
///
/// # Errors
///
/// A [`WorkerError`] for an invalid/absent run, a missing tfvars,
/// or a local failure writing the hand-back file. A VM with no
/// proposals is NOT an error (matching `lrd run`'s collection
/// semantics).
pub fn run_outputs(run_id: &str) -> Result<ExitCode, WorkerError> {
    let (scratch, lock, has_state) = scratch_and_facts(run_id)?;
    let run_id = checked_run_id_or_err(run_id)?;
    if route_from_presence(scratch.is_dir(), scratch_is_destroyed(&scratch)) == Route::Remote {
        return run_outputs_remote(&run_id);
    }
    if let Some(message) = presence_refusal(lock.as_ref(), has_state) {
        return Err(WorkerError::new("outputs", message));
    }
    if !scratch.is_dir() {
        return Err(WorkerError::new(
            "outputs",
            format!(
                "no scratch directory for run {run_id:?} (looked at {}); see `lrd list`",
                scratch.display()
            ),
        ));
    }
    let (project, zone) = project_zone(&scratch, &run_id)?;
    let collected = run::collect_safe_outputs(&project, &zone, &run_id)?;
    // collect_safe_outputs prints the validation summary and writes
    // the file; print the content itself so the operator (and CI
    // logs) see the proposals without a second command.
    if let Some(local) = collected {
        let content = std::fs::read_to_string(&local)
            .map_err(|e| WorkerError::new("outputs", format!("{}: {e}", local.display())))?;
        print!("{content}");
    }
    Ok(ExitCode::SUCCESS)
}

/// Run the `destroy` subcommand: `tofu destroy` in the run's
/// scratch with the run's var file, releasing the lock only on
/// success AND only when the lockfile is UNCHANGED from when the
/// destroy started (the read-modify-check fence of roadmap 1h:
/// destroy does not know a generation, so its fence is that the
/// lock's contents — which name the generation — are byte-identical
/// before and after; a replacement run that re-acquired the scratch
/// in the meantime wrote a different body, and its lock survives) —
/// the SAME shared teardown body ([`run::destroy_scratch`]) the
/// cleanup-watch child uses. Refused when the lockfile names a LIVE
/// pid (the run's owner is still working) unless `--force`, and
/// refused outright for the legacy stack's reserved run id.
///
/// # Errors
///
/// A [`WorkerError`] for an invalid/absent/reserved run, a missing
/// tfvars (nothing destroyable was ever applied), or a live owner
/// without `--force`. tofu's own failure propagates as its exit code
/// (and keeps the lockfile), matching the cleanup child's contract.
pub fn run_destroy(args: &DestroyArgs) -> Result<ExitCode, WorkerError> {
    let (scratch, lock, _has_state) = scratch_and_facts(&args.run_id)?;
    let run_id = checked_run_id_or_err(&args.run_id)?;
    if !scratch.is_dir() {
        return Err(WorkerError::new(
            "destroy",
            format!(
                "no scratch directory for run {run_id:?} (looked at {}); see `lrd list`",
                scratch.display()
            ),
        ));
    }
    let var_file = run::run_tfvars_filename(&run_id);
    let var_path = scratch.join(&var_file);
    if !var_path.is_file() {
        return Err(WorkerError::new(
            "destroy",
            format!(
                "no {var_file} in {} — provisioning never started, so there is nothing \
                 to destroy. If the run registry is configured, free the run's lease \
                 FIRST with `lrd registry release {run_id}`: the scratch's {} file is \
                 that release's receipt, so deleting the scratch before the lease is \
                 freed locks the id until the lease's TTL (the reconcile pass's \
                 reclaim). Then remove the directory by hand if it is only debris",
                scratch.display(),
                run::GENERATION_NAME
            ),
        ));
    }
    let pid_live = lock.as_ref().and_then(|l| l.pid).is_some_and(pid_is_live);
    if let Some(message) = live_owner_refusal(lock.clone(), args.force, pid_live) {
        return Err(WorkerError::new("destroy", message));
    }
    // The fence: snapshot the lockfile body now, before the destroy
    // (which takes minutes); the shared teardown removes the lock
    // only if the body is byte-identical afterwards.
    let lock_snapshot = std::fs::read_to_string(scratch.join(run::RUN_LOCK_NAME)).ok();
    if args.force {
        eprintln!("lrd destroy: --force given — destroying regardless of the lock owner");
    }
    // The run-registry lease release context, when the registry is
    // configured: the scratch's generation file is this actor's
    // receipt token (the same freshness as the lock snapshot — the
    // release's own fence re-reads the lease body). A context that
    // cannot be derived (no generation file) is a WARNING, never a
    // reason to skip the destroy: the lease stays held and the
    // reconcile pass's reclaim frees it.
    let lease = match run::lease_release_for(&scratch, &run_id) {
        Ok(lease) => lease,
        Err(message) => {
            eprintln!("lrd destroy: WARNING: {message}");
            None
        }
    };
    if lease.is_none() {
        // The gate is off NOW; this actor cannot know whether the
        // run leased under an earlier gate configuration (the
        // acquire-time knowledge does not travel with the scratch),
        // so say the conditional thing honestly: a lease acquired
        // before the gate was turned off is not released here and
        // rides out its TTL. One line, never a storage call.
        eprintln!(
            "lrd destroy: the run registry is not configured ({} unset) — a lease \
             this run acquired before the gate was turned off cannot be released \
             here; it waits out its TTL for the reconcile pass's reclaim",
            run::LRD_REGISTRY_BUCKET_ENV
        );
    }
    println!(
        "destroying run {run_id} (scratch {}, var file {var_file})",
        scratch.display()
    );
    Ok(run::destroy_scratch(
        &scratch,
        &var_file,
        &run::LockReleaseFence::UnchangedLock(lock_snapshot),
        lease.as_ref(),
    )?)
}

// --- remote (coordinator-seat) runners: GitLab API + gcloud lookup ---

/// Build the GitLab client from the coordinator's token, mapping
/// failures into the worker error style.
fn gitlab_client(step: &'static str) -> Result<crate::gitlab::GitLabClient, WorkerError> {
    crate::gitlab::GitLabClient::from_env().map_err(|e| WorkerError::new(step, e.to_string()))
}

/// The remote `status` runner: resolve the run's most recent
/// dispatch pipeline by its `AGENT_RUN_ID` variable (the
/// `agent-status.sh` walk, in-process) and print the pipeline/job
/// state plus the silent-variable-drop warning. Read-only.
fn run_status_remote(run_id: &str) -> Result<ExitCode, WorkerError> {
    println!(
        "no local scratch for run {run_id:?} (looked at {}) — showing the GitLab-side view",
        run::run_scratch_dir(run_id).display()
    );
    let client = gitlab_client("status")?;
    let matches = client
        .run_pipelines(run_id)
        .map_err(|e| WorkerError::new("status", e.to_string()))?;
    let Some(newest) = matches.first() else {
        return Err(WorkerError::new(
            "status",
            format!(
                "no dispatch pipeline found for run id {run_id:?} in the last {} api-source \
                 pipelines on {} — dispatches age out of that window (the run-record store, \
                 roadmap 1h, is the durable fix); scripts/agent-status.sh can search wider",
                crate::gitlab::PIPELINES_SCAN,
                crate::gitlab::REF,
            ),
        ));
    };
    let pid = newest.pipeline.id;
    println!(
        "pipeline {pid} [{}] {}",
        newest.pipeline.status, newest.pipeline.web_url
    );
    let variables = client
        .variables(pid)
        .map_err(|e| WorkerError::new("status", e.to_string()))?;
    // Variable NAMES and value lengths only, never values: the
    // agent-status.sh redaction rule — per-dispatch pipeline
    // variables can carry credentials, and a bare length is enough
    // to spot a dropped-variable dispatch.
    if variables.is_empty() {
        eprintln!(
            "WARNING: this pipeline has ZERO variables — an api-source pipeline with no \
             variables means the dispatch was broken (multipart-form dispatch drops them \
             silently) and the agent-run job fell through to its manual rule: the pipeline \
             can show success while the worker never ran. Re-dispatch with \
             scripts/agent-dispatch.sh (JSON body)"
        );
    } else {
        for (key, value) in &variables {
            println!("variable {key} ({} chars)", value.len());
        }
    }
    let jobs = client
        .jobs(pid)
        .map_err(|e| WorkerError::new("status", e.to_string()))?;
    for job in &jobs {
        println!("job {} {}: [{}]", job.id, job.name, job.status);
    }
    match &newest.agent_run {
        Some(job) => println!("agent-run job: {} [{}]", job.id, job.status),
        None => eprintln!(
            "no agent-run job in pipeline {pid} — the dispatch was broken (dropped \
             variables?) or the job has not been created yet"
        ),
    }
    Ok(ExitCode::SUCCESS)
}

/// The remote `outputs` runner: fetch the
/// `<run-id>-safe-outputs.jsonl` job artifact from the most recent
/// pipeline whose agent-run job SUCCEEDED (a later canceled dupe
/// must not shadow a good run), write it locally under the same
/// hand-back filename, print it, and validate it with the existing
/// `validate-outputs` rules — the artifact content is what the CI
/// job collected off the guest VM, so it stays guest-controlled
/// data even on this path.
fn run_outputs_remote(run_id: &str) -> Result<ExitCode, WorkerError> {
    println!(
        "no local scratch for run {run_id:?} (looked at {}) — fetching the safe-outputs \
         artifact from GitLab",
        run::run_scratch_dir(run_id).display()
    );
    let client = gitlab_client("outputs")?;
    let matches = client
        .run_pipelines(run_id)
        .map_err(|e| WorkerError::new("outputs", e.to_string()))?;
    if matches.is_empty() {
        return Err(WorkerError::new(
            "outputs",
            format!(
                "no dispatch pipeline found for run id {run_id:?} in the last {} api-source \
                 pipelines on {} (see `lrd status {run_id}` for the pipeline view)",
                crate::gitlab::PIPELINES_SCAN,
                crate::gitlab::REF,
            ),
        ));
    }
    let pick = crate::gitlab::artifact_pipeline(&matches).ok_or_else(|| {
        let newest_status = matches
            .first()
            .and_then(|m| m.agent_run.as_ref())
            .map_or_else(|| "not created yet".to_string(), |j| j.status.clone());
        WorkerError::new(
            "outputs",
            format!(
                "no successful agent-run for run id {run_id:?} yet (newest agent-run status: \
                 {newest_status}; artifacts are only exposed on success)"
            ),
        )
    })?;
    let job = pick
        .agent_run
        .as_ref()
        .ok_or_else(|| WorkerError::new("outputs", "internal: artifact_pipeline without a job"))?;
    let filename = run::safe_outputs_filename(run_id);
    let content = client
        .artifact(job.id, &filename)
        .map_err(|e| WorkerError::new("outputs", e.to_string()))?;
    if content.trim().is_empty() {
        println!("safe-outputs: 0 proposals (empty artifact)");
        return Ok(ExitCode::SUCCESS);
    }
    std::fs::write(&filename, content.as_bytes())
        .map_err(|e| WorkerError::new("outputs", format!("{filename}: {e}")))?;
    print!("{content}");
    match crate::safe_outputs::validate_jsonl(&content) {
        Ok(report) => println!("safe-outputs: {filename} -> {}", report.summary()),
        Err(e) => eprintln!("safe-outputs: {filename} FAILED validation: {e}"),
    }
    println!(
        "(fetched from agent-run job {} of pipeline {})",
        job.id, pick.pipeline.id
    );
    Ok(ExitCode::SUCCESS)
}

/// The remote `attach` runner: derive the run's project/zone by
/// looking the `lrd-<run-id>-vm` instance up via `gcloud` under the
/// OPERATOR's own credentials (the design's operator-grade
/// assumption: this path needs IAP-capable gcloud on the
/// coordinator machine — the same read-only fallback the local
/// path's error text names), then reuse the existing iap-ssh
/// machinery. Authentication rests on the dispatch-time
/// `AGENT_COORDINATOR_SSH_KEY` (see `lrd run`): with it
/// provisioned, `LRD_SSH_PRIVATE_KEY` on this machine selects the
/// metadata-key path; without it, the legacy OS Login path applies
/// only when the operator's gcloud account has OS Login rights on
/// the project.
fn run_attach_remote(run_id: &str) -> Result<ExitCode, WorkerError> {
    let name = run::vm_name(run_id);
    println!(
        "no local scratch for run {run_id:?} (looked at {}) — looking up {name} via gcloud \
         (your own credentials; attach needs IAP-capable, operator-grade gcloud)",
        run::run_scratch_dir(run_id).display()
    );
    let path = std::env::var("PATH").unwrap_or_default();
    let (project, zone) = lookup_instance_project_zone(&name, &path, "attach", run_id)?;
    println!("attaching to {name} ({project}/{zone})");
    let code = cli::run_iap_ssh(&run::interactive_iap_args(&project, &zone, run_id), &path)
        .map_err(|e| WorkerError::new("attach", format!("failed to start the SSH session: {e}")))?;
    Ok(code)
}
