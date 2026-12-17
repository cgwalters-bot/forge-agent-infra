//! The `artifact` subcommand: the CI artifact channel's validation
//! layer (sol's seat-runner review, CRITICAL 1, generalized to the
//! converged finalization architecture).
//!
//! # The threat
//!
//! GitLab's artifact channel is a CONFUSED DEPUTY hazard for the
//! trusted phase jobs. The upload is authenticated by the JOB (the
//! runner API accepts whatever archive a job — or, in the seat-
//! runner pivot, whatever RUNNER executes that job — submits), the
//! `artifacts:paths` selection is CLIENT-side (the job's own YAML
//! declares it; nothing server-side enforces it), and the stock
//! downloader (`needs:` with `artifacts: true`) EXTRACTS the
//! archive into the consuming job's working directory. A
//! compromised session — on ANY runner — can therefore submit an
//! archive whose paths overlap trusted inputs: the `.lrd-runs/`
//! scratch teardown runs `tofu destroy` from, the checkout teardown
//! and apply build `lrd` and read `bounds.toml` from, and the
//! `checked/`+`gate/` evidence apply publishes. The session job's
//! writes are UNTRUSTED DATA to every later job, REGARDLESS of
//! which runner uploaded them; the converged finalization ruling
//! (the trusted driver pulls the safe-outputs over the IAP channel,
//! the VM never publishes) fixes the direction, but the phase
//! split's provision→session→teardown→apply hand-off still rode the
//! auto-extracting artifact channel — this module is the
//! defense-in-depth on that hand-off.
//!
//! # The model
//!
//! 1. **Separation by trust.** The retired `SaaS` teardown and
//!    apply lanes declared the session need with `artifacts: false`:
//!    the session
//!    archive was never extracted anywhere. The files they consumed
//!    are FETCHED BY PATH over the GitLab API (the job-id-scoped
//!    `GET /projects/:id/jobs/:job_id/artifacts/<path>` endpoint)
//!    into an explicit QUARANTINE directory (0700, one file per
//!    validated path) by [`run_fetch`]. A hostile archive's extra
//!    paths are simply never requested — and the tree preflight
//!    (the `artifacts/tree` listing) REFUSES the run when the
//!    archive carries any path outside the declared ceiling, so
//!    planting is DETECTED, not just ignored.
//! 2. **The provisioner channel.** The run scratch
//!    (`.lrd-runs/<run-id>/`) rode the provisioner's artifact —
//!    the provisioner-owned channel sol's review asks for — and was
//!    auto-extracted as before. Teardown validated it
//!    ([`validate_scratch`]) before `tofu init`/`destroy`: an exact
//!    allowlist, size bounds, parse checks, a byte-comparison of
//!    the copied tf module against THIS checkout (one pipeline, one
//!    commit), and a NAMESPACE FENCE on the tfstate (below). The
//!    scratch is trusted-side data; the validation is the tripwire
//!    that keeps it that way (and the generalization: if the
//!    upload's provenance ever changes, the fence already bites).
//! 3. **The load-bearing derivations come from the trusted
//!    pipeline commit, not the archive.** the retired apply REGENERATED
//!    the gate policy from the checkout's
//!    `.gitlab/agentic-job/bounds.toml` with the same pinned
//!    engine binary and the same derivation the session used
//!    (upstream's rule: "no artifact supplies a command, policy or
//!    destination"); the archive's `gate/policy.json` is never
//!    fetched. The checked evidence (`checked/report.json` + the
//!    staged patch) IS fetched — quarantined and validated — and
//!    the engine's apply revalidates it against the locally
//!    regenerated policy before any write, so a policy that does
//!    not match this pipeline's derivation refuses every proposal.
//!
//! # The tfstate namespace fence
//!
//! `tofu destroy` deletes exactly the resources the scratch's
//! tfstate declares, under the teardown job's BROAD provisioner
//! credentials (compute.admin in the shared project). The tfstate
//! is the irreducible trust of the teardown hand-off — destroy
//! needs it — so a malicious tfstate is the honest residual, and
//! [`tfstate_refusal`] bounds it four ways before tofu runs:
//!
//! - every managed resource's TYPE must be one the trusted module
//!   declares ([`STATE_RESOURCE_TYPES`], pinned against the tf
//!   source by test),
//! - every managed resource's ADDRESS (`type.name`) must exist in
//!   the trusted module's declarations ([`tf_resource_addresses`]
//!   parses them from the checkout),
//! - every name-bearing attribute (`name`, `account_id`, `email`,
//!   `member`) must sit in the run's `lrd-<run-id>-` namespace —
//!   the same prefix discipline the reaper and the launcher's IAM
//!   condition enforce, so a state pointing the destroy at another
//!   run's (or any out-of-namespace) instance, service account, or
//!   IAM member is refused, and
//! - every managed instance's `id` must CONTAIN the run's prefix —
//!   tofu's refresh follows the id, not the name, and the google
//!   provider's ids all embed the name or member (verified against
//!   the provider source), so a crafted in-namespace-name +
//!   foreign-id entry (the refresh-redirection attack) is refused
//!   too — AND every identity the fence can parse EXACTLY (the
//!   service account's `projects/<p>/serviceAccounts/<email>` FQDN
//!   `name` and `id`, mirrored verbatim from the acp-prove-2 run's
//!   real state; the compute instance's
//!   `projects/<p>/zones/<z>/instances/<name>` `id`, the
//!   provider's documented GCE resource-name form — a shape the
//!   parser does not recognize degrades to the substring rule,
//!   never to a false refusal) must name
//!   the run's OWN project — the tfvars' `project`, threaded in by
//!   [`validate_scratch`] — and the instance id the tfvars' `zone`
//!   too: GCE names are project-scoped (instance names
//!   additionally zone-scoped, SA account ids per-project), so the
//!   same in-namespace NAME in a foreign project or zone is a
//!   DIFFERENT resource, and the substring rule alone proved
//!   namespace, never project (a past review's HIGH). Ids in shapes
//!   the fence does not parse (IAM members — subtractive-only on
//!   destroy, the residual below — and the regional/global
//!   resources) keep the substring rule; binding them is a
//!   reviewed change gated on each shape being mirrored from a
//!   real state, the acp-prove-2 precedent. An instance with
//!   NO name-bearing attribute at all is refused outright — every
//!   real state records one.
//!
//! What remains honest residual, stated: names inside the
//! `lrd-<run-id>-` prefix that belong to a DIFFERENT run whose id
//! extends this one's (`lrd-abc-t-vm` inside run `abc`'s prefix)
//! pass the prefix rule — the concurrent pair is exactly the shape
//! the dispatch collision guard (`run_ids_collide`) refuses to
//! create, and a dead extending-run's resources are orphan-shaped
//! (the reaper's residual list, same boundary); project-scoped
//! IAM-member entries are subtractive-only on destroy (removing a
//! binding denies access, it does not grant any); and the destroy
//! itself still runs under broad credentials — the fence is a
//! TRIPWIRE, not authorization: it narrows WHAT a forged state can
//! aim the destroy at (types, addresses, names, the
//! refresh-followed id, and the parsed identities' project and
//! zone), so tampering refuses LOUDLY instead of deleting
//! something the run never owned, but the broad provisioner
//! credential — not the fence — remains the actual blast-radius
//! bound, and the fence's refusal is the alarm, not the wall.
//!
//! # Residuals, stated honestly
//!
//! - The session-status marker influences only the infra-failure
//!   NOTE decision (post or not post); a hostile marker can
//!   suppress a note (an availability defect, not a privilege) and
//!   nothing else. Teardown treats any marker it cannot read or
//!   parse as "failed", the fail-closed default the absent-marker
//!   case always had.
//! - The tree preflight and the by-path fetch authenticate with
//!   `GITLAB_COM_TOKEN` (a PRIVATE-TOKEN; the CI jobs export it
//!   from `SAFE_OUTPUTS_TOKEN` only when that is set — the
//!   conditional-export pattern, so a job token is never sent
//!   under the PRIVATE-TOKEN name) or, on pipelines without it,
//!   `CI_JOB_TOKEN` (the JOB-TOKEN header). Both endpoints are
//!   in the job token's documented read set (the fine-grained
//!   permissions page lists `GET /projects/:id/pipelines/:id/jobs`,
//!   `.../artifacts/tree`, and the by-path artifact download under
//!   `READ_JOBS`); the older "download endpoints only" wording on
//!   the job-token docs page conflicts with that listing, so the
//!   job-token leg's live behavior on gitlab.com's tier is a
//!   live-verification-owed item — a refusal there fails LOUDLY
//!   with the remedy (set `SAFE_OUTPUTS_TOKEN`), never silently.
//! - The fetch's job-id discovery resolves the session job by NAME
//!   from THIS pipeline's job list, so a concurrent dispatch's
//!   artifacts are never a confusion source (the by-ref endpoints
//!   that serve "the latest successful pipeline for a ref" are
//!   deliberately NOT used).
//!
//! # Testing contract
//!
//! Same split as everywhere in `lrd`: the HTTP calls are REAL and
//! verified by live runs, never faked in tests. Everything
//! unit-tested here is pure data — the path rule, the spec tables,
//! the listing/tree validation, the outcome decision, the tfstate
//! fence, the tf-source address parse, the scratch validation, the
//! argument parsers — driven data-driven in `tests/artifact.rs`,
//! plus end-to-end offline through the real binary in rust-lint
//! (the `container-auth validate` precedent).

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::resolve;

/// The name of the session phase job whose artifact is quarantined
/// (the fetch's default `--job-name`; the CI jobs pass it
/// explicitly).
pub const DEFAULT_SESSION_JOB: &str = "dispatch";

// --- size bounds (bytes) ---
//
// Every bound exists to stop a hostile archive from exhausting the
// consuming job (memory, disk, or the downstream parser), not to
// police legitimate content; each is sized with wide margin over
// the real artifacts observed (a full tfstate is a few hundred KB,
// a checked report a few KB, an agent log a few hundred KB).
/// The safe-outputs JSONL: the collection cap already bounds the
/// guest-side file at this size ([`crate::run::MAX_COLLECTED_BYTES`]).
pub const MAX_SAFE_OUTPUTS_BYTES: u64 = 1024 * 1024;
/// The agent log (the tee'd session; large but bounded).
pub const MAX_AGENT_LOG_BYTES: u64 = 128 * 1024 * 1024;
/// The session-status marker: one word.
pub const MAX_STATUS_BYTES: u64 = 64;
/// The engine's checked report.
pub const MAX_REPORT_BYTES: u64 = 4 * 1024 * 1024;
/// A staged patch (the bounds' `max_patch_bytes` is 1 MiB; the
/// transport bound keeps wide margin).
pub const MAX_PATCH_BYTES: u64 = 8 * 1024 * 1024;
/// The gate's policy/collected JSON documents.
pub const MAX_GATE_JSON_BYTES: u64 = 8 * 1024 * 1024;
/// The hand-back base record.
pub const MAX_BASE_JSON_BYTES: u64 = 4096;
/// The homegit clone's pin record.
pub const MAX_HOMEGIT_REPORT_BYTES: u64 = 256 * 1024;
/// The run's tfstate.
pub const MAX_TFSTATE_BYTES: u64 = 16 * 1024 * 1024;
/// The run's tfvars.
pub const MAX_TFVARS_BYTES: u64 = 64 * 1024;
/// The lockfile / generation token bodies.
pub const MAX_LOCK_BYTES: u64 = 4096;
/// The provider lock file (`tofu init` writes it at provision
/// time; it rides the scratch).
pub const MAX_PROVIDER_LOCK_BYTES: u64 = 1024 * 1024;
/// One file of the copied tf module.
pub const MAX_MODULE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// The successful-destroy marker.
pub const MAX_DESTROYED_BYTES: u64 = 64;
/// How many files a quarantine/scratch tree may hold (a walk bound:
/// the walk must terminate on hostile input).
pub const MAX_TREE_FILES: usize = 256;
/// How many path components a validated artifact path may carry.
pub const MAX_PATH_COMPONENTS: usize = 8;

// --- the artifact channel's error ---

/// An artifact-channel failure: the step that failed, a specific
/// message, and the HTTP status when the failure was an HTTP one
/// (the fetch's 404-handling keys on it). Mirrors
/// [`crate::worker::WorkerError`]'s style.
#[derive(Debug)]
pub struct ArtifactError {
    /// Name of the failed step, e.g. `validate tree`.
    pub step: &'static str,
    /// What went wrong.
    pub message: String,
    /// The HTTP status code, when the failure came from an HTTP
    /// call.
    pub http_status: Option<u16>,
}

impl ArtifactError {
    /// Build a step-named failure.
    #[must_use]
    pub fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
            http_status: None,
        }
    }

    /// Build a step-named HTTP failure.
    #[must_use]
    pub fn http(step: &'static str, status: u16, message: impl Into<String>) -> Self {
        Self {
            step,
            message: message.into(),
            http_status: Some(status),
        }
    }
}

impl std::fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}

// --- path validation (pure) ---

/// Validate one artifact path: traversal-free, charset-restricted,
/// and component-bounded. This is the belt-and-braces rule — the
/// paths the fetch requests are constructed from validated run ids
/// and fixed strings, and the quarantine writes only validated
/// paths, so nothing hostile should ever reach it; the rule exists
/// so that if one does, it dies here instead of in a filesystem
/// call. The charset (`[A-Za-z0-9._-]` per component, `/` between)
/// also makes the path safe to splice into the by-path API URL
/// without encoding.
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending shape.
pub fn validate_artifact_path(path: &str) -> Result<(), ArtifactError> {
    let bad = |why: &str| Err(ArtifactError::new("path", format!("{path:?}: {why}")));
    if path.is_empty() {
        return bad("the path is empty");
    }
    if path.len() > 512 {
        return bad("the path is too long");
    }
    if path.starts_with('/') {
        return bad("the path must be relative (a leading `/` names an absolute path)");
    }
    if path.contains('\\') {
        return bad("the path must not contain a backslash");
    }
    if path.contains('\0') {
        return bad("the path must not contain NUL");
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.len() > MAX_PATH_COMPONENTS {
        return bad("the path has too many components");
    }
    for component in components {
        if component.is_empty() {
            return bad("the path has an empty component (a double `/` or a trailing `/`)");
        }
        if component == "." || component == ".." {
            return bad("the path must not carry `.` or `..` components (traversal)");
        }
        if !component
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return bad(
                "the path's components must be [A-Za-z0-9._-] (the artifact paths this \
                 pipeline generates all are)",
            );
        }
    }
    Ok(())
}

// --- file kinds and specs (pure) ---

/// What a file's CONTENT must satisfy beyond its size bound. The
/// checks are structural (parseable, right shape) — the SEMANTIC
/// gate for everything fetched is downstream (the engine's
/// collect/check/apply revalidation for proposals; the fail-closed
/// note decision for the status marker; tofu + the namespace fence
/// for the scratch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKind {
    /// UTF-8 text, nothing more (logs, patches, lock files — the
    /// engines that consume them validate their formats).
    Text,
    /// Parses as JSON.
    Json,
    /// The session-outcome marker: UTF-8 and tiny (the VALUE is
    /// interpreted by [`session_outcome`], fail-closed).
    StatusMarker,
    /// A run lockfile body: must carry a `generation=` token
    /// ([`crate::run::lock_body_generation`]).
    LockBody,
    /// A run generation file: one trimmed token line.
    GenerationBody,
    /// A tofu state: parses as JSON AND passes the namespace fence
    /// (checked against `run_id`).
    TfState,
    /// A run's tfvars: parses as JSON and carries the
    /// `project`/`zone` pair the destroy routes by.
    Tfvars,
}

impl FileKind {
    /// The label used in refusal messages.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::StatusMarker => "status marker",
            Self::LockBody => "lock body",
            Self::GenerationBody => "generation token",
            Self::TfState => "tfstate",
            Self::Tfvars => "tfvars",
        }
    }

    /// Check `bytes` against this kind. `run_id` scopes the
    /// [`FileKind::TfState`] fence; `known_addresses` bounds the
    /// state's resource addresses (the trusted module's
    /// declarations; `None` skips that leg — the scratch validator
    /// always supplies it); `trusted_scope` binds the state's
    /// parsed identities to the run's own project/zone (`None`
    /// skips those legs — same rule, and again the scratch
    /// validator always supplies it). Public for the data-driven
    /// tests (the `generation_fence_decision` precedent).
    ///
    /// # Errors
    ///
    /// An [`ArtifactError`] naming the file and the failure.
    pub fn check(
        &self,
        path: &str,
        bytes: &[u8],
        run_id: &str,
        known_addresses: Option<&[String]>,
        trusted_scope: Option<&TrustedScope>,
    ) -> Result<(), ArtifactError> {
        let text = || -> Result<&str, ArtifactError> {
            std::str::from_utf8(bytes).map_err(|e| {
                ArtifactError::new(
                    "parse",
                    format!("{path}: not valid UTF-8 ({}): {e}", self.as_str()),
                )
            })
        };
        match self {
            Self::Text | Self::StatusMarker => {
                text()?;
                Ok(())
            }
            Self::Json => {
                let t = text()?;
                serde_json::from_str::<serde_json::Value>(t).map_err(|e| {
                    ArtifactError::new("parse", format!("{path}: not valid JSON: {e}"))
                })?;
                Ok(())
            }
            Self::LockBody => {
                let t = text()?;
                if crate::run::lock_body_generation(t).is_none() {
                    return Err(ArtifactError::new(
                        "parse",
                        format!("{path}: the lock body carries no generation= token"),
                    ));
                }
                Ok(())
            }
            Self::GenerationBody => {
                let t = text()?;
                let token = t.trim();
                let shape = !token.is_empty()
                    && token.len() <= 64
                    && !token.contains(char::is_whitespace)
                    && token.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
                if !shape {
                    return Err(ArtifactError::new(
                        "parse",
                        format!(
                            "{path}: not a generation token (expected one hex/hyphen token line)"
                        ),
                    ));
                }
                Ok(())
            }
            Self::TfState => {
                let t = text()?;
                let value: serde_json::Value = serde_json::from_str(t).map_err(|e| {
                    ArtifactError::new("parse", format!("{path}: not valid JSON: {e}"))
                })?;
                if let Some(refusal) =
                    tfstate_refusal(&value, run_id, known_addresses, trusted_scope)
                {
                    return Err(ArtifactError::new(
                        "tfstate fence",
                        format!("{path}: {refusal}"),
                    ));
                }
                Ok(())
            }
            Self::Tfvars => {
                let t = text()?;
                let value: serde_json::Value = serde_json::from_str(t).map_err(|e| {
                    ArtifactError::new("parse", format!("{path}: not valid JSON: {e}"))
                })?;
                if crate::worker::project_zone_from_tfvars(&value).is_none() {
                    return Err(ArtifactError::new(
                        "parse",
                        format!("{path}: the tfvars carries no project/zone pair"),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// One expected file: its exact path, its size bound, its content
/// kind, and whether it MUST be present ([`validate_tree`] and the
/// fetch enforce presence only for required specs — optional specs
/// model legitimately-absent outputs like an empty run's
/// safe-outputs file, or a scratch from a run that died before its
/// apply wrote a tfstate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    /// The exact (relative, validated) path.
    pub path: String,
    /// The transport bound, in bytes.
    pub max_bytes: u64,
    /// The content check.
    pub kind: FileKind,
    /// Whether the file must be present.
    pub required: bool,
}

impl FileSpec {
    /// A required spec.
    #[must_use]
    pub fn required(path: impl Into<String>, max_bytes: u64, kind: FileKind) -> Self {
        Self {
            path: path.into(),
            max_bytes,
            kind,
            required: true,
        }
    }

    /// An optional spec.
    #[must_use]
    pub fn optional(path: impl Into<String>, max_bytes: u64, kind: FileKind) -> Self {
        Self {
            path: path.into(),
            max_bytes,
            kind,
            required: false,
        }
    }
}

/// The patch file the engine's check stages for a merge-request
/// proposal: `checked/aw-<pr-branch>.patch`, where the branch is
/// the run-id-derived `agent-run-<run-id>` (the translator's
/// `--pr-branch`, never producer-chosen).
#[must_use]
pub fn proposal_patch_path(run_id: &str) -> String {
    format!("checked/aw-agent-run-{run_id}.patch")
}

/// The hand-back patch (the producer-side copy, post-mortem only).
#[must_use]
pub fn handback_patch_path(run_id: &str) -> String {
    format!("handback/aw-agent-run-{run_id}.patch")
}

/// The DECLARED ceiling of the session job's artifact: every FILE
/// the trusted pipeline's `artifacts:paths` can legitimately carry
/// (the yaml's list, resolved for this run id). The tree preflight
/// refuses any archive carrying a path OUTSIDE this set — planting
/// is detected, not ignored. (Before the runner lane retired the
/// `SaaS` phases, a test pinned this ceiling to the yaml; the artifact
/// channel is now dormant forensics tooling, kept compiling and
/// tested as data — see the module docs.)
///
/// COUPLING, stated: the ceiling matches what the session job
/// creates under TODAY's bounds and engine feature set — the
/// hand-back and checked-evidence file set the current
/// `.gitlab/agentic-job/bounds.toml` and the pinned engine version
/// produce. A bounds or engine change that adds an output class
/// (e.g. secondary proposals, test-evidence attachments) makes the
/// session write files this ceiling does not name, and the
/// preflight refuses the run LOUDLY (the fail-closed drift alarm,
/// with this table named in the message) — extending the ceiling is
/// then a reviewed change that updates the spec table, the job's
/// artifacts:paths, and the sync test together.
#[must_use]
pub fn session_declared(run_id: &str) -> Vec<FileSpec> {
    vec![
        FileSpec::optional(
            format!("{run_id}-safe-outputs.jsonl"),
            MAX_SAFE_OUTPUTS_BYTES,
            FileKind::Text,
        ),
        FileSpec::optional(
            format!("{run_id}-agent.log"),
            MAX_AGENT_LOG_BYTES,
            FileKind::Text,
        ),
        FileSpec::optional(
            format!("{run_id}-session-status"),
            MAX_STATUS_BYTES,
            FileKind::StatusMarker,
        ),
        FileSpec::optional("checked/report.json", MAX_REPORT_BYTES, FileKind::Json),
        FileSpec::optional(proposal_patch_path(run_id), MAX_PATCH_BYTES, FileKind::Text),
        FileSpec::optional("gate/policy.json", MAX_GATE_JSON_BYTES, FileKind::Json),
        FileSpec::optional("gate/collected.json", MAX_GATE_JSON_BYTES, FileKind::Json),
        FileSpec::optional(
            "handback/outputs.jsonl",
            MAX_SAFE_OUTPUTS_BYTES,
            FileKind::Text,
        ),
        FileSpec::optional("handback/base.json", MAX_BASE_JSON_BYTES, FileKind::Json),
        FileSpec::optional(handback_patch_path(run_id), MAX_PATCH_BYTES, FileKind::Text),
        FileSpec::optional(
            "homegit-report.txt",
            MAX_HOMEGIT_REPORT_BYTES,
            FileKind::Text,
        ),
    ]
}

/// What agent-TEARDOWN consumes from the session artifact: the
/// session-outcome marker and the outputs file, both for the
/// infra-failure note decision only — the destroy itself consumes
/// nothing from this channel (the scratch rides provision's). Both
/// are OPTIONAL: an absent marker is the session-never-finished
/// shape, read as "failed" fail-closed.
#[must_use]
pub fn teardown_consumed(run_id: &str) -> Vec<FileSpec> {
    vec![
        FileSpec::optional(
            format!("{run_id}-session-status"),
            MAX_STATUS_BYTES,
            FileKind::StatusMarker,
        ),
        FileSpec::optional(
            format!("{run_id}-safe-outputs.jsonl"),
            MAX_SAFE_OUTPUTS_BYTES,
            FileKind::Text,
        ),
    ]
}

/// What agent-APPLY consumes from the session artifact: the checked
/// evidence the engine gate produced (`check --stage`'s own bytes,
/// never a copy of the producer's hand-back), plus the staged patch
/// in proposal mode. The POLICY is not here — apply regenerates it
/// from the trusted checkout (upstream's "no artifact supplies a
/// policy").
#[must_use]
pub fn apply_consumed(run_id: &str, propose_mr: bool) -> Vec<FileSpec> {
    let mut specs = vec![FileSpec::required(
        "checked/report.json",
        MAX_REPORT_BYTES,
        FileKind::Json,
    )];
    if propose_mr {
        specs.push(FileSpec::required(
            proposal_patch_path(run_id),
            MAX_PATCH_BYTES,
            FileKind::Text,
        ));
    }
    specs
}

/// Which phase job is fetching, and everything consumer-specific
/// that follows from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consumer {
    /// the retired teardown: the note-decision inputs, all optional.
    Teardown,
    /// the retired apply: the checked evidence (the patch additionally
    /// required in proposal mode).
    Apply {
        /// `--propose-mr`: the staged patch is required too.
        propose_mr: bool,
    },
}

impl Consumer {
    /// The consumed spec set for this consumer and run id.
    #[must_use]
    pub fn consumed_specs(&self, run_id: &str) -> Vec<FileSpec> {
        match self {
            Self::Teardown => teardown_consumed(run_id),
            Self::Apply { propose_mr } => apply_consumed(run_id, *propose_mr),
        }
    }

    /// The label used in messages.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Teardown => "teardown",
            Self::Apply { .. } => "apply",
        }
    }
}

// --- the session outcome (pure) ---

/// The session-outcome decision the teardown's infra-failure note
/// keys on. Anything that is not exactly `success` reads as
/// [`SessionOutcome::Failed`] — the fail-closed default the
/// absent-marker case always had (a skipped or killed session
/// counts as failed). The marker influences ONLY whether a note is
/// posted; it can neither reach the destroy nor escalate anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    /// The session job's script exited 0.
    Success,
    /// Everything else: failed, canceled, absent, or garbage.
    Failed,
}

/// The outcome decision for one marker's content.
#[must_use]
pub fn session_outcome(marker: &str) -> SessionOutcome {
    if marker.trim() == "success" {
        SessionOutcome::Success
    } else {
        SessionOutcome::Failed
    }
}

// --- listing validation (pure) ---

/// One file as the tree API (or a local walk) reports it: its path
/// and, when known, its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    /// The archive-relative path.
    pub path: String,
    /// The size in bytes, when reported.
    pub size: Option<u64>,
}

/// Validate a LISTING (the archive's file inventory) against a spec
/// set: every listed path must be declared (an unexpected path is a
/// PLANTED archive — refused, named), every known size must be
/// within its bound, and every REQUIRED spec must be present. This
/// is the preflight's tamper tripwire and the local tree check's
/// shared core.
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending path (or the missing
/// required one).
pub fn validate_listing(files: &[ListedFile], specs: &[FileSpec]) -> Result<(), ArtifactError> {
    let mut seen: Vec<&str> = Vec::new();
    for file in files {
        validate_artifact_path(&file.path)?;
        let Some(spec) = specs.iter().find(|s| s.path == file.path) else {
            return Err(ArtifactError::new(
                "planted path",
                format!(
                    "the archive carries {} which the trusted pipeline's artifact set does \
                     not declare — a planted path; refusing (extend the spec table only in \
                     a reviewed change that also updates the job's artifacts:paths)",
                    file.path
                ),
            ));
        };
        if let Some(size) = file.size
            && size > spec.max_bytes
        {
            return Err(ArtifactError::new(
                "size",
                format!(
                    "{}: {} bytes exceeds the {} bound",
                    file.path, size, spec.max_bytes
                ),
            ));
        }
        seen.push(&file.path);
    }
    for spec in specs {
        if spec.required && !seen.contains(&spec.path.as_str()) {
            return Err(ArtifactError::new(
                "missing",
                format!(
                    "{}: required by this consumer but absent from the artifact",
                    spec.path
                ),
            ));
        }
    }
    Ok(())
}

/// Walk a local directory into a [`ListedFile`] listing: relative
/// paths and sizes, refusing symlinks (the extraction-into-a-
/// controlled-root rule: nothing in a quarantine or scratch may be
/// a link), non-regular files, and walk bounds. The listing is
/// sorted for stable messages.
///
/// # Errors
///
/// An [`ArtifactError`] for I/O failures, symlinks, or bound
/// violations.
pub fn walk_files(root: &Path) -> Result<Vec<ListedFile>, ArtifactError> {
    let mut out = Vec::new();
    walk_files_into(root, root, &mut out, 0)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// The recursive half of [`walk_files`]; `depth` bounds recursion.
fn walk_files_into(
    root: &Path,
    dir: &Path,
    out: &mut Vec<ListedFile>,
    depth: usize,
) -> Result<(), ArtifactError> {
    if depth > MAX_PATH_COMPONENTS {
        return Err(ArtifactError::new(
            "walk",
            format!(
                "{} nests deeper than {MAX_PATH_COMPONENTS} components",
                root.display()
            ),
        ));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| ArtifactError::new("walk", format!("{}: {e}", dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| ArtifactError::new("walk", format!("{}: {e}", dir.display())))?;
        let meta = entry
            .metadata()
            .map_err(|e| ArtifactError::new("walk", format!("{}: {e}", entry.path().display())))?;
        if meta.file_type().is_symlink() {
            return Err(ArtifactError::new(
                "walk",
                format!(
                    "{}: a symlink — nothing under a validated artifact tree may be one",
                    entry.path().display()
                ),
            ));
        }
        if meta.is_dir() {
            walk_files_into(root, &entry.path(), out, depth + 1)?;
            continue;
        }
        if !meta.is_file() {
            return Err(ArtifactError::new(
                "walk",
                format!(
                    "{}: not a regular file — refusing (fifo/device/other)",
                    entry.path().display()
                ),
            ));
        }
        let entry_path = entry.path();
        let relative = entry_path
            .strip_prefix(root)
            .map_err(|e| ArtifactError::new("walk", format!("{}: {e}", entry_path.display())))?;
        let path = relative
            .to_str()
            .ok_or_else(|| {
                ArtifactError::new("walk", format!("{}: not UTF-8", relative.display()))
            })?
            .replace(std::path::MAIN_SEPARATOR, "/");
        out.push(ListedFile {
            path,
            size: Some(meta.len()),
        });
        if out.len() > MAX_TREE_FILES {
            return Err(ArtifactError::new(
                "walk",
                format!(
                    "{} carries more than {MAX_TREE_FILES} files",
                    root.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Validate a materialized tree (a quarantine, or anything shaped
/// like one) against a spec set: the listing rule
/// ([`validate_listing`]) PLUS each file's content kind check.
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending file and failure.
pub fn validate_tree(root: &Path, specs: &[FileSpec], run_id: &str) -> Result<(), ArtifactError> {
    let files = walk_files(root)?;
    validate_listing(&files, specs)?;
    for file in &files {
        let spec = specs.iter().find(|s| s.path == file.path).ok_or_else(|| {
            ArtifactError::new(
                "validate tree",
                "internal: the listing passed an undeclared path",
            )
        })?;
        let bytes = std::fs::read(root.join(&file.path))
            .map_err(|e| ArtifactError::new("read", format!("{}: {e}", file.path)))?;
        spec.kind.check(&file.path, &bytes, run_id, None, None)?;
    }
    Ok(())
}

// --- the tfstate namespace fence (pure) ---

/// The resource types the trusted tf module (infra/ssh-poc)
/// declares, as the state's `resources[].type` values. Pinned
/// against the tf source by test (the `TF_INSTANCE_TEMPLATES`
/// pattern); a tf change that adds a type fails THERE, and an
/// unknown type in a state fails HERE.
pub const STATE_RESOURCE_TYPES: &[&str] = &[
    "google_artifact_registry_repository_iam_member",
    "google_compute_address",
    "google_compute_firewall",
    "google_compute_instance",
    "google_compute_network",
    "google_compute_router",
    "google_compute_router_nat",
    "google_compute_subnetwork",
    "google_compute_subnetwork_iam_member",
    "google_dns_policy",
    "google_project_iam_member",
    "google_secret_manager_secret_iam_member",
    "google_service_account",
];

/// The attribute keys whose string values NAME a cloud resource the
/// destroy would act on. Top-level of each state instance's
/// `attributes` object only: for the google provider's types these
/// are the identity fields (compute names, SA ids/emails, IAM
/// members). Nested objects (labels, metadata) are not identities.
const NAME_KEYS: &[&str] = &["name", "account_id", "email", "member"];

/// The run's OWN project/zone — the scope every provider identity
/// the tfstate fence can parse exactly must name (a past review's
/// HIGH: the id leg's substring rule proved an id sat in the run's
/// NAMESPACE, never in its PROJECT, and GCE names are
/// project-scoped — an in-namespace name in a foreign project is a
/// different resource the refresh would follow). The pair is read
/// from the scratch's tfvars by [`validate_scratch`] — the file
/// the fence's own spec table already requires and kind-checks —
/// never from the state being checked: the state is the thing on
/// trial, so its own project fields are at best cross-checks.
/// `None` (the generic tree walk, which never carries a tfstate)
/// skips the binding legs, the same rule `known_addresses` follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedScope {
    /// The project every parsed identity must name.
    pub project: String,
    /// The zone every parsed zone-bearing identity (the compute
    /// instance id) must name: the module pins every managed
    /// instance to `var.zone`, and the tfvars' zone is that same
    /// variable, so a real state's instance ids always carry it.
    pub zone: String,
}

/// The `(project, email)` pair of the google provider's
/// `projects/<project>/serviceAccounts/<email>` FQDN — the shape
/// `google_service_account` records as BOTH its `name` and its
/// `id`; `None` for any other shape. The SA is the one allowed
/// type whose state `name` is an FQDN rather than the bare
/// resource name (verified against the acp-prove-2 run's real
/// state), so the fence's name rule accepts this one shape with
/// the email — whose account id carries the run's prefix — passing
/// the same literal-then-prefix strictness the `member` rule
/// applies to `serviceAccount:<prefix>...`, and (when a
/// [`TrustedScope`] is supplied) the project passing the project
/// binding: SA account ids are per-project, so a foreign project
/// can hold a same-prefixed account.
fn service_account_fqdn(value: &str) -> Option<(&str, &str)> {
    let after_projects = value.strip_prefix("projects/")?;
    let (project, email) = after_projects.split_once("/serviceAccounts/")?;
    (!project.is_empty() && !email.is_empty()).then_some((project, email))
}

/// The `(project, zone)` pair of the google provider's
/// compute-instance id — `projects/<project>/zones/<zone>/instances/
/// <name>`, the GCE resource-name form the provider documents;
/// `None` for any other shape, so an unexpected id shape degrades
/// to the substring rule the caller already applied, never to a
/// false refusal. GCE instance names are ZONE-scoped,
/// so the same in-namespace name in another zone — even of the
/// same project — is a different resource, which is why the id leg
/// binds the zone as well as the project. Binding the zone is not
/// over-tight: every tf-managed instance is created with
/// `zone = var.zone` (the module's dev/appliance/target trio), the
/// tfvars' zone is that same variable, and the launcher's own IAM
/// condition is zone-scoped (`projects/P/zones/Z/instances/
/// lrd-<run-id>-t-`), so no legitimate state of this module ever
/// carries an instance id in another zone. The launcher's
/// subnet-level grant IS regional (zone-agnostic) — the honest
/// counterargument — but it confines network placement, not the
/// name-shaped instance verbs, and the bound fact is where
/// tf-managed instances live, not where a launcher could place a
/// VM.
fn instance_id_project_zone(value: &str) -> Option<(&str, &str)> {
    let after_projects = value.strip_prefix("projects/")?;
    let (project, rest) = after_projects.split_once("/zones/")?;
    let (zone, name) = rest.split_once("/instances/")?;
    (!project.is_empty() && !zone.is_empty() && !name.is_empty()).then_some((project, zone))
}

/// The id leg's scope bindings (a past review's HIGH): the substring
/// rule the caller already applied proves the id sits in the run's
/// NAMESPACE, never in its PROJECT — and GCE names are
/// project-scoped (instance names additionally zone-scoped, SA
/// account ids per-project), so the shapes parsed exactly must
/// name the trusted project, and the instance id the trusted zone,
/// or the refresh would follow the id at a foreign project's or
/// zone's same-named resource. `None` when the id is acceptable.
fn id_scope_refusal(address: &str, id: &str, scope: &TrustedScope) -> Option<String> {
    let named_project = service_account_fqdn(id)
        .map(|(project, _)| project)
        .or(instance_id_project_zone(id).map(|(project, _)| project));
    if let Some(project) = named_project
        && project != scope.project
    {
        return Some(format!(
            "the state's {address} carries id={id:?} naming project \
             {project:?}, not this run's project {:?} (its own tfvars') — \
             tofu's refresh follows the id, so this is a crafted entry aimed \
             at another project's same-named resource; refusing to destroy \
             under it",
            scope.project
        ));
    }
    if let Some((_project, zone)) = instance_id_project_zone(id)
        && zone != scope.zone
    {
        return Some(format!(
            "the state's {address} carries id={id:?} naming zone {zone:?}, \
             not this run's zone {:?} (its own tfvars') — GCE instance names \
             are zone-scoped, so an in-namespace name in another zone is a \
             different resource; refusing to destroy under it",
            scope.zone
        ));
    }
    None
}

/// The refusal for a parsed tfstate that the fence rejects: `None`
/// when the state is acceptable. `known_addresses` is the trusted
/// module's `type.name` declarations ([`tf_resource_addresses`]);
/// `None` skips the address leg (the scratch validator always
/// supplies it). `trusted_scope` is the run's OWN project/zone
/// (the tfvars', read by [`validate_scratch`]); `None` skips the
/// project/zone bindings (the scratch validator always supplies
/// it).
///
/// The fence's four legs, in order: type allowlist, address
/// allowlist, per-instance namespace, per-instance ID. Data sources
/// (`mode: "data"`) are skipped — the state's data entries record
/// reads, not ownership (the [`crate::worker::tfstate_instances`]
/// precedent).
///
/// The namespace leg is per-key: `member` must be
/// `serviceAccount:<prefix>...`, and the other keys must carry the
/// prefix at their start — with one shape exception, the SA's
/// FQDN `name` ([`service_account_fqdn`]: every allowed type
/// but the SA records a bare `name`; the SA's FQDN does not START
/// with the prefix, and refusing it wholesale failed every real
/// teardown at the fence — acp-prove-2, work item #22).
///
/// The ID leg exists because tofu's REFRESH follows the state's
/// `id`, not the name: a crafted entry with an in-namespace name
/// and a foreign id would refresh (and then destroy) the resource
/// the id names. The google provider's ids all embed the resource's
/// name or member — instances are `projects/P/zones/Z/instances/
/// NAME`, service accounts are the
/// `projects/P/serviceAccounts/EMAIL` FQDN, IAM members are
/// `resourceId/role/member` (the SA and member shapes verified
/// against the acp-prove-2 run's real state) — so requiring the id
/// to contain the run's prefix closes that path. The prefix proves
/// NAMESPACE, never PROJECT (a past review's HIGH), so the shapes the
/// fence parses exactly — the SA FQDN, the instance id — must also
/// name the trusted project, and the instance id the trusted zone:
/// GCE names are project-scoped (instance names zone-scoped, SA
/// account ids per-project), so an in-namespace name in a foreign
/// project or zone is a different resource. The SA's FQDN `name`
/// carries the same project binding (a foreign project can hold a
/// same-prefixed account); ids in shapes the fence does not parse
/// keep the substring rule alone (see the module docs' residual).
/// An instance with NO name-bearing attribute is refused
/// outright (every real state of these types records one; an
/// attribute-stripped entry is not trustworthy even with a
/// plausible id).
#[must_use]
pub fn tfstate_refusal(
    value: &serde_json::Value,
    run_id: &str,
    known_addresses: Option<&[String]>,
    trusted_scope: Option<&TrustedScope>,
) -> Option<String> {
    let prefix = resolve::resource_prefix(run_id);
    let resources = value.get("resources")?.as_array()?;
    for resource in resources {
        if resource.get("mode").and_then(|m| m.as_str()) == Some("data") {
            continue;
        }
        let Some(rtype) = resource.get("type").and_then(|t| t.as_str()) else {
            continue;
        };
        let rname = resource.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        let address = format!("{rtype}.{rname}");
        if !STATE_RESOURCE_TYPES.contains(&rtype) {
            return Some(format!(
                "the state declares resource type {rtype:?} (address {address}) which the \
                 trusted tf module does not — only {} are allowed",
                STATE_RESOURCE_TYPES.join(", ")
            ));
        }
        if let Some(known) = known_addresses
            && !known.contains(&address)
        {
            return Some(format!(
                "the state declares address {address} which the trusted tf module does not \
                 (it must be one of this pipeline's checkout's declarations)"
            ));
        }
        let Some(instances) = resource.get("instances").and_then(|i| i.as_array()) else {
            continue;
        };
        for instance in instances {
            let Some(attrs) = instance.get("attributes") else {
                return Some(format!(
                    "the state's {address} carries an instance with NO attributes object — \
                     every real state records one; refusing"
                ));
            };
            let mut named = false;
            for key in NAME_KEYS {
                let Some(value) = attrs.get(*key).and_then(|v| v.as_str()) else {
                    continue;
                };
                named = true;
                let ok = if *key == "member" {
                    value.starts_with(&format!("serviceAccount:{prefix}"))
                } else if *key == "name" {
                    // `name` is bare for every allowed type but the
                    // SA, whose provider-recorded name is the
                    // projects/<project>/serviceAccounts/<email>
                    // FQDN — accept that one shape with the email
                    // carrying the prefix (acp-prove-2: the FQDN
                    // does not START with the prefix, and the fence
                    // refused the REAL state before the same
                    // entry's prefixed account_id/email were ever
                    // checked).
                    value.starts_with(&prefix)
                        || service_account_fqdn(value)
                            .is_some_and(|(_project, email)| email.starts_with(&prefix))
                } else {
                    value.starts_with(&prefix)
                };
                if !ok {
                    return Some(format!(
                        "the state's {address} carries {key}={value:?} outside this run's \
                         namespace {prefix:?} — a state aimed at another run's (or any \
                         out-of-namespace) resource; refusing to destroy under it"
                    ));
                }
                // The project binding on the one NAME shape that
                // names a project (the SA's FQDN): SA account ids
                // are per-project, so a foreign project can hold a
                // same-prefixed account, and the in-namespace
                // email above does not prove the entry points at
                // this run's project.
                if *key == "name"
                    && let Some(scope) = trusted_scope
                    && let Some((project, _email)) = service_account_fqdn(value)
                    && project != scope.project
                {
                    return Some(format!(
                        "the state's {address} carries name={value:?} naming project \
                         {project:?}, not this run's project {:?} (its own tfvars') — a \
                         same-named account in another project is a different resource; \
                         refusing to destroy under it",
                        scope.project
                    ));
                }
            }
            if !named {
                return Some(format!(
                    "the state's {address} carries an instance with NO name-bearing \
                     attribute ({}) — every real state of these resource types records \
                     one; an attribute-stripped entry is not trustworthy even with a \
                     plausible id",
                    NAME_KEYS.join("/")
                ));
            }
            if let Some(id) = attrs.get("id").and_then(|v| v.as_str()) {
                if !id.contains(&prefix) {
                    return Some(format!(
                        "the state's {address} carries id={id:?} which names no resource \
                         inside this run's namespace {prefix:?} — tofu's refresh follows the \
                         id, so this is a crafted entry aimed at a foreign resource; refusing \
                         to destroy under it"
                    ));
                }
                if let Some(scope) = trusted_scope
                    && let Some(refusal) = id_scope_refusal(&address, id, scope)
                {
                    return Some(refusal);
                }
            }
        }
    }
    None
}

/// Parse the `resource "TYPE" "NAME" {` declarations of a tf module
/// directory into `TYPE.NAME` addresses (the scratch validation's
/// trusted reference — the checkout IS this pipeline's commit).
/// Only `*.tf` files are read; subdirectories other than
/// `.terraform` are refused (the [`crate::run::copy_tf_module`]
/// shape: the module is flat).
///
/// # Errors
///
/// An [`ArtifactError`] for I/O failures or an unexpected layout.
pub fn tf_resource_addresses(tf_dir: &Path) -> Result<Vec<String>, ArtifactError> {
    let entries = std::fs::read_dir(tf_dir)
        .map_err(|e| ArtifactError::new("tf module", format!("{}: {e}", tf_dir.display())))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| ArtifactError::new("tf module", format!("{}: {e}", tf_dir.display())))?;
        let meta = entry.metadata().map_err(|e| {
            ArtifactError::new("tf module", format!("{}: {e}", entry.path().display()))
        })?;
        if meta.is_dir() {
            // `.terraform` is the provider cache (excluded
            // everywhere); any other subdirectory is an unknown
            // layout — refuse rather than half-validate
            // (copy_tf_module's rule).
            if entry.file_name().to_string_lossy() != ".terraform" {
                return Err(ArtifactError::new(
                    "tf module",
                    format!(
                        "unexpected subdirectory {} in {} (only .terraform is skipped)",
                        entry.path().display(),
                        tf_dir.display()
                    ),
                ));
            }
            continue;
        }
        if !meta.is_file() || !entry.file_name().to_string_lossy().ends_with(".tf") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).map_err(|e| {
            ArtifactError::new("tf module", format!("{}: {e}", entry.path().display()))
        })?;
        for line in text.lines() {
            if let Some(address) = parse_resource_line(line) {
                out.push(address);
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Parse one tf source line's `resource "TYPE" "NAME" {` into
/// `TYPE.NAME`, when it is one. Pure; tolerant of leading
/// whitespace and of the `{` sitting on the following line (the
/// remainder after the name's closing quote must simply carry no
/// further quote). A line inside a heredoc or comment that merely
/// resembles the shape is a theoretical mis-parse this pin accepts
/// (the module has none, and a spurious extra address only WIDENS
/// the address leg — the type and namespace legs still bind).
#[must_use]
pub fn parse_resource_line(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix("resource")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    // Exactly the four quotes of `"TYPE" "NAME"` (a fifth means
    // this line carries more quoted segments than a declaration).
    if rest.matches('"').count() != 4 {
        return None;
    }
    let mut quotes = rest.split('"');
    let _before = quotes.next()?; // empty: rest starts with the opening quote
    let rtype = quotes.next()?;
    let _between = quotes.next()?;
    let rname = quotes.next()?;
    let _after = quotes.next()?;
    if rtype.is_empty() || rname.is_empty() {
        return None;
    }
    Some(format!("{rtype}.{rname}"))
}

// --- scratch validation (the provision channel's tripwire) ---

/// Validate a restored run scratch (`.lrd-runs/<run-id>/`) before
/// teardown's `tofu init`/`destroy` touches it:
///
/// - the FIXED files (tfstate, tfvars, lock, generation, provider
///   lock, the optional destroyed marker) pass their kind checks —
///   including the tfstate namespace fence against the run id, the
///   module's declared addresses, and the run's OWN project/zone
///   (read from the tfvars first: the state on trial never
///   supplies the scope it is bound to);
/// - the tf module files (enumerated from the CHECKOUT's `tf_dir`
///   with `copy_tf_module`'s rules) must be present with IDENTICAL
///   bytes — one pipeline, one commit, so any difference is
///   tampering (this is what kills a planted hostile `.tf` before
///   tofu could interpret it);
/// - NOTHING else may exist in the scratch (an unexpected path is
///   refused, named).
///
/// The tfvars is REQUIRED (matching teardown's own
/// nothing-to-destroy gate: no tfvars means provisioning never
/// started and the caller exits before validating); the tfstate
/// and lock bodies are OPTIONAL (a run that died between the
/// tfvars write and the apply's first state write leaves a
/// legitimate tfstate-less scratch, and `tofu destroy` on it is
/// the designed no-op).
///
/// FAIL-CLOSED by design: a refusal here must stop the destroy (a
/// tampered scratch is exactly the confused-deputy input), with
/// the manual recovery named by the caller — the environment leak
/// is the accepted cost over destroying under attacker-shaped
/// state.
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending file and failure.
pub fn validate_scratch(scratch: &Path, run_id: &str, tf_dir: &Path) -> Result<(), ArtifactError> {
    // The run id becomes part of the expected file names; re-check
    // it (defense in depth — every caller validated it).
    if !resolve::is_valid_run_id(run_id) {
        return Err(ArtifactError::new(
            "validate scratch",
            format!("invalid run id {run_id:?}"),
        ));
    }
    let addresses = tf_resource_addresses(tf_dir)?;
    let module_files = module_file_names(tf_dir)?;
    let mut specs: Vec<FileSpec> = vec![
        FileSpec::optional(
            crate::run::TFSTATE_NAME,
            MAX_TFSTATE_BYTES,
            FileKind::TfState,
        ),
        FileSpec::required(
            crate::run::run_tfvars_filename(run_id),
            MAX_TFVARS_BYTES,
            FileKind::Tfvars,
        ),
        FileSpec::optional(
            crate::run::RUN_LOCK_NAME,
            MAX_LOCK_BYTES,
            FileKind::LockBody,
        ),
        FileSpec::optional(
            crate::run::GENERATION_NAME,
            MAX_LOCK_BYTES,
            FileKind::GenerationBody,
        ),
        FileSpec::optional(
            ".terraform.lock.hcl",
            MAX_PROVIDER_LOCK_BYTES,
            FileKind::Text,
        ),
        FileSpec::optional(
            crate::worker::DESTROYED_MARKER,
            MAX_DESTROYED_BYTES,
            FileKind::Text,
        ),
    ];
    for name in &module_files {
        specs.push(FileSpec::required(
            name.clone(),
            MAX_MODULE_FILE_BYTES,
            FileKind::Text,
        ));
    }
    let files = walk_files(scratch)?;
    validate_listing(&files, &specs)?;
    // The tfstate fence's trusted scope is the run's OWN
    // project/zone, read from the scratch's tfvars — the REQUIRED
    // file whose kind check below already proves the pair — BEFORE
    // the per-file loop, because the fence binds every parsed
    // identity to it and the state (the thing on trial) never
    // supplies its own scope. A tfvars without the pair was
    // already a refusal by its kind; failing here keeps that
    // outcome fail-closed with the file named.
    let tfvars_name = crate::run::run_tfvars_filename(run_id);
    let tfvars_bytes = std::fs::read(scratch.join(&tfvars_name))
        .map_err(|e| ArtifactError::new("read", format!("{tfvars_name}: {e}")))?;
    let tfvars: serde_json::Value = serde_json::from_slice(&tfvars_bytes)
        .map_err(|e| ArtifactError::new("parse", format!("{tfvars_name}: not valid JSON: {e}")))?;
    let scope = crate::worker::project_zone_from_tfvars(&tfvars)
        .map(|(project, zone)| TrustedScope { project, zone })
        .ok_or_else(|| {
            ArtifactError::new(
                "parse",
                format!("{tfvars_name}: the tfvars carries no project/zone pair"),
            )
        })?;
    for file in &files {
        let spec = specs.iter().find(|s| s.path == file.path).ok_or_else(|| {
            ArtifactError::new(
                "validate scratch",
                "internal: the listing passed an undeclared path",
            )
        })?;
        let bytes = std::fs::read(scratch.join(&file.path))
            .map_err(|e| ArtifactError::new("read", format!("{}: {e}", file.path)))?;
        // The fence's known-addresses and trusted-scope legs are
        // wired through the TfState kind (the generic tree check
        // has no address or tfvars source).
        spec.kind
            .check(&file.path, &bytes, run_id, Some(&addresses), Some(&scope))?;
        // The module files additionally must be byte-identical to
        // the checkout's (the kind check only proved parseability).
        if module_files.contains(&file.path) {
            let checkout = tf_dir.join(&file.path);
            let expected = std::fs::read(&checkout).map_err(|e| {
                ArtifactError::new(
                    "read",
                    format!("{} (the checkout's copy): {e}", checkout.display()),
                )
            })?;
            if bytes != expected {
                return Err(ArtifactError::new(
                    "module drift",
                    format!(
                        "{}: the scratch's copy differs from this checkout's {} — one \
                         pipeline, one commit, so any difference is tampering; refusing",
                        file.path,
                        checkout.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// The tf module's file NAMES (relative), enumerated with
/// `copy_tf_module`'s rules: regular files only, `.terraform/`
/// skipped, `terraform.tfstate*` and `*.tfvars.json` skipped (they
/// are never copied into a scratch).
///
/// # Errors
///
/// An [`ArtifactError`] for I/O failures or an unexpected layout.
fn module_file_names(tf_dir: &Path) -> Result<Vec<String>, ArtifactError> {
    let entries = std::fs::read_dir(tf_dir)
        .map_err(|e| ArtifactError::new("tf module", format!("{}: {e}", tf_dir.display())))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| ArtifactError::new("tf module", format!("{}: {e}", tf_dir.display())))?;
        let meta = entry.metadata().map_err(|e| {
            ArtifactError::new("tf module", format!("{}: {e}", entry.path().display()))
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy().into_owned();
        if meta.is_dir() {
            if name == ".terraform" {
                continue;
            }
            return Err(ArtifactError::new(
                "tf module",
                format!(
                    "unexpected subdirectory {} in {} (only .terraform is skipped)",
                    entry.path().display(),
                    tf_dir.display()
                ),
            ));
        }
        if !meta.is_file() {
            return Err(ArtifactError::new(
                "tf module",
                format!(
                    "unexpected non-regular file {} in {}",
                    entry.path().display(),
                    tf_dir.display()
                ),
            ));
        }
        if name.starts_with("terraform.tfstate") || name.ends_with(".tfvars.json") {
            continue;
        }
        out.push(name);
    }
    out.sort();
    Ok(out)
}

// --- argument parsing ---

/// The `lrd artifact fetch` arguments (all explicit — no ambient CI
/// variables, so the argv is data and the rust-lint end-to-end
/// check can drive the offline legs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactFetchArgs {
    /// The validated run id (scopes every derived path).
    pub run_id: String,
    /// Which phase job is fetching.
    pub consumer: Consumer,
    /// The pipeline whose jobs are searched for `job_name`.
    pub pipeline_id: u64,
    /// The session job's name (default `dispatch`).
    pub job_name: String,
    /// An explicit job id (the operator override; skips discovery).
    pub job_id: Option<u64>,
    /// The GitLab API root (CI's `$CI_API_V4_URL`).
    pub api_root: String,
    /// The project id (CI's `$CI_PROJECT_ID`).
    pub project_id: String,
    /// The quarantine directory to create (must not exist).
    pub quarantine: PathBuf,
}

/// The `lrd artifact validate` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactValidateArgs {
    /// The validated run id.
    pub run_id: String,
    /// Which consumer's spec set to validate against.
    pub consumer: Consumer,
    /// The materialized tree to validate.
    pub root: PathBuf,
}

/// The `lrd artifact validate-scratch` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactScratchArgs {
    /// The validated run id.
    pub run_id: String,
    /// The scratch directory to validate.
    pub scratch: PathBuf,
    /// The CHECKOUT's tf module directory (the byte-comparison
    /// reference).
    pub tf_dir: PathBuf,
}

/// The parsed `lrd artifact` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactCommand {
    /// Fetch session artifact files into a quarantine.
    Fetch(ArtifactFetchArgs),
    /// Validate a materialized quarantine tree.
    Validate(ArtifactValidateArgs),
    /// Validate a restored run scratch.
    ValidateScratch(ArtifactScratchArgs),
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactParseError {
    /// The user asked for help.
    HelpRequested,
    /// An unknown subcommand or flag was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// A flag was given more than once.
    Duplicate(&'static str),
    /// `--consumer` was not one of the two known consumers.
    UnknownConsumer(String),
    /// `--run-id` is missing or invalid.
    InvalidRunId(String),
    /// A numeric flag was not a number.
    InvalidNumber(&'static str, String),
    /// A required flag was absent.
    Missing(&'static str),
    /// A path flag was empty.
    EmptyPath(&'static str),
}

impl std::fmt::Display for ArtifactParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::Duplicate(flag) => write!(f, "{flag} was given more than once"),
            Self::UnknownConsumer(value) => {
                write!(f, "unknown consumer {value:?}: must be teardown or apply")
            }
            Self::InvalidRunId(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "invalid run id {id:?}: must be 1-{} characters of lowercase \
                 letters, digits, or interior hyphens (an RFC1035-style label)",
                resolve::MAX_RUN_ID_LEN
            ),
            Self::InvalidNumber(flag, value) => {
                write!(f, "{flag} requires a number (got {value:?})")
            }
            Self::Missing(flag) => write!(f, "{flag} is required"),
            Self::EmptyPath(flag) => write!(f, "{flag} requires a non-empty path"),
        }
    }
}

/// Parse the argument list following `artifact`.
///
/// # Errors
///
/// [`ArtifactParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_args(args: &[String]) -> Result<ArtifactCommand, ArtifactParseError> {
    let Some(sub) = args.first() else {
        return Err(ArtifactParseError::HelpRequested);
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => Err(ArtifactParseError::HelpRequested),
        "fetch" => parse_fetch_args(&args[1..]).map(ArtifactCommand::Fetch),
        "validate" => parse_validate_args(&args[1..]).map(ArtifactCommand::Validate),
        "validate-scratch" => parse_scratch_args(&args[1..]).map(ArtifactCommand::ValidateScratch),
        other => Err(ArtifactParseError::UnknownArgument(other.to_string())),
    }
}

/// A checked run id for the artifact subcommands (the validated
/// label every derived path is anchored on).
fn checked_run_id(value: &str) -> Result<String, ArtifactParseError> {
    if value.len() > resolve::MAX_RUN_ID_LEN || !resolve::is_valid_run_id(value) {
        return Err(ArtifactParseError::InvalidRunId(value.to_string()));
    }
    Ok(value.to_string())
}

/// Parse `lrd artifact fetch` arguments: single pass over
/// `--run-id`, `--consumer`, `--propose-mr` (apply only), and the
/// fetch-specific flags.
#[allow(
    clippy::too_many_lines,
    reason = "one linear flag loop, the reap parse shape"
)]
fn parse_fetch_args(args: &[String]) -> Result<ArtifactFetchArgs, ArtifactParseError> {
    let mut run_id: Option<String> = None;
    let mut consumer: Option<String> = None;
    let mut propose_mr = false;
    let mut pipeline_id: Option<u64> = None;
    let mut job_name: Option<String> = None;
    let mut job_id: Option<u64> = None;
    let mut api_root: Option<String> = None;
    let mut project_id: Option<String> = None;
    let mut quarantine: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &'static str| {
            it.next()
                .cloned()
                .ok_or(ArtifactParseError::MissingValue(flag))
        };
        match arg.as_str() {
            "-h" | "--help" => return Err(ArtifactParseError::HelpRequested),
            "--run-id" => {
                if run_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--run-id"));
                }
                let v = value("--run-id")?;
                run_id = Some(checked_run_id(&v)?);
            }
            "--consumer" => {
                if consumer.is_some() {
                    return Err(ArtifactParseError::Duplicate("--consumer"));
                }
                let v = value("--consumer")?;
                match v.as_str() {
                    "teardown" | "apply" => consumer = Some(v),
                    other => return Err(ArtifactParseError::UnknownConsumer(other.to_string())),
                }
            }
            "--propose-mr" => propose_mr = true,
            "--pipeline-id" => {
                if pipeline_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--pipeline-id"));
                }
                let v = value("--pipeline-id")?;
                pipeline_id = Some(
                    v.parse()
                        .map_err(|_| ArtifactParseError::InvalidNumber("--pipeline-id", v))?,
                );
            }
            "--job-name" => {
                if job_name.is_some() {
                    return Err(ArtifactParseError::Duplicate("--job-name"));
                }
                job_name = Some(value("--job-name")?);
            }
            "--job-id" => {
                if job_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--job-id"));
                }
                let v = value("--job-id")?;
                job_id = Some(
                    v.parse()
                        .map_err(|_| ArtifactParseError::InvalidNumber("--job-id", v))?,
                );
            }
            "--api-root" => {
                if api_root.is_some() {
                    return Err(ArtifactParseError::Duplicate("--api-root"));
                }
                api_root = Some(value("--api-root")?);
            }
            "--project-id" => {
                if project_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--project-id"));
                }
                project_id = Some(value("--project-id")?);
            }
            "--quarantine" => {
                if quarantine.is_some() {
                    return Err(ArtifactParseError::Duplicate("--quarantine"));
                }
                quarantine = Some(value("--quarantine")?);
            }
            other => return Err(ArtifactParseError::UnknownArgument(other.to_string())),
        }
    }
    let consumer = match (consumer.as_deref(), propose_mr) {
        (Some("teardown"), false) => Consumer::Teardown,
        (Some("teardown"), true) => {
            return Err(ArtifactParseError::UnknownArgument(
                "--propose-mr".to_string(),
            ));
        }
        (Some("apply"), propose) => Consumer::Apply {
            propose_mr: propose,
        },
        _ => return Err(ArtifactParseError::Missing("--consumer")),
    };
    let run_id = run_id.ok_or(ArtifactParseError::Missing("--run-id"))?;
    let quarantine = quarantine.ok_or(ArtifactParseError::Missing("--quarantine"))?;
    if quarantine.is_empty() {
        return Err(ArtifactParseError::EmptyPath("--quarantine"));
    }
    Ok(ArtifactFetchArgs {
        run_id,
        consumer,
        pipeline_id: pipeline_id.ok_or(ArtifactParseError::Missing("--pipeline-id"))?,
        job_name: job_name.unwrap_or_else(|| DEFAULT_SESSION_JOB.to_string()),
        job_id,
        api_root: api_root.ok_or(ArtifactParseError::Missing("--api-root"))?,
        project_id: project_id.ok_or(ArtifactParseError::Missing("--project-id"))?,
        quarantine: PathBuf::from(quarantine),
    })
}

/// Parse `lrd artifact validate` arguments.
fn parse_validate_args(args: &[String]) -> Result<ArtifactValidateArgs, ArtifactParseError> {
    let mut run_id: Option<String> = None;
    let mut consumer: Option<String> = None;
    let mut propose_mr = false;
    let mut root: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &'static str| {
            it.next()
                .cloned()
                .ok_or(ArtifactParseError::MissingValue(flag))
        };
        match arg.as_str() {
            "-h" | "--help" => return Err(ArtifactParseError::HelpRequested),
            "--run-id" => {
                if run_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--run-id"));
                }
                let v = value("--run-id")?;
                run_id = Some(checked_run_id(&v)?);
            }
            "--consumer" => {
                if consumer.is_some() {
                    return Err(ArtifactParseError::Duplicate("--consumer"));
                }
                let v = value("--consumer")?;
                match v.as_str() {
                    "teardown" | "apply" => consumer = Some(v),
                    other => return Err(ArtifactParseError::UnknownConsumer(other.to_string())),
                }
            }
            "--propose-mr" => propose_mr = true,
            "--root" => {
                if root.is_some() {
                    return Err(ArtifactParseError::Duplicate("--root"));
                }
                root = Some(value("--root")?);
            }
            other => return Err(ArtifactParseError::UnknownArgument(other.to_string())),
        }
    }
    let consumer = match (consumer.as_deref(), propose_mr) {
        (Some("teardown"), false) => Consumer::Teardown,
        (Some("teardown"), true) => {
            return Err(ArtifactParseError::UnknownArgument(
                "--propose-mr".to_string(),
            ));
        }
        (Some("apply"), propose) => Consumer::Apply {
            propose_mr: propose,
        },
        _ => return Err(ArtifactParseError::Missing("--consumer")),
    };
    let root = root.ok_or(ArtifactParseError::Missing("--root"))?;
    if root.is_empty() {
        return Err(ArtifactParseError::EmptyPath("--root"));
    }
    Ok(ArtifactValidateArgs {
        run_id: run_id.ok_or(ArtifactParseError::Missing("--run-id"))?,
        consumer,
        root: PathBuf::from(root),
    })
}

/// Parse `lrd artifact validate-scratch` arguments.
fn parse_scratch_args(args: &[String]) -> Result<ArtifactScratchArgs, ArtifactParseError> {
    let mut run_id: Option<String> = None;
    let mut scratch: Option<String> = None;
    let mut tf_dir: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &'static str| {
            it.next()
                .cloned()
                .ok_or(ArtifactParseError::MissingValue(flag))
        };
        match arg.as_str() {
            "-h" | "--help" => return Err(ArtifactParseError::HelpRequested),
            "--run-id" => {
                if run_id.is_some() {
                    return Err(ArtifactParseError::Duplicate("--run-id"));
                }
                let v = value("--run-id")?;
                run_id = Some(checked_run_id(&v)?);
            }
            "--scratch" => {
                if scratch.is_some() {
                    return Err(ArtifactParseError::Duplicate("--scratch"));
                }
                scratch = Some(value("--scratch")?);
            }
            "--tf-dir" => {
                if tf_dir.is_some() {
                    return Err(ArtifactParseError::Duplicate("--tf-dir"));
                }
                tf_dir = Some(value("--tf-dir")?);
            }
            other => return Err(ArtifactParseError::UnknownArgument(other.to_string())),
        }
    }
    let scratch = scratch.ok_or(ArtifactParseError::Missing("--scratch"))?;
    if scratch.is_empty() {
        return Err(ArtifactParseError::EmptyPath("--scratch"));
    }
    let tf_dir = tf_dir.ok_or(ArtifactParseError::Missing("--tf-dir"))?;
    if tf_dir.is_empty() {
        return Err(ArtifactParseError::EmptyPath("--tf-dir"));
    }
    Ok(ArtifactScratchArgs {
        run_id: run_id.ok_or(ArtifactParseError::Missing("--run-id"))?,
        scratch: PathBuf::from(scratch),
        tf_dir: PathBuf::from(tf_dir),
    })
}

// --- the client (real HTTP) ---

/// How the fetch authenticates: a PRIVATE-TOKEN (`GITLAB_COM_TOKEN`
/// — a real api-scoped token; the CI jobs export it from
/// `SAFE_OUTPUTS_TOKEN` ONLY when that is set, the conditional-
/// export pattern) or the calling job's own `CI_JOB_TOKEN` (the
/// JOB-TOKEN header; the documented read set covers the three
/// endpoints used here). The ladder prefers the real token: on
/// protected refs it is always present, and its behavior is not
/// tier-dependent.
///
/// CONTRACT on the caller: `GITLAB_COM_TOKEN` must name a
/// PRIVATE-TOKEN-class credential, never a CI job token — a job
/// token under this name is sent as the wrong header type (a
/// guaranteed 401) and the [`Token::Job`] fallback can never
/// engage, so the caller exports it only when a real token exists.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A `PRIVATE-TOKEN` bearer.
    Private(String),
    /// The calling job's `JOB-TOKEN`.
    Job(String),
}

impl Token {
    fn resolve() -> Result<Self, ArtifactError> {
        if let Ok(token) = std::env::var("GITLAB_COM_TOKEN")
            && !token.trim().is_empty()
        {
            return Ok(Self::Private(token.trim().to_string()));
        }
        if let Ok(token) = std::env::var("CI_JOB_TOKEN")
            && !token.trim().is_empty()
        {
            return Ok(Self::Job(token.trim().to_string()));
        }
        Err(ArtifactError::new(
            "token",
            "no GitLab token: set GITLAB_COM_TOKEN (the CI jobs export it from \
             SAFE_OUTPUTS_TOKEN) or run inside a CI job (CI_JOB_TOKEN)",
        ))
    }

    fn header(&self) -> (&'static str, &str) {
        match self {
            Self::Private(token) => ("PRIVATE-TOKEN", token.as_str()),
            Self::Job(token) => ("JOB-TOKEN", token.as_str()),
        }
    }
}

/// The CI-scoped GitLab client for the artifact endpoints. Unlike
/// [`crate::gitlab::GitLabClient`] (hardcoded to the coordinator's
/// gitlab.com project), this one is parameterized by the CI
/// variables (`$CI_API_V4_URL`, `$CI_PROJECT_ID`) because the
/// consuming jobs live in whatever project dispatches the pipeline.
struct CiGitLab {
    agent: ureq::Agent,
    token: Token,
    api_root: String,
    project_id: String,
}

impl CiGitLab {
    /// Build the client for one API root and project.
    ///
    /// # Errors
    ///
    /// An [`ArtifactError`] when no token resolves.
    fn new(api_root: &str, project_id: &str) -> Result<Self, ArtifactError> {
        // Redirects are POLICY for API reads but PHYSICS for the
        // artifact endpoints: gitlab.com serves them through a CDN
        // redirect (the API docs' own examples carry --location), so
        // a small nonzero budget is required for the fetch leg.
        let agent: ureq::Agent = ureq::config::Config::builder()
            .max_redirects(3)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_mins(2)))
            .build()
            .into();
        Ok(Self {
            agent,
            token: Token::resolve()?,
            api_root: api_root.trim_end_matches('/').to_string(),
            project_id: project_id.to_string(),
        })
    }

    /// One authenticated GET, returning the raw body bytes with the
    /// transport cap applied.
    fn get_bytes(&self, path: &str, cap: u64) -> Result<Vec<u8>, ArtifactError> {
        let url = format!("{}{}", self.api_root, path);
        let (header, token) = self.token.header();
        let mut response = self
            .agent
            .get(&url)
            .header(header, token)
            .call()
            .map_err(|e| self.map_error(path, &e))?;
        response
            .body_mut()
            .with_config()
            .limit(cap + 1)
            .read_to_vec()
            .map_err(|e| {
                ArtifactError::new("fetch", format!("{path}: reading the body failed: {e}"))
            })
    }

    /// One authenticated GET returning parsed JSON (the small
    /// document endpoints: jobs list, tree).
    fn get_json(&self, path: &str) -> Result<serde_json::Value, ArtifactError> {
        let url = format!("{}{}", self.api_root, path);
        let (header, token) = self.token.header();
        let mut response = self
            .agent
            .get(&url)
            .header(header, token)
            .call()
            .map_err(|e| self.map_error(path, &e))?;
        let body = response.body_mut().read_to_string().map_err(|e| {
            ArtifactError::new("fetch", format!("{path}: reading the body failed: {e}"))
        })?;
        serde_json::from_str(&body)
            .map_err(|e| ArtifactError::new("fetch", format!("{path}: not valid JSON: {e}")))
    }

    /// Map a ureq error to a step-named [`ArtifactError`] with the
    /// remedy in the job-token-refusal shape (the token ladder's
    /// failure mode).
    fn map_error(&self, path: &str, e: &ureq::Error) -> ArtifactError {
        if let ureq::Error::StatusCode(code) = e {
            let remedy = match (&self.token, code) {
                (Token::Job(_), 401 | 403) => " — the CI job token was refused (the endpoint \
                     may be outside its read set on this GitLab); set SAFE_OUTPUTS_TOKEN so \
                     the job can export GITLAB_COM_TOKEN (a PRIVATE-TOKEN)"
                    .to_string(),
                _ => String::new(),
            };
            return ArtifactError::http("fetch", *code, format!("{path}: HTTP {code}{remedy}"));
        }
        ArtifactError::new("fetch", format!("{path}: {e}"))
    }
}

/// One job as the pipeline-jobs endpoint reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEntry {
    /// The job id.
    pub id: u64,
    /// The job name.
    pub name: String,
    /// The job status.
    pub status: String,
}

/// Parse a pipeline-jobs document into [`JobEntry`]s (tolerant:
/// entries missing fields are skipped — an empty result is the
/// caller's not-found).
#[must_use]
pub fn parse_job_entries(value: &serde_json::Value) -> Vec<JobEntry> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|j| {
            Some(JobEntry {
                id: j.get("id")?.as_u64()?,
                name: j.get("name")?.as_str()?.to_string(),
                status: j.get("status")?.as_str()?.to_string(),
            })
        })
        .collect()
}

/// The job to fetch from, for a jobs list and a wanted name: the
/// HIGHEST-id entry carrying that name (a retried session job
/// creates a new, higher id whose artifacts are the live ones; the
/// explicit max makes the selection rule data, not the endpoint's
/// ordering). `None` when no entry carries the name.
#[must_use]
pub fn pick_job_id<'a>(jobs: &'a [JobEntry], name: &str) -> Option<&'a JobEntry> {
    jobs.iter().filter(|j| j.name == name).max_by_key(|j| j.id)
}

/// Parse an artifacts/tree document into a listing (files only;
/// the tree also reports directories, which carry no content).
#[must_use]
pub fn parse_tree(value: &serde_json::Value) -> Vec<ListedFile> {
    let Some(array) = value.as_array() else {
        return Vec::new();
    };
    array
        .iter()
        .filter(|e| e.get("type").and_then(|t| t.as_str()) == Some("file"))
        .filter_map(|e| {
            Some(ListedFile {
                path: e.get("path")?.as_str()?.to_string(),
                size: e.get("size").and_then(serde_json::Value::as_u64),
            })
        })
        .collect()
}

/// The per-page size for the paginated listing endpoints (well
/// above the artifact channel's real file counts; pagination
/// handles the rest).
const PER_PAGE: usize = 100;
/// A hard cap on listing pages, shared by the tree preflight and
/// the jobs-list discovery (a bound on the fetch's own requests).
const MAX_TREE_PAGES: usize = 32;

/// Resolve the session job to fetch from: an explicit `--job-id`
/// wins (the operator override); otherwise THIS pipeline's job list
/// is searched for `job_name` and the highest-id match wins (a
/// retried session job creates a new, higher id whose artifacts are
/// the live ones). A concurrent dispatch's jobs are never
/// candidates — the list is this pipeline's. The list is paginated
/// like the tree preflight (offset pages, a repeated-first-entry
/// stop if the endpoint ever ignores the page parameter, and a hard
/// page cap).
///
/// # Errors
///
/// An [`ArtifactError`] on transport failure or when no job carries
/// the name.
fn resolve_session_job(
    client: &CiGitLab,
    args: &ArtifactFetchArgs,
) -> Result<JobEntry, ArtifactError> {
    if let Some(id) = args.job_id {
        return Ok(JobEntry {
            id,
            name: args.job_name.clone(),
            status: String::new(),
        });
    }
    let mut entries: Vec<JobEntry> = Vec::new();
    let mut first_id_previous_page: Option<u64> = None;
    let mut page = 1usize;
    loop {
        let path = format!(
            "/projects/{}/pipelines/{}/jobs?per_page={PER_PAGE}&page={page}",
            client.project_id, args.pipeline_id
        );
        let parsed = parse_job_entries(&client.get_json(&path)?);
        let count = parsed.len();
        let first_id = parsed.first().map(|j| j.id);
        if page > 1 && first_id.is_some() && first_id == first_id_previous_page {
            eprintln!(
                "lrd artifact: the jobs endpoint ignored page pagination — \
                 stopping after page 1's listing"
            );
            break;
        }
        first_id_previous_page = first_id;
        entries.extend(parsed);
        if count < PER_PAGE || page >= MAX_TREE_PAGES {
            break;
        }
        page += 1;
    }
    pick_job_id(&entries, &args.job_name)
        .cloned()
        .ok_or_else(|| {
            ArtifactError::new(
                "job lookup",
                format!(
                    "no job named {:?} in pipeline {} — did the session phase run?",
                    args.job_name, args.pipeline_id
                ),
            )
        })
}

/// The tree preflight: the archive's full inventory against the
/// DECLARED ceiling (any planted path refuses, named). A 404 on the
/// first page is the no-artifacts shape (a skipped or killed
/// session): an EMPTY listing, which the consumed-spec presence
/// rules then interpret (teardown's optional files absent = the
/// fail-closed note default; apply's required report missing = the
/// loud refusal). Pagination is offset-style (`page=`); if the
/// endpoint ever ignores it, the repeated-first-entry check stops
/// the loop instead of fetching the same page forever.
///
/// # Errors
///
/// An [`ArtifactError`] on transport failure or a listing that
/// violates the declared ceiling.
fn preflight_tree(client: &CiGitLab, job: &JobEntry, run_id: &str) -> Result<(), ArtifactError> {
    let mut tree: Vec<ListedFile> = Vec::new();
    let mut first_path_previous_page: Option<String> = None;
    let mut page = 1usize;
    loop {
        let path = format!(
            "/projects/{}/jobs/{}/artifacts/tree?recursive=true&per_page={PER_PAGE}&page={page}",
            client.project_id, job.id
        );
        match client.get_json(&path) {
            Ok(value) => {
                let entries = parse_tree(&value);
                let count = entries.len();
                let first_path = entries.first().map(|e| e.path.clone());
                if page > 1 && first_path.is_some() && first_path == first_path_previous_page {
                    eprintln!(
                        "lrd artifact: the tree endpoint ignored page pagination — \
                         stopping after page 1's listing"
                    );
                    break;
                }
                first_path_previous_page = first_path;
                tree.extend(entries);
                if count < PER_PAGE || page >= MAX_TREE_PAGES {
                    break;
                }
                page += 1;
            }
            Err(e) if page == 1 && e.http_status == Some(404) => {
                eprintln!(
                    "lrd artifact: job {} carries no artifacts (skipped or killed before \
                     upload) — treating the tree as empty",
                    job.id
                );
                break;
            }
            Err(e) => return Err(e),
        }
    }
    validate_listing(&tree, &session_declared(run_id)).map_err(|e| {
        ArtifactError::new(
            "preflight",
            format!(
                "the session artifact of job {} is not what the trusted pipeline declares: {e}",
                job.id
            ),
        )
    })?;
    if tree.is_empty() {
        eprintln!(
            "lrd artifact: job {}'s artifact is empty — proceeding (the consumer's \
             required-file rules decide what that means)",
            job.id
        );
    }
    Ok(())
}

/// Run `lrd artifact fetch`: resolve the session job, preflight the
/// archive's tree against the declared ceiling, fetch the consumed
/// paths by name into a fresh quarantine, and validate what landed.
/// Every refusal is fail-closed and loud; the CALLER decides
/// policy for a failure (teardown proceeds to destroy with the
/// note-decision defaults; apply refuses to publish).
///
/// # Errors
///
/// An [`ArtifactError`] for every refusal and transport failure.
pub fn run_fetch(args: &ArtifactFetchArgs) -> Result<(), ArtifactError> {
    let client = CiGitLab::new(&args.api_root, &args.project_id)?;
    let run_id = &args.run_id;
    let job = resolve_session_job(&client, args)?;
    preflight_tree(&client, &job, run_id)?;

    // Fetch each consumed path BY NAME into the quarantine. The
    // paths are constructed from the validated run id and fixed
    // strings, so a hostile archive cannot steer the request.
    let specs = args.consumer.consumed_specs(run_id);
    let quarantine = &args.quarantine;
    std::fs::DirBuilder::new()
        .recursive(false)
        .mode(0o700)
        .create(quarantine)
        .map_err(|e| {
            ArtifactError::new(
                "quarantine",
                format!(
                    "cannot create {} (it must not already exist): {e}",
                    quarantine.display()
                ),
            )
        })?;
    let mut fetched: Vec<String> = Vec::new();
    for spec in &specs {
        let path = format!(
            "/projects/{}/jobs/{}/artifacts/{}",
            client.project_id, job.id, spec.path
        );
        match client.get_bytes(&path, spec.max_bytes) {
            Ok(bytes) => {
                if bytes.len() as u64 > spec.max_bytes {
                    return Err(ArtifactError::new(
                        "size",
                        format!(
                            "{}: the fetched body exceeds the {} bound",
                            spec.path, spec.max_bytes
                        ),
                    ));
                }
                write_quarantine_file(quarantine, &spec.path, &bytes)?;
                fetched.push(spec.path.clone());
            }
            Err(e) if e.http_status == Some(404) && !spec.required => {
                eprintln!("lrd artifact: {} absent (optional) — skipped", spec.path);
            }
            Err(e) => {
                return Err(ArtifactError::new(
                    "fetch",
                    format!(
                        "{}: required by this consumer but the fetch failed: {}",
                        spec.path, e
                    ),
                ));
            }
        }
    }

    // Validate what landed (parse checks; the same layer the
    // offline `validate` subcommand runs).
    validate_tree(quarantine, &specs, run_id)?;
    println!(
        "lrd artifact: fetched {} file(s) from job {} (pipeline {}) into {} (validated)",
        fetched.len(),
        job.id,
        args.pipeline_id,
        quarantine.display()
    );
    for path in &fetched {
        println!("lrd artifact:   {path}");
    }
    Ok(())
}

/// Write one fetched file into the quarantine: the path is
/// re-validated (belt and braces), parent directories are created
/// inside the quarantine root, and the file is written 0600 via a
/// create-new open (nothing may pre-exist).
fn write_quarantine_file(quarantine: &Path, path: &str, bytes: &[u8]) -> Result<(), ArtifactError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    validate_artifact_path(path)?;
    let destination = quarantine.join(path);
    if let Some(parent) = destination.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| ArtifactError::new("quarantine", format!("{}: {e}", parent.display())))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&destination)
        .map_err(|e| ArtifactError::new("quarantine", format!("{}: {e}", destination.display())))?;
    file.write_all(bytes)
        .map_err(|e| ArtifactError::new("quarantine", format!("{}: {e}", destination.display())))?;
    Ok(())
}

/// Run `lrd artifact validate`: the offline validation of a
/// materialized quarantine tree (the rust-lint end-to-end path, and
/// the re-check [`run_fetch`] performs after downloading).
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending file and failure.
pub fn run_validate(args: &ArtifactValidateArgs) -> Result<(), ArtifactError> {
    let specs = args.consumer.consumed_specs(&args.run_id);
    validate_tree(&args.root, &specs, &args.run_id)?;
    println!(
        "lrd artifact: {} validates for consumer {} (run {})",
        args.root.display(),
        args.consumer.label(),
        args.run_id
    );
    Ok(())
}

/// Run `lrd artifact validate-scratch`: the provision-channel
/// tripwire teardown runs before `tofu init`/`destroy`.
///
/// # Errors
///
/// An [`ArtifactError`] naming the offending file and failure —
/// the caller must refuse to destroy when this fires.
pub fn run_validate_scratch(args: &ArtifactScratchArgs) -> Result<(), ArtifactError> {
    validate_scratch(&args.scratch, &args.run_id, &args.tf_dir)?;
    println!(
        "lrd artifact: scratch {} validates for run {} (module byte-identical to {})",
        args.scratch.display(),
        args.run_id,
        args.tf_dir.display()
    );
    Ok(())
}
