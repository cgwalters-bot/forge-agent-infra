//! The `resolve` subcommand: export a Nickel environment spec to JSON
//! and compile it into an `OpenTofu` variables file.
//!
//! The Nickel interpreter is VENDORED as a library (`nickel-lang-core`
//! 0.19, the exact core Nickel CLI 1.18.0 ships, pinned by
//! Cargo.lock): specs are evaluated in-process via the same
//! `eval_full_for_export` + JSON serialization path the CLI's `nickel
//! export` uses, which closes the unpinned-interpreter residual (no
//! ambient `nickel` binary whose version can drift) and lets the
//! tests evaluate real `.ncl` fixtures everywhere. RESIDUAL: the
//! library still resolves `import` against ambient files — fine for
//! operator-authored specs, needs confinement before
//! homegit-supplied ones.
//!
//! Parsing and validation are pure functions over the exported JSON;
//! the vendored evaluation and the output write are the only effects.
//!
//! Validation authority: the contracts inside the `.ncl` spec are
//! ADVISORY only — they exist for authoring-time ergonomics and the
//! spec author can delete them. `validate()` below is the ENFORCEMENT
//! point at the trust boundary and must independently re-check every
//! rule; never "deduplicate" by trusting the spec's self-asserted
//! contracts.

use std::process::ExitCode;

use nickel_lang_core::{
    error::{Error as NickelError, report::report_as_str},
    eval::cache::CacheImpl,
    program::{Program, ProgramBuilder},
    serialize::{self, ExportFormat},
};

/// How much of `nickel`'s stderr to surface on failure before
/// truncating; enough to diagnose, not enough to flood the terminal.
const STDERR_LIMIT: usize = 4 * 1024;

/// Required `schema_version` of the spec format this version of `lrd`
/// understands.
const SCHEMA_VERSION: i64 = 0;

/// Maximum length of a run id. GCP service-account IDs must be 6-30
/// characters, and the tf naming derives a service-account ID from the
/// resource prefix for EVERY SA it creates. The complete set of
/// prefix-derived SA templates (`${var.prefix}` is `lrd-<run id>-`;
/// see infra/ssh-poc):
///
/// - staging reader (`google_service_account.lrd_staging_reader`,
///   main.tf): `lrd-<run id>-sr` — 7 chars beyond the run id
/// - vm-launcher (`google_service_account.vm_launcher`, main.tf):
///   `lrd-<run id>-vl` — 7 chars beyond the run id (ties `-sr`; no
///   change to the bound)
/// - appliance (`google_service_account.appliance`, appliance.tf):
///   `lrd-<run id>-appliance` — 14 chars beyond the run id
///
/// The binding constraint is the LONGEST suffix (`-appliance`): the
/// 30-char SA-ID cap gives `4 + run_id_len + 10 <= 30`, so
/// `run_id_len <= 16`. `sa_id_length_bound_is_consistent` below
/// encodes the templates as data so a future tf rename fails CI here
/// instead of failing at `tofu apply` time.
///
/// The floor is load-bearing too: GCP requires SA IDs of at least 6
/// characters, and `lrd-` + `sr` at the minimum-length prefix is
/// exactly 6, so this naming scheme cannot be shortened any further.
pub const MAX_RUN_ID_LEN: usize = 16;

/// Valid egress modes, in display order for error messages. Public so
/// composing commands (`lrd run`) validate interactive answers
/// against the same closed set the resolver enforces.
pub const EGRESS_MODES: [&str; 4] = ["mirrored", "get-proxy", "open", "unrestricted"];
/// The `resource_prefix` must start with this so every generated
/// resource is recognizable as ours (and GC-able by prefix).
const RESOURCE_PREFIX_REQUIRED: &str = "lrd-";
/// The only `gcp.project` the current backend accepts; mirrors the
/// validation in `infra/ssh-poc/variables.tf`.
const REQUIRED_PROJECT: &str = "REPLACE_ME_PROJECT";
/// The only `instances.*.image.project` the current backend accepts
/// (dev and target-1); the RHEL image data sources are hardcoded to it.
const REQUIRED_IMAGE_PROJECT: &str = "rhel-cloud";
/// The only egress mode the current tfvars projection implements.
const SUPPORTED_EGRESS_MODE: &str = "get-proxy";

/// Parsed arguments for the `resolve` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveArgs {
    /// Path to the Nickel spec file.
    pub spec: String,
    /// Trusted run id the environment is named by; must be derived
    /// from caller identity (CI variables or the operator session),
    /// never picked by the spec.
    pub run_id: String,
    /// Output path for the tfvars JSON; defaults to `<name>.tfvars.json`.
    pub output: Option<String>,
}

/// Why the run id is required and where it comes from; shown when
/// `--run-id` is missing so users learn the derivation rule rather
/// than just the flag name. Public so `lrd run` reuses the exact
/// rule for its interactive prompt fallback.
pub const RUN_ID_DERIVATION: &str = "--run-id is required: the run id is minted from \
     TRUSTED caller identity and the spec must not pick it (for CI runs, derive \
     it from the MR iid and pipeline id, e.g. mr123-p456; interactively, use \
     the operator session identity)";

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// No spec file was given.
    MissingSpec,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// `--output` was given more than once.
    DuplicateOutput,
    /// `--run-id` was not given.
    MissingRunId,
    /// `--run-id` was given more than once.
    DuplicateRunId,
    /// `--run-id` is not a safe name component.
    InvalidRunId(String),
    /// `--run-id` is longer than [`MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
}

/// Parse the argument list following `resolve`.
///
/// # Errors
///
/// [`ResolveParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_args(args: &[String]) -> Result<ResolveArgs, ResolveParseError> {
    let mut spec: Option<String> = None;
    let mut output: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(ResolveParseError::HelpRequested),
            "--run-id" => {
                let Some(v) = it.next() else {
                    return Err(ResolveParseError::MissingValue("--run-id"));
                };
                if run_id.is_some() {
                    return Err(ResolveParseError::DuplicateRunId);
                }
                if v.len() > MAX_RUN_ID_LEN {
                    return Err(ResolveParseError::RunIdTooLong(v.clone()));
                }
                if !is_valid_run_id(v) {
                    return Err(ResolveParseError::InvalidRunId(v.clone()));
                }
                run_id = Some(v.clone());
            }
            "--output" | "-o" => {
                let Some(v) = it.next() else {
                    return Err(ResolveParseError::MissingValue("--output"));
                };
                if output.is_some() {
                    return Err(ResolveParseError::DuplicateOutput);
                }
                if v.starts_with('-') {
                    return Err(ResolveParseError::UnknownArgument(v.clone()));
                }
                output = Some(v.clone());
            }
            other => {
                if other.starts_with('-') || spec.is_some() {
                    return Err(ResolveParseError::UnknownArgument(other.to_string()));
                }
                spec = Some(other.to_string());
            }
        }
    }
    let spec = spec.ok_or(ResolveParseError::MissingSpec)?;
    let run_id = run_id.ok_or(ResolveParseError::MissingRunId)?;
    Ok(ResolveArgs {
        spec,
        run_id,
        output,
    })
}

/// The resource-name prefix every GCP resource of a run carries:
/// `lrd-<run id>-`, computed from the trusted run id ([`validate`]
/// rejects any spec-declared prefix; identity comes from the caller,
/// never the spec). The single derivation point shared by the
/// tfvars projection (`var.prefix`) and the reaper's sweep prefix;
/// `run_id` must already be validated.
#[must_use]
pub fn resource_prefix(run_id: &str) -> String {
    format!("{RESOURCE_PREFIX_REQUIRED}{run_id}-")
}

/// Whether `run_id` is safe to embed in resource names: an
/// RFC1035-style label (lowercase alphanumerics and interior
/// hyphens, 1-[`MAX_RUN_ID_LEN`] chars, no leading/trailing hyphen).
/// Non-ASCII never passes (the character allowlist is ASCII and the
/// byte-length bound rejects long multibyte strings).
#[must_use]
pub fn is_valid_run_id(run_id: &str) -> bool {
    let bytes = run_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RUN_ID_LEN {
        return false;
    }
    let ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    ok(bytes[0]) && ok(bytes[bytes.len() - 1]) && bytes.iter().all(|&c| ok(c) || c == b'-')
}

/// The forges an `outputs.targets` entry may name — the engine's
/// publisher set. Public so composing commands and tests share the
/// closed set.
pub const OUTPUT_FORGES: [&str; 2] = ["gitlab", "github"];

/// The owner's default output constraints (docs/architecture.md,
/// "The output-targets contract"): the default is deliberately tiny —
/// at most 1 issue comment, or at most 1 new merge request. Applied
/// per target entry when the spec omits the constraint fields.
pub const DEFAULT_MAX_COMMENTS: u64 = 1;
/// See [`DEFAULT_MAX_COMMENTS`].
pub const DEFAULT_MAX_MERGE_REQUESTS: u64 = 1;

/// One validated `outputs.targets` entry: WHERE a run's output may
/// land (forge + repository) and HOW MUCH of each write type it may
/// carry there. The repo must sit inside the checked-in bounds'
/// ceiling (the fail-closed cross-check,
/// [`validate_output_targets`]); the constraints only narrow within
/// it — a value above the bounds' per-type maximum is a widening
/// attempt and a validation error, never a silent clamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputTarget {
    /// The forge: one of [`OUTPUT_FORGES`].
    pub forge: String,
    /// The full repository path (e.g.
    /// `REPLACE_ME_GROUP/users/example-user/tracker`).
    pub repo: String,
    /// At most this many `add_comment` proposals on this target.
    /// Zero is legitimate narrowing: no output of that type.
    pub max_comments: u64,
    /// At most this many `create_pull_request` proposals against this
    /// target. Zero is legitimate narrowing.
    pub max_merge_requests: u64,
}

/// A spec that passed validation: exactly the fields the infra
/// modules consume, with the right types already checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent capability switches (forge token, vm-launch, no-staging-reader, seat sudo) — an enum would misstate that they combine freely"
)]
pub struct ValidatedSpec {
    /// Environment name.
    pub name: String,
    /// GCP project.
    pub project: String,
    /// The trusted run id this spec was validated under: the identity
    /// the resource prefix is computed from, and the seed of the
    /// per-run network allocation (see [`network_allocation`]).
    pub run_id: String,
    /// Resource name prefix, COMPUTED as `lrd-<run id>-` from the
    /// trusted run id; never specifiable in the spec.
    pub resource_prefix: String,
    /// GCP region.
    pub region: String,
    /// GCP zone.
    pub zone: String,
    /// Egress mode.
    pub egress_mode: String,
    /// The spec's `egress.allowlist`: ADDITIONAL squid dstdomain
    /// entries merged at generation with the appliance's compiled
    /// floor ([`crate::bootstrap::appliance::ALLOWED_SITES`]).
    ///
    /// Trust: spec-authoritative content on the `AGENT_SPEC` precedent
    /// — the entries ride a repo-reviewed `.ncl` (a pipeline variable
    /// may only SELECT among checked-in spec files, never supply
    /// entry text), so what an environment admits beyond the floor
    /// is caller-reviewed, maintainer-gated content. The compiled
    /// floor always renders (additions are strictly additive — a
    /// spec cannot narrow or replace maintainer-reviewed entries),
    /// and the MERGED set passes the order-independent subdomain
    /// invariant at BOTH boundaries: here, at the spec boundary, and
    /// again in the appliance bootstrap before squid.conf is written.
    /// Empty (default): the floor alone, byte-identical to the
    /// pre-projection configs.
    pub egress_allowlist: Vec<String>,
    /// Machine type for the dev instance.
    pub dev_machine_type: String,
    /// Image family for the dev instance.
    pub dev_image_family: String,
    /// Machine type for the `target-1` test subject.
    pub target_machine_type: String,
    /// Image family for the `target-1` test subject.
    pub target_image_family: String,
    /// Boot disk size (GB) for the `target-1` test subject.
    pub target_disk_gb: i64,
    /// Whether the appliance opts in to the optional forge read
    /// token (fetch + IAM grant + bootstrap flag all key off it).
    /// Default false: an optional secret must never be able to break
    /// the bootstrap.
    pub forge_token_enabled: bool,
    /// Whether the dev VM's single attached identity is the per-run
    /// vm-launcher instead of the staging reader (work item #7,
    /// option A phase 1: agent-driven test VM launch). The launcher
    /// also carries the staging/cache reader grants (GCE allows
    /// exactly ONE attached SA per instance) and is fenced by a
    /// custom role whose instance/disk verbs sit behind a
    /// name-prefix IAM condition, with `compute.subnetworks.use`
    /// bound only to the run's subnet. Default false: the dev VM
    /// holds only the staging reader and can cause no cloud spend.
    pub vm_launch: bool,
    /// Issue #19's narrow bridge: create the dev VM with NO attached
    /// identity — nothing to pull (the bridge stages nothing and
    /// installs no build-env), and the metadata server must serve no
    /// credentials at all. A narrow dispatch runs credential-free
    /// inside the fence; a leaked staging-reader token on that VM
    /// would be an exfil path for the private images already in the
    /// shared registry, so the narrow shape holds no identity to
    /// leak. Default false: byte-identical to before.
    pub no_staging_reader: bool,
    /// The seat user (work item #16, seat slice 1): the UNPRIVILEGED
    /// account the dispatched agent session runs as — the bootstrap
    /// creates it (kvm group for nested virt, subuid/subgid ranges
    /// for rootless podman, `~/src` workspace it owns, its own
    /// opencode config) and the CI session drops to it via
    /// `runuser -l`. CONSUMED, not advisory: spec → tfvars →
    /// instance metadata → the bootstrap's `useradd`. Default
    /// "agent"; "root" is rejected — the seat being unprivileged is
    /// the slice's whole point, and the operator's root SSH path
    /// (`LRD_SSH_USER`) is per-invocation caller material, never a
    /// spec field.
    pub agent_user: String,
    /// Whether the seat user gets passwordless sudo (work item #16):
    /// the spec-declared, trust-model-recorded exception to the
    /// unprivileged-by-default seat. CONSUMED: spec → tfvars →
    /// instance metadata → the bootstrap's sudoers drop-in (plus a
    /// `visudo -c` gate). Default false — with it off the seat has
    /// no in-VM privilege path at all.
    pub agent_sudo: bool,
    /// The dev VM's SSH PUBLIC key (OpenSSH authorized format),
    /// provisioned into its `ssh-keys` instance metadata. NOT a
    /// specifiable spec field — the closed-world check rejects it in
    /// a spec — because it is per-invocation caller material, like
    /// the run id: the environment OWNER (CI job or operator) mints
    /// a keypair per run and the private half never leaves their
    /// machine. `lrd run` injects it from `LRD_SSH_PUBLIC_KEY` after
    /// validation; `None` keeps OS Login on the dev VM (the legacy
    /// gcloud SSH path).
    pub dev_ssh_public_key: Option<String>,
    /// The login user the dev VM's metadata key is provisioned for
    /// (the `user:` prefix of the `ssh-keys` metadata entry).
    /// Injection field like `dev_ssh_public_key`; defaults to
    /// `root` — the design's stance is that the environment, not any
    /// in-VM account, is the principal, so root is not a privilege
    /// escalation.
    pub dev_ssh_user: String,
    /// EXTRA dev VM SSH public keys beyond the owner's
    /// ([`ValidatedSpec::dev_ssh_public_key`]): the dispatch-time
    /// COORDINATOR key (`AGENT_COORDINATOR_SSH_KEY`), which rides
    /// the same `ssh-keys` metadata path so the coordinator can
    /// `lrd attach` with their own keypair. Injection field like
    /// the owner key — never specifiable in a spec.
    pub dev_extra_ssh_public_keys: Vec<String>,
    /// The spec's `outputs.targets` (the output-targets contract,
    /// docs/architecture.md): the repositories a run's output
    /// may land in and the per-type constraints that travel with
    /// each. EMPTY (the default, and every checked-in spec today)
    /// means the spec declares NO narrowing: the checked-in bounds'
    /// ceiling alone governs, the behavior of every run to date.
    ///
    /// Trust: spec-authoritative content on the `AGENT_SPEC`
    /// precedent — the entries ride a repo-reviewed `.ncl`, so what
    /// an environment admits is caller-reviewed, maintainer-gated
    /// content. Each entry is cross-checked against the checked-in
    /// bounds ([`validate_output_targets`]) at generation time:
    /// a target the ceiling does not admit is a validation error
    /// (the egress-allowlist overlap discipline applied to writes —
    /// the run never starts, no resource exists).
    pub output_targets: Vec<OutputTarget>,
}

/// Validation failures for [`validate`]: either a field-level
/// problem or a spec the current projection cannot compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// A field has the wrong type, is missing, or has an invalid
    /// value.
    Field {
        /// Dotted path of the offending field, e.g. `gcp.resource_prefix`.
        field: &'static str,
        /// Human-readable explanation.
        message: String,
    },
    /// The egress mode is well-formed but the current tfvars
    /// projection only implements `get-proxy`; other modes would
    /// silently get internet-capable infrastructure.
    UnsupportedModeForProjection {
        /// The rejected mode, e.g. `mirrored`.
        mode: String,
    },
    /// The trusted run id is not a safe resource-name component:
    /// syntax validation must not be skippable by calling `validate`
    /// directly (bypassing `parse_args`).
    InvalidRunId {
        /// The rejected run id, as given.
        run_id: String,
    },
    /// The run id exceeds [`MAX_RUN_ID_LEN`]: backend resource-name
    /// limits cap how many characters the run id can contribute.
    RunIdTooLong {
        /// The rejected run id, as given.
        run_id: String,
    },
}

impl ValidationError {
    /// The dotted path of the offending field.
    #[must_use]
    pub fn field(&self) -> &'static str {
        match self {
            Self::Field { field, .. } => field,
            Self::UnsupportedModeForProjection { .. } => "egress.mode",
            Self::InvalidRunId { .. } | Self::RunIdTooLong { .. } => "--run-id",
        }
    }

    /// The human-readable explanation.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Field { message, .. } => message.clone(),
            Self::UnsupportedModeForProjection { .. }
            | Self::InvalidRunId { .. }
            | Self::RunIdTooLong { .. } => self.to_string(),
        }
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Field { field, message } => write!(f, "{field}: {message}"),
            Self::UnsupportedModeForProjection { mode } => write!(
                f,
                "egress.mode: the current tfvars projection only implements \
                 {SUPPORTED_EGRESS_MODE:?} (got {mode:?}); the other modes \
                 ({}) need topology compilation first",
                EGRESS_MODES
                    .iter()
                    .filter(|m| **m != SUPPORTED_EGRESS_MODE)
                    .copied()
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            Self::InvalidRunId { run_id } => write!(
                f,
                "--run-id: invalid run id {run_id:?}: must be 1-{MAX_RUN_ID_LEN} characters \
                 of lowercase letters, digits, or interior hyphens (an RFC1035-style \
                 label), so it is safe as a resource-name component"
            ),
            Self::RunIdTooLong { run_id } => write!(
                f,
                "--run-id: run id {run_id:?} is {} characters but the maximum is \
                 {MAX_RUN_ID_LEN}: backend resource-name limits (GCP service-account \
                 IDs are capped at 30 characters, and the longest prefix-derived \
                 SA id is lrd-<run id>-appliance) constrain the run id until the \
                 tf naming scheme changes its suffixes",
                run_id.len()
            ),
        }
    }
}

fn err(field: &'static str, message: impl Into<String>) -> ValidationError {
    ValidationError::Field {
        field,
        message: message.into(),
    }
}

/// Fetch a nested field by path; errors name `field` if any hop is
/// missing or not an object.
fn nested<'a>(
    root: &'a serde_json::Value,
    field: &'static str,
    keys: &[&str],
) -> Result<&'a serde_json::Value, ValidationError> {
    let mut cur = root;
    for key in keys {
        let obj = cur
            .as_object()
            .ok_or_else(|| err(field, "required field is missing"))?;
        cur = obj
            .get(*key)
            .ok_or_else(|| err(field, "required field is missing"))?;
    }
    Ok(cur)
}

/// Require a non-empty string value; errors name `field`.
fn get_string(value: &serde_json::Value, field: &'static str) -> Result<String, ValidationError> {
    match value {
        serde_json::Value::String(s) if !s.is_empty() => Ok(s.clone()),
        _ => Err(err(field, "must be a non-empty string")),
    }
}

/// Whether `name` is a safe single path component for the default
/// output filename: ASCII letters, digits, `-`, `_`, `.`; no leading
/// `.`; no separators or escapes. cap-std enforces confinement at
/// write time regardless; this is the friendly early diagnostic.
#[must_use]
fn is_safe_component(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Fetch a nested string field, reporting missing paths and type
/// mismatches uniformly.
fn string_field(
    root: &serde_json::Value,
    field: &'static str,
    keys: &[&str],
) -> Result<String, ValidationError> {
    let value = nested(root, field, keys)?;
    get_string(value, field)
}

/// The keys each modeled object may carry. Closed-world validation:
/// anything outside these sets is rejected rather than silently
/// ignored, so a spec cannot smuggle in capabilities this version
/// does not understand.
mod known_fields {
    pub const TOP: &[&str] = &[
        "schema_version",
        "name",
        "description",
        "forge_token_enabled",
        "egress",
        "gcp",
        "instances",
        "capabilities",
        "access",
        "lifecycle",
        "outputs",
    ];
    pub const GCP: &[&str] = &["project", "region", "zone", "labels"];
    pub const EGRESS: &[&str] = &["mode", "allowlist", "dns"];
    pub const INSTANCES: &[&str] = &["dev", "target-1", "appliance"];
    pub const INSTANCE: &[&str] = &[
        "machine_type",
        "image",
        "service_account",
        "tools",
        "nested_virt",
        "build_env",
        "vm_launch",
        "no_staging_reader",
        "agent_user",
        "agent_sudo",
    ];
    /// The test subject's field set: the dev shape minus the dev-only
    /// `tools`/`nested_virt`, plus `disk_gb` for kernel-build headroom.
    pub const TARGET_INSTANCE: &[&str] = &["machine_type", "image", "service_account", "disk_gb"];
    pub const APPLIANCE: &[&str] = &["machine_type", "image", "service_account", "services"];
    pub const IMAGE: &[&str] = &["project", "family"];
    pub const ACCESS: &[&str] = &["transport", "administrators"];
    pub const LIFECYCLE: &[&str] = &["ttl_hours"];
    /// The only capabilities the resolver understands today.
    pub const CAPABILITIES: &[&str] = &["inference.example"];
    /// The `outputs` object: the output-targets contract's home
    /// (docs/architecture.md).
    pub const OUTPUTS: &[&str] = &["targets"];
    /// One `outputs.targets` entry. The constraint fields are
    /// optional with the owner's default (1 each); see
    /// [`validate_output_targets`].
    pub const OUTPUT_TARGET: &[&str] = &["forge", "repo", "max_comments", "max_merge_requests"];
}

/// Reject keys outside `known` in `value`, which must be an object.
/// Errors name `field` (the dotted path of the object).
fn check_closed_world(
    value: &serde_json::Value,
    field: &'static str,
    known: &[&str],
) -> Result<(), ValidationError> {
    let obj = value
        .as_object()
        .ok_or_else(|| err(field, "must be an object"))?;
    for key in obj.keys() {
        if !known.contains(&key.as_str()) {
            return Err(err(
                field,
                format!(
                    // Debug-format the key: it is untrusted spec data and
                    // must not be able to inject newlines into diagnostics.
                    "unexpected field {key:?}; this version understands only [{}] \
                     (unsupported capabilities are rejected, not silently ignored)",
                    known.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// Closed-world check for an object that may be absent entirely.
fn check_optional_object(
    root: &serde_json::Value,
    field: &'static str,
    keys: &[&str],
    known: &[&str],
) -> Result<(), ValidationError> {
    let Some(value) = nested(root, field, keys).ok() else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    check_closed_world(value, field, known)
}

/// Validate an exported Nickel spec (already-parsed JSON) against the
/// trusted `run_id`.
///
/// Validation is closed-world per modeled object: unknown fields are
/// rejected rather than silently ignored. The Nickel contracts in
/// the `.ncl` are advisory; every rule is re-checked here
/// independently. In particular the resource prefix is COMPUTED as
/// `lrd-<run_id>-` from the trusted run id: a spec declaring
/// `gcp.resource_prefix` is rejected, so the environment's name comes
/// from trusted caller identity, never from the spec's
/// self-description.
///
/// # Errors
///
/// Returns a [`ValidationError`] naming the first offending field.
pub fn validate(json: &serde_json::Value, run_id: &str) -> Result<ValidatedSpec, ValidationError> {
    // Run-id syntax and length are re-checked here, not just in
    // `parse_args`, so direct callers of this public API cannot skip
    // the enforcement point.
    if run_id.len() > MAX_RUN_ID_LEN {
        return Err(ValidationError::RunIdTooLong {
            run_id: run_id.to_string(),
        });
    }
    if !is_valid_run_id(run_id) {
        return Err(ValidationError::InvalidRunId {
            run_id: run_id.to_string(),
        });
    }

    check_closed_world(json, "(top level)", known_fields::TOP)?;

    let schema_version = nested(json, "schema_version", &["schema_version"])
        .map_err(|_| err("schema_version", "required field is missing"))?
        .as_i64()
        .ok_or_else(|| err("schema_version", "must be an integer"))?;
    if schema_version != SCHEMA_VERSION {
        return Err(err(
            "schema_version",
            format!("must be {SCHEMA_VERSION}, got {schema_version}"),
        ));
    }

    let name = string_field(json, "name", &["name"])?;
    if !is_safe_component(&name) {
        return Err(err(
            "name",
            format!(
                // Debug formatting: the name is untrusted spec data.
                "must be a safe single path component (letters, digits, '-', '_', '.'; \
                 no leading '.', no separators) for the default output file, got {name:?}; \
                 use an explicit --output for other locations"
            ),
        ));
    }

    let gcp = nested(json, "gcp", &["gcp"])?;
    // The prefix is DERIVED from the trusted run id and is never
    // specifiable: a spec declaring `resource_prefix` is rejected
    // outright (before the generic closed-world check, so the
    // diagnostic states the derivation rule). The environment's name
    // comes from trusted caller identity, never from the spec's
    // self-description.
    if let Some(declared) = gcp.as_object().and_then(|obj| obj.get("resource_prefix")) {
        return Err(err(
            "gcp.resource_prefix",
            // Debug formatting: the declared value is untrusted spec
            // data and must not inject newlines into diagnostics.
            format!(
                "is derived from the trusted --run-id and cannot be declared \
                 in the spec (got {declared:?}); the run id is minted from \
                 trusted caller identity and the resource prefix is computed \
                 as {RESOURCE_PREFIX_REQUIRED}<run id>-"
            ),
        ));
    }
    check_closed_world(gcp, "gcp", known_fields::GCP)?;
    let project = string_field(json, "gcp.project", &["gcp", "project"])?;
    if project != REQUIRED_PROJECT {
        return Err(err(
            "gcp.project",
            format!(
                // Debug formatting: untrusted spec data.
                "this version only deploys to {REQUIRED_PROJECT:?} (got {project:?}); \
                 the backend module restricts the slice to that project"
            ),
        ));
    }
    let resource_prefix = resource_prefix(run_id);
    let region = string_field(json, "gcp.region", &["gcp", "region"])?;
    let zone = string_field(json, "gcp.zone", &["gcp", "zone"])?;

    let egress_mode = validate_egress_mode(json)?;
    let egress_allowlist = validate_egress_allowlist(json)?;

    // Optional nullable boolean, default false (the
    // `nested_virt`-style advisory shape, but this one is consumed:
    // it gates the forge-token fetch, its IAM grant, and the
    // bootstrap flag).
    let forge_token_enabled = match nested(json, "forge_token_enabled", &["forge_token_enabled"]) {
        Ok(v) if !v.is_null() => v
            .as_bool()
            .ok_or_else(|| err("forge_token_enabled", "must be a boolean"))?,
        _ => false,
    };

    let dev = validate_dev_instance(json)?;
    let (target_machine_type, target_image_family, target_disk_gb) =
        validate_target_instance(json)?;
    validate_modeled_extras(json)?;
    let output_targets = validate_output_targets_field(json)?;

    Ok(ValidatedSpec {
        name,
        project,
        run_id: run_id.to_string(),
        resource_prefix,
        region,
        zone,
        egress_mode,
        egress_allowlist,
        dev_machine_type: dev.machine_type,
        dev_image_family: dev.image_family,
        target_machine_type,
        target_image_family,
        target_disk_gb,
        forge_token_enabled,
        vm_launch: dev.vm_launch,
        no_staging_reader: dev.no_staging_reader,
        agent_user: dev.agent_user,
        agent_sudo: dev.agent_sudo,
        // Injection fields: never read from the spec (the
        // closed-world check rejects them there); `lrd run` fills
        // them from trusted caller environment after validating.
        dev_ssh_public_key: None,
        dev_ssh_user: "root".to_string(),
        dev_extra_ssh_public_keys: Vec::new(),
        output_targets,
    })
}

/// Validate `egress.mode`: well-formed modes pass the enum check,
/// then only `get-proxy` is accepted by the current projection.
fn validate_egress_mode(json: &serde_json::Value) -> Result<String, ValidationError> {
    let egress = nested(json, "egress", &["egress"])?;
    check_closed_world(egress, "egress", known_fields::EGRESS)?;
    let egress_mode = string_field(json, "egress.mode", &["egress", "mode"])?;
    if !EGRESS_MODES.contains(&egress_mode.as_str()) {
        return Err(err(
            "egress.mode",
            format!(
                // Debug formatting: untrusted spec data.
                "must be one of {} (got {egress_mode:?})",
                EGRESS_MODES.join("/")
            ),
        ));
    }
    if egress_mode != SUPPORTED_EGRESS_MODE {
        return Err(ValidationError::UnsupportedModeForProjection { mode: egress_mode });
    }
    Ok(egress_mode)
}

/// Validate `egress.allowlist`: the spec's ADDITIONAL dstdomain
/// entries for get-proxy mode.
///
/// The entries are dstdomain-syntax hostnames (an optional leading
/// `.` is squid's subdomain wildcard) checked with the bootstrap's
/// own grammar ([`crate::bootstrap::appliance::is_valid_dstdomain_entry`]
/// — the value renders verbatim into a squid.conf ACL line, so the
/// grammar lives with the renderer rather than being restated here).
///
/// The subdomain invariant then binds the COMBINED list — the spec's
/// entries PLUS the appliance's compiled floor
/// ([`crate::bootstrap::appliance::ALLOWED_SITES`], imported rather
/// than restated so the floor has ONE source of truth): an entry
/// that equals, subsumes, or is subsumed by a floor entry is the
/// round-4 FATAL (squid rejects overlapping dstdomain lists at
/// parse, crash-looping the services container), so it is refused
/// HERE, at the spec boundary, and again at generation in the
/// bootstrap. This also means an entry the floor already carries is
/// a validation error, not a harmless duplicate — the spec lists
/// only needs the floor does not cover.
fn validate_egress_allowlist(json: &serde_json::Value) -> Result<Vec<String>, ValidationError> {
    // Optional nullable list: absent/null means no additions and the
    // compiled floor renders alone (the pre-projection behavior).
    let Some(list) = nested(json, "egress.allowlist", &["egress", "allowlist"]).ok() else {
        return Ok(Vec::new());
    };
    if list.is_null() {
        return Ok(Vec::new());
    }
    let entries = list
        .as_array()
        .ok_or_else(|| err("egress.allowlist", "must be an array of strings"))?;
    let mut additions = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(s) = entry.as_str() else {
            return Err(err("egress.allowlist", "must be an array of strings"));
        };
        if !crate::bootstrap::appliance::is_valid_dstdomain_entry(s) {
            return Err(err(
                "egress.allowlist",
                format!(
                    // Debug formatting: the entry is untrusted spec data.
                    "{s:?} is not a valid dstdomain entry (an optional leading '.' \
                     then dot-separated lowercase labels, each 1-63 bytes of \
                     letters/digits/interior '-', at most 253 bytes; no wildcard, \
                     port, scheme, or path)"
                ),
            ));
        }
        additions.push(s.to_string());
    }
    // The merged-set invariant: additions + the compiled floor as ONE
    // list (the floor const is imported from the bootstrap so the
    // two halves cannot drift — the alternative, a second copy here,
    // is exactly the drift class the round-4 incident taught).
    let combined: Vec<&str> = crate::bootstrap::appliance::ALLOWED_SITES
        .iter()
        .copied()
        .chain(additions.iter().map(String::as_str))
        .collect();
    crate::bootstrap::appliance::validate_dstdomain_allowlist(&combined).map_err(|e| {
        err(
            "egress.allowlist",
            format!(
                "the additions are merged with the appliance's compiled floor \
                 (ALLOWED_SITES) and the merged set may not overlap — squid treats \
                 overlapping dstdomain entries as FATAL, and an entry the floor \
                 already covers is a validation error, not a harmless duplicate: {e}"
            ),
        )
    })?;
    Ok(additions)
}

/// The maximum length of an `outputs.targets` repository path: full
/// GitLab project paths sit far below this; the bound keeps a hostile
/// spec from feeding unbounded strings into diagnostics.
const MAX_OUTPUT_REPO_LEN: usize = 255;

/// Whether `repo` is a well-formed full project path: at least two
/// dot-separated-hyphen-charset segments (the dispatch script's
/// `--repo` shape, `scripts/agent-dispatch.sh`), no empty / `.` /
/// `..` segment, no leading or trailing slash. The value names a
/// repository to match against the bounds' glob ceiling, so anything
/// path-shaped-but-wrong is refused here rather than mismatching
/// downstream.
#[must_use]
pub fn is_output_repo_path(repo: &str) -> bool {
    let bytes = repo.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OUTPUT_REPO_LEN || bytes[0] == b'/' {
        return false;
    }
    let segments: Vec<&str> = repo.split('/').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|segment| {
        !segment.is_empty()
            && !matches!(*segment, "." | "..")
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Validate `outputs.targets` (the output-targets contract,
/// docs/architecture.md): the SPEC-INTERNAL discipline only —
/// shapes, the closed world, the owner's per-entry constraint
/// defaults, and honest constraint values. The BOUNDS cross-check
/// (the fail-closed ceiling: hosts, repos, per-type maxima) is
/// [`validate_output_targets`], a separate step because the ceiling
/// is a file the caller supplies, not spec content.
///
/// Honest semantics, stated where they are enforced:
/// - Absent or null `outputs`/`outputs.targets` (every checked-in
///   spec today) declares NO narrowing: the bounds' ceiling alone
///   governs, the behavior of every run to date.
/// - A constraint field absent or null takes the owner's default
///   ([`DEFAULT_MAX_COMMENTS`] / [`DEFAULT_MAX_MERGE_REQUESTS`]:
///   at most 1 comment, or at most 1 new merge request).
/// - Zero is legitimate narrowing: "no output of that type".
/// - Negative, fractional, or non-numeric values are errors.
/// - Duplicate (forge, repo) entries are errors — the narrowing for
///   a target must be unambiguous.
///
/// The ceiling itself (a repo outside the bounds, a constraint above
/// the bounds' per-type maximum) is NOT checked here; it is checked
/// by [`validate_output_targets`] so that pure `validate()` callers
/// (tests, `lrd run`'s injection path) compose the same two steps
/// the CLI does.
fn validate_output_targets_field(
    json: &serde_json::Value,
) -> Result<Vec<OutputTarget>, ValidationError> {
    // Optional nullable object: absent/null means no declared
    // targets and the bounds' ceiling alone governs.
    let Some(outputs) = nested(json, "outputs", &["outputs"]).ok() else {
        return Ok(Vec::new());
    };
    if outputs.is_null() {
        return Ok(Vec::new());
    }
    check_closed_world(outputs, "outputs", known_fields::OUTPUTS)?;
    let Some(targets) = nested(json, "outputs.targets", &["outputs", "targets"]).ok() else {
        return Ok(Vec::new());
    };
    if targets.is_null() {
        return Ok(Vec::new());
    }
    let entries = targets.as_array().ok_or_else(|| {
        err(
            "outputs.targets",
            "must be an array of output-target objects \
             ({forge, repo, max_comments, max_merge_requests})",
        )
    })?;
    let mut parsed: Vec<OutputTarget> = Vec::with_capacity(entries.len());
    for entry in entries {
        let target = validate_output_target_entry(entry)?;
        // Duplicates: the same (forge, repo) twice would make the
        // narrowing for that target ambiguous — refuse, never pick.
        if parsed
            .iter()
            .any(|t| t.forge == target.forge && t.repo.eq_ignore_ascii_case(&target.repo))
        {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "repo {:?} on forge {:?} is declared twice; a target's \
                     constraints must be unambiguous",
                    target.repo, target.forge
                ),
            ));
        }
        parsed.push(target);
    }
    Ok(parsed)
}

/// Validate one `outputs.targets` entry (the per-entry half of
/// [`validate_output_targets_field`]): the closed world, the forge
/// enum, the repository-path shape, and the constraint fields with
/// the owner's defaults.
fn validate_output_target_entry(
    entry: &serde_json::Value,
) -> Result<OutputTarget, ValidationError> {
    let obj = entry.as_object().ok_or_else(|| {
        err(
            "outputs.targets",
            "each entry must be an object \
             ({forge, repo, max_comments, max_merge_requests})",
        )
    })?;
    for key in obj.keys() {
        if !known_fields::OUTPUT_TARGET.contains(&key.as_str()) {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "an entry has unexpected field {key:?}; this version \
                     understands only [{}] per target (unsupported fields are \
                     rejected, not silently ignored)",
                    known_fields::OUTPUT_TARGET.join(", ")
                ),
            ));
        }
    }
    let forge = obj
        .get("forge")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err("outputs.targets", "each entry needs a string \"forge\""))?;
    if !OUTPUT_FORGES.contains(&forge) {
        return Err(err(
            "outputs.targets",
            format!(
                // Debug formatting: untrusted spec data.
                "forge {forge:?} is not one of {} (the engine's publisher set)",
                OUTPUT_FORGES.join("/")
            ),
        ));
    }
    let repo = obj
        .get("repo")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err("outputs.targets", "each entry needs a string \"repo\""))?;
    if !is_output_repo_path(repo) {
        return Err(err(
            "outputs.targets",
            format!(
                // Debug formatting: untrusted spec data.
                "repo {repo:?} is not a full project path like \
                 REPLACE_ME_GROUP/users/example-user/tracker \
                 (at least two segments of letters/digits/._-, no . or .. \
                 segments, no leading slash)"
            ),
        ));
    }
    // The constraint fields: optional nullable integers with the
    // owner's default. `as_u64` refuses negatives, fractions and
    // strings uniformly; zero passes (a legitimate narrowing).
    let constraint = |name: &str| -> Result<u64, ValidationError> {
        match obj.get(name) {
            None | Some(serde_json::Value::Null) => Ok(match name {
                "max_comments" => DEFAULT_MAX_COMMENTS,
                _ => DEFAULT_MAX_MERGE_REQUESTS,
            }),
            Some(v) => v.as_u64().ok_or_else(|| {
                err(
                    "outputs.targets",
                    format!(
                        "{name} must be a non-negative integer (zero is a \
                         legitimate narrowing: no output of that type; the \
                         default is 1)"
                    ),
                )
            }),
        }
    };
    Ok(OutputTarget {
        forge: forge.to_string(),
        repo: repo.to_string(),
        max_comments: constraint("max_comments")?,
        max_merge_requests: constraint("max_merge_requests")?,
    })
}

/// The BOUNDS cross-check of a validated spec's `outputs.targets`
/// against the checked-in ceiling (`.gitlab/agentic-job/bounds.toml`,
/// parsed as [`crate::bounds::OutputBounds`]) — the fail-closed
/// boundary of the output-targets contract. Every declared target
/// is checked, including ones this run's single-policy compile would
/// not consume: a spec naming a repository the bounds do not admit,
/// a forge outside `hosts`, or a constraint above the bounds'
/// per-type maximum is a validation error, so the run never starts
/// — no resource exists, nothing is partially applied.
///
/// This is the output-side twin of the egress-allowlist overlap
/// check: the spec may only NARROW within the ceiling, and a
/// widening attempt is refused with the remedy named (widen the
/// bounds in a reviewed change to the checked-in file, never a
/// dispatch variable or a spec field).
///
/// # Errors
///
/// A [`ValidationError`] on `outputs.targets` naming the offending
/// target and the ceiling it violated.
pub fn validate_output_targets(
    spec: &ValidatedSpec,
    bounds: &crate::bounds::OutputBounds,
) -> Result<(), ValidationError> {
    for target in &spec.output_targets {
        let Some(host) = crate::bounds::forge_host(&target.forge) else {
            // Unreachable post-validation (forge came from the closed
            // set); refused defensively rather than assumed.
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "forge {:?} has no host mapping",
                    target.forge
                ),
            ));
        };
        if !bounds.admits_host(host) {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "forge {} ({}) is outside the bounds' hosts ceiling ({}); \
                     widening it is a reviewed change to \
                     {:#?}, never a spec field",
                    target.forge,
                    host,
                    bounds_hosts(bounds),
                    crate::bounds::DEFAULT_BOUNDS_PATH
                ),
            ));
        }
        if !bounds.admits_repo(&target.repo) {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "repo {:?} is outside the bounds' repos ceiling ({}); the \
                     spec may only narrow within the ceiling — widen it in a \
                     reviewed change to {:#?}, never a dispatch variable or a \
                     spec field",
                    target.repo,
                    bounds_repos(bounds),
                    crate::bounds::DEFAULT_BOUNDS_PATH
                ),
            ));
        }
        let comment_ceiling = bounds
            .type_max(&target.forge, "add_comment")
            .ok_or_else(|| {
                err(
                    "outputs.targets",
                    format!(
                        "the bounds carry no {} add_comment maximum, so a comment \
                     constraint for {:?} cannot be validated (fail-closed)",
                        target.forge, target.repo
                    ),
                )
            })?;
        if target.max_comments > u64::from(comment_ceiling) {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "max_comments {} for {:?} is above the bounds' add_comment \
                     maximum {}; the spec may only narrow within the ceiling — \
                     widen it in a reviewed change to {:#?}",
                    target.max_comments,
                    target.repo,
                    comment_ceiling,
                    crate::bounds::DEFAULT_BOUNDS_PATH
                ),
            ));
        }
        let mr_ceiling = bounds
            .type_max(&target.forge, "create_pull_request")
            .ok_or_else(|| {
                err(
                    "outputs.targets",
                    format!(
                        "the bounds carry no {} create_pull_request maximum, so a \
                         merge-request constraint for {:?} cannot be validated \
                         (fail-closed)",
                        target.forge, target.repo
                    ),
                )
            })?;
        if target.max_merge_requests > u64::from(mr_ceiling) {
            return Err(err(
                "outputs.targets",
                format!(
                    // Debug formatting: untrusted spec data.
                    "max_merge_requests {} for {:?} is above the bounds' \
                     create_pull_request maximum {}; the spec may only narrow \
                     within the ceiling — widen it in a reviewed change to {:#?}",
                    target.max_merge_requests,
                    target.repo,
                    mr_ceiling,
                    crate::bounds::DEFAULT_BOUNDS_PATH
                ),
            ));
        }
    }
    Ok(())
}

/// The bounds' hosts, for diagnostics (a ceiling named in the error
/// is a ceiling the spec author can go read).
fn bounds_hosts(bounds: &crate::bounds::OutputBounds) -> String {
    // The parsed hosts are checked-in caller content, joined for the
    // message; the Debug-formatting discipline does not apply.
    bounds
        .host_list()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The bounds' repos, for diagnostics; see [`bounds_hosts`].
fn bounds_repos(bounds: &crate::bounds::OutputBounds) -> String {
    bounds
        .repo_list()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The engine policy-request parameters a spec's output targets
/// compile to — the `--outputs` / `--max-outputs` pair the trusted
/// jobs pass to `agentic-job policy` (docs/architecture.md,
/// "The output-targets contract"). The loop has always requested the
/// ceiling (`--outputs all --max-outputs max`); this is the
/// spec-declared narrowing of that request.
///
/// The values are engine ARGV SHAPES by design: `outputs` is `all`
/// or a comma-joined list of type names from the engine's closed
/// vocabulary, `max_outputs` is `max` or decimal digits — so the CI
/// jobs can substitute them verbatim after a charset guard, with no
/// shell logic between the derivation and the compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLimits {
    /// The `--outputs` value: `all` (the ceiling request) or the
    /// comma-joined admitted types.
    pub outputs: String,
    /// The `--max-outputs` value: `max` or the whole-batch cap.
    pub max_outputs: String,
    /// Whether the spec declared any output targets (the narrowing's
    /// provenance, so callers log only when a spec actually
    /// narrowed).
    pub declared: bool,
}

impl PolicyLimits {
    /// The ceiling request every pre-contract run asked for:
    /// `--outputs all --max-outputs max`. A spec that declares no
    /// targets compiles to exactly this, byte-identical to the
    /// pre-contract policy invocations.
    #[must_use]
    pub fn ceiling() -> Self {
        Self {
            outputs: "all".to_string(),
            max_outputs: "max".to_string(),
            declared: false,
        }
    }
}

/// The write-nothing bookkeeping types a narrowed policy keeps
/// admitted: `noop` (an explicit nothing-to-propose),
/// `missing_tool` / `missing_data` (the honest couldn't-do reports).
/// They write nothing to the forge, so the output-targets contract
/// (which bounds WRITES) does not narrow them — but the engine still
/// counts them toward the whole-batch cap, which is the right
/// conservatism: a narrowed run hands back ONE thing.
const BOOKKEEPING_TYPES: [&str; 3] = ["noop", "missing_tool", "missing_data"];

/// Derive the policy-request narrowing for the run's target repo
/// from a validated spec's output targets (see [`PolicyLimits`]).
///
/// Composition with the engine's own maxes — the intersection
/// semantics, stated where it is relied on: the engine computes each
/// type's effective maximum as min(the bounds' per-type max,
/// `--max-outputs`) and refuses a request over the bounds outright
/// (`crates/agentic-job/src/policy.rs`, the `limit()` closure). This
/// derivation therefore passes `--max-outputs` = the LARGEST
/// declared constraint among the admitted write types: with the
/// bounds' patch-type maxima at 1 (the engine's one-patch-per-run
/// rule) that choice is exact for every spec the bounds admit — each
/// type's effective max lands on min(ceiling, declared). A future
/// vocabulary with several write types whose per-type ceilings sit
/// ABOVE other types' declared constraints would need per-type
/// per-run caps in the engine's policy request (an upstream
/// extension to design then, not a local second enforcement); this
/// function's cap also never exceeds the bounds' whole-batch
/// `max_outputs`, which the engine would refuse anyway.
///
/// Fail-closed compositions, both refusing with the remedy named:
/// - The dispatch's target repo is not among the spec's declared
///   GitLab targets (the current loop compiles GitLab policies only
///   — the clone URL is gitlab.com; a GitHub target is validated by
///   the cross-check but the cross-forge policy leg is future
///   wiring, honestly refused here rather than silently narrowed).
/// - `--propose-mr` with the matching target's `max_merge_requests`
///   at zero: the run would gate every proposal at check, an error
///   that names no remedy.
///
/// # Errors
///
/// A [`ValidationError`] on `outputs.targets` for either fail-closed
/// composition above.
pub fn policy_limits(
    spec: &ValidatedSpec,
    target_repo: &str,
    propose_mr: bool,
    bounds: &crate::bounds::OutputBounds,
) -> Result<PolicyLimits, ValidationError> {
    if spec.output_targets.is_empty() {
        return Ok(PolicyLimits::ceiling());
    }
    let declared_repos = || {
        spec.output_targets
            .iter()
            .map(|t| t.repo.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let Some(matched) = spec
        .output_targets
        .iter()
        .find(|t| t.forge == "gitlab" && t.repo.eq_ignore_ascii_case(target_repo))
    else {
        let declared = declared_repos();
        return Err(err(
            "outputs.targets",
            format!(
                // Debug formatting: the target repo is dispatch
                // material; the declared list is spec data.
                "the dispatch target {target_repo:?} is not among the spec's \
                 declared gitlab output targets ({declared}); the spec \
                 narrows where a run's output may land — dispatch to a declared \
                 target, or drop outputs.targets from the spec"
            ),
        ));
    };
    if propose_mr && matched.max_merge_requests == 0 {
        return Err(err(
            "outputs.targets",
            format!(
                "max_merge_requests for {:?} is zero, so a --propose-mr dispatch \
                 of this spec would gate every proposal at check — dispatch \
                 without --propose-mr or declare a merge-request constraint",
                matched.repo
            ),
        ));
    }
    let admits_comments = matched.max_comments > 0;
    let admits_merge_requests = propose_mr && matched.max_merge_requests > 0;
    let mut types: Vec<&str> = Vec::new();
    if admits_comments {
        types.push("add_comment");
    }
    if admits_merge_requests {
        types.push("create_pull_request");
    }
    types.extend(BOOKKEEPING_TYPES);
    // The whole-batch cap: the largest declared constraint among the
    // admitted write types (the derivation's intersection argument
    // above), never above the bounds' batch ceiling, never zero (a
    // fully write-narrowed run still reports one status item).
    let mut batch = 0;
    if admits_comments {
        batch = batch.max(matched.max_comments);
    }
    if admits_merge_requests {
        batch = batch.max(matched.max_merge_requests);
    }
    let batch = batch.min(u64::from(bounds.batch_max())).max(1);
    Ok(PolicyLimits {
        outputs: types.join(","),
        max_outputs: batch.to_string(),
        declared: true,
    })
}

/// The validated `instances.dev` fields the resolver consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DevInstance {
    machine_type: String,
    image_family: String,
    vm_launch: bool,
    no_staging_reader: bool,
    agent_user: String,
    agent_sudo: bool,
}

/// Validate the dev instance; returns its machine type, image
/// family, vm-launch flag, and the seat fields.
#[allow(
    clippy::too_many_lines,
    reason = "one linear field sequence, a block per spec field"
)]
fn validate_dev_instance(json: &serde_json::Value) -> Result<DevInstance, ValidationError> {
    let instances = nested(json, "instances", &["instances"])?;
    check_closed_world(instances, "instances", known_fields::INSTANCES)?;
    let dev = nested(json, "instances.dev", &["instances", "dev"])?;
    check_closed_world(dev, "instances.dev", known_fields::INSTANCE)?;
    let dev_machine_type = string_field(
        json,
        "instances.dev.machine_type",
        &["instances", "dev", "machine_type"],
    )?;
    // `nested_virt` is an optional nullable ADVISORY field: absent,
    // null, true, and false are all accepted, and provisioning
    // behavior for it is not yet implemented — the value is only
    // structurally validated (must be a boolean) so a surprise value
    // cannot slip through closed-world validation.
    if let Ok(nested_virt) = nested(
        json,
        "instances.dev.nested_virt",
        &["instances", "dev", "nested_virt"],
    ) && !nested_virt.is_null()
        && !nested_virt.is_boolean()
    {
        return Err(err("instances.dev.nested_virt", "must be a boolean"));
    }
    // `vm_launch` is an optional nullable CONSUMED boolean (the
    // forge_token_enabled shape, not nested_virt's advisory one):
    // true swaps the dev VM's single attached identity to the
    // per-run vm-launcher SA — which also carries the staging/cache
    // reader grants, because GCE allows exactly one attached SA per
    // instance — and the backend module creates the launcher's IAM
    // fence (work item #7, option A phase 1). Default false: the dev
    // VM keeps the plain staging-reader identity and no compute
    // verbs exist at all.
    let vm_launch = match nested(
        json,
        "instances.dev.vm_launch",
        &["instances", "dev", "vm_launch"],
    ) {
        Ok(v) if !v.is_null() => v
            .as_bool()
            .ok_or_else(|| err("instances.dev.vm_launch", "must be a boolean"))?,
        _ => false,
    };
    // `no_staging_reader` is a consumed boolean (the vm_launch
    // shape): the narrow bridge's attached-identity kill switch.
    // Conflicts with vm_launch by construction — the launcher IS the
    // attached identity there.
    let no_staging_reader = match nested(
        json,
        "instances.dev.no_staging_reader",
        &["instances", "dev", "no_staging_reader"],
    ) {
        Ok(v) if !v.is_null() => v
            .as_bool()
            .ok_or_else(|| err("instances.dev.no_staging_reader", "must be a boolean"))?,
        _ => false,
    };
    if vm_launch && no_staging_reader {
        return Err(err(
            "instances.dev.no_staging_reader",
            "conflicts with instances.dev.vm_launch (the vm-launcher IS the attached identity)",
        ));
    }
    // `build_env` is an optional nullable ADVISORY field (the
    // nested_virt/transport precedent): the catalog profile the
    // dispatch materializes on the dev VM. It is consumed via the
    // dispatch path (AGENT_BUILD_ENV → the job's build-env
    // materializer), not by provisioning, so the resolver only
    // structurally validates it (a string) — closed-world on the
    // CATALOG is enforced by `lrd build-env`, not here, because the
    // catalog is not part of the spec.
    if let Ok(build_env) = nested(
        json,
        "instances.dev.build_env",
        &["instances", "dev", "build_env"],
    ) && !build_env.is_null()
        && !build_env.is_string()
    {
        return Err(err(
            "instances.dev.build_env",
            "must be a string (a build-env catalog profile name)",
        ));
    }
    // `agent_user` (work item #16, seat slice 1) is an optional
    // nullable CONSUMED string (the vm_launch shape, not
    // build_env's advisory one): the unprivileged account the agent
    // session runs as, projected to tfvars → instance metadata →
    // the bootstrap's useradd. "root" is refused outright — an
    // unprivileged seat is the field's whole purpose, and the
    // operator's root SSH path (LRD_SSH_USER) is injection
    // material outside the spec, so nothing is lost by the refusal.
    let agent_user = match nested(
        json,
        "instances.dev.agent_user",
        &["instances", "dev", "agent_user"],
    ) {
        Ok(v) if !v.is_null() => v
            .as_str()
            .ok_or_else(|| err("instances.dev.agent_user", "must be a string"))?
            .to_string(),
        _ => DEFAULT_AGENT_USER.to_string(),
    };
    if agent_user == "root" {
        return Err(err(
            "instances.dev.agent_user",
            "must not be \"root\": the seat is the UNPRIVILEGED user by design (the \
             environment, not any in-VM account, is the principal — the operator's \
             root SSH path is LRD_SSH_USER, per-invocation caller material outside \
             the spec). Grant the seat privilege via agent_sudo, not by naming it root",
        ));
    }
    if !is_posix_login_name(&agent_user) {
        return Err(err(
            "instances.dev.agent_user",
            format!(
                // Debug formatting: untrusted spec data.
                "{agent_user:?} must be a POSIX login name (ASCII letters/digits with \
                 interior '-', '_', '.') — it becomes a useradd LOGIN, a sudoers \
                 subject, and instance-metadata content"
            ),
        ));
    }
    // `agent_sudo` is an optional nullable CONSUMED boolean (the
    // forge_token_enabled/vm_launch shape): true has the bootstrap
    // write a passwordless-sudoers drop-in for the seat user — the
    // spec-declared, trust-model-recorded exception to the
    // unprivileged-by-default seat. Default false: no sudoers file
    // exists at all.
    let agent_sudo = match nested(
        json,
        "instances.dev.agent_sudo",
        &["instances", "dev", "agent_sudo"],
    ) {
        Ok(v) if !v.is_null() => v
            .as_bool()
            .ok_or_else(|| err("instances.dev.agent_sudo", "must be a boolean"))?,
        _ => false,
    };
    let dev_image = nested(json, "instances.dev.image", &["instances", "dev", "image"])?;
    check_closed_world(dev_image, "instances.dev.image", known_fields::IMAGE)?;
    let dev_image_family = string_field(
        json,
        "instances.dev.image.family",
        &["instances", "dev", "image", "family"],
    )?;
    let dev_image_project = string_field(
        json,
        "instances.dev.image.project",
        &["instances", "dev", "image", "project"],
    )?;
    if dev_image_project != REQUIRED_IMAGE_PROJECT {
        return Err(err(
            "instances.dev.image.project",
            format!(
                // Debug formatting: untrusted spec data.
                "must be {REQUIRED_IMAGE_PROJECT:?} (got {dev_image_project:?}); \
                 the backend's image data source is hardcoded to that project"
            ),
        ));
    }
    Ok(DevInstance {
        machine_type: dev_machine_type,
        image_family: dev_image_family,
        vm_launch,
        no_staging_reader,
        agent_user,
        agent_sudo,
    })
}

/// Validate the `target-1` test subject; returns its machine type,
/// image family, and boot disk size.
///
/// The target is a TEST SUBJECT, not a trust-bearing component:
/// the only structural rule beyond the dev shape is that
/// `service_account` must be absent or null — test subjects hold
/// nothing, so the metadata server serves them no credentials at
/// all (the dev VM's SA is scoped to registry pulls; a target has
/// no reason to pull anything itself).
fn validate_target_instance(
    json: &serde_json::Value,
) -> Result<(String, String, i64), ValidationError> {
    let target = nested(json, "instances.target-1", &["instances", "target-1"])?;
    check_closed_world(target, "instances.target-1", known_fields::TARGET_INSTANCE)?;
    let target_machine_type = string_field(
        json,
        "instances.target-1.machine_type",
        &["instances", "target-1", "machine_type"],
    )?;
    // Test subjects hold nothing: an attached service account would
    // put a mintable credential on the subject's metadata server.
    if let Some(sa) = target
        .as_object()
        .and_then(|obj| obj.get("service_account"))
        && !sa.is_null()
    {
        return Err(err(
            "instances.target-1.service_account",
            // Debug formatting: untrusted spec data.
            format!(
                "must be null or absent (got {sa:?}); test subjects hold no \
                 identity - the metadata server must serve them no credentials"
            ),
        ));
    }
    let target_image = nested(
        json,
        "instances.target-1.image",
        &["instances", "target-1", "image"],
    )?;
    check_closed_world(
        target_image,
        "instances.target-1.image",
        known_fields::IMAGE,
    )?;
    let target_image_family = string_field(
        json,
        "instances.target-1.image.family",
        &["instances", "target-1", "image", "family"],
    )?;
    let target_image_project = string_field(
        json,
        "instances.target-1.image.project",
        &["instances", "target-1", "image", "project"],
    )?;
    if target_image_project != REQUIRED_IMAGE_PROJECT {
        return Err(err(
            "instances.target-1.image.project",
            format!(
                // Debug formatting: untrusted spec data.
                "must be {REQUIRED_IMAGE_PROJECT:?} (got {target_image_project:?}); \
                 the backend's image data source is hardcoded to that project"
            ),
        ));
    }
    let target_disk_gb = nested(
        json,
        "instances.target-1.disk_gb",
        &["instances", "target-1", "disk_gb"],
    )?
    .as_i64()
    .ok_or_else(|| err("instances.target-1.disk_gb", "must be an integer"))?;
    if target_disk_gb < 1 {
        return Err(err(
            "instances.target-1.disk_gb",
            format!("must be a positive number of GB (got {target_disk_gb})"),
        ));
    }
    Ok((target_machine_type, target_image_family, target_disk_gb))
}

/// Closed-world checks for the objects the resolver models but does
/// not otherwise consume: the appliance, capabilities, access, and
/// lifecycle.
///
/// The appliance is modeled only well enough to reject surprises;
/// its `services` entries are not yet fully closed-world.
/// TODO(closed-world): fully model appliance service entries
/// (per-kind field sets) and capability payload schemas; see the
/// design doc's spec-language section. Until then, require each service to be
/// structurally a service so nothing is silently accepted as
/// understood.
fn validate_modeled_extras(json: &serde_json::Value) -> Result<(), ValidationError> {
    check_optional_object(
        json,
        "instances.appliance",
        &["instances", "appliance"],
        known_fields::APPLIANCE,
    )?;
    if let Ok(services) = nested(
        json,
        "instances.appliance.services",
        &["instances", "appliance", "services"],
    ) {
        let list = services
            .as_array()
            .ok_or_else(|| err("instances.appliance.services", "must be an array"))?;
        for service in list {
            let obj = service.as_object().ok_or_else(|| {
                err(
                    "instances.appliance.services",
                    "each entry must be an object",
                )
            })?;
            if obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .is_none()
                || obj
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
            {
                return Err(err(
                    "instances.appliance.services",
                    "each entry must have non-empty string \"name\" and \"kind\"",
                ));
            }
        }
    }

    // Capabilities: the capability names are the trust-relevant
    // namespace, so reject anything outside the supported set.
    if let Ok(capabilities) = nested(json, "capabilities", &["capabilities"])
        && !capabilities.is_null()
    {
        check_closed_world(capabilities, "capabilities", known_fields::CAPABILITIES)?;
        let payloads = capabilities.as_object().map(|obj| obj.values());
        for payload in payloads.into_iter().flatten() {
            if !payload.is_object() {
                return Err(err("capabilities", "each capability must be an object"));
            }
        }
    }

    check_optional_object(json, "access", &["access"], known_fields::ACCESS)?;
    check_optional_object(json, "lifecycle", &["lifecycle"], known_fields::LIFECYCLE)?;

    Ok(())
}

/// Default output path: `<name>.tfvars.json` in the current directory.
#[must_use]
pub fn default_output_path(spec: &ValidatedSpec) -> String {
    format!("{}.tfvars.json", spec.name)
}

/// Length cap for an injected dev VM SSH public key: a real OpenSSH
/// public key line is under 600 bytes for every standard algorithm;
/// 8 KiB leaves room for exotic formats while bounding the metadata
/// payload.
const MAX_DEV_SSH_PUBLIC_KEY_LEN: usize = 8 * 1024;
/// Length cap for a POSIX login name (the metadata-key login user,
/// the seat user): both become `user:`-ish content in metadata,
/// useradd LOGINs, and sudoers subjects.
const MAX_DEV_SSH_USER_LEN: usize = 32;

/// The default seat user (work item #16, seat slice 1): the
/// unprivileged account the dispatched agent session runs as. The
/// bootstrap creates it with kvm-group nested-virt access and
/// rootless-podman subid ranges, but no sudo (that is the
/// `agent_sudo` opt-in) and no credentials of its own.
pub const DEFAULT_AGENT_USER: &str = "agent";

/// Whether `name` is a POSIX login name: ASCII letters/digits with
/// interior `-`, `_`, `.`, 1-[`MAX_DEV_SSH_USER_LEN`] bytes. Shared
/// by the injection-time SSH user check and the spec-level seat-user
/// check — both values become metadata content, `useradd` LOGINs and
/// sudoers subjects, so the same shape rule bounds them.
#[must_use]
pub fn is_posix_login_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DEV_SSH_USER_LEN {
        return false;
    }
    let ok = |b: u8| b.is_ascii_alphanumeric();
    let interior = |b: u8| ok(b) || matches!(b, b'-' | b'_' | b'.');
    ok(bytes[0]) && ok(bytes[bytes.len() - 1]) && bytes.iter().all(|&b| interior(b))
}

/// Validate an operator-injected dev VM SSH public key
/// (`LRD_SSH_PUBLIC_KEY`): one line in OpenSSH authorized format,
/// `ssh-<type> <base64 material> [comment]`. The value lands in
/// instance metadata, so a newline could smuggle additional
/// metadata entries — control characters are rejected outright, and
/// the key material is checked to be base64-shaped rather than
/// arbitrary text.
///
/// # Errors
///
/// A [`ValidationError`] on `dev_ssh_public_key` naming the problem.
pub fn validate_dev_ssh_public_key(key: &str) -> Result<(), ValidationError> {
    let bad = |message: &str| err("dev_ssh_public_key", message);
    if key.is_empty() {
        return Err(bad("must not be empty"));
    }
    if key.len() > MAX_DEV_SSH_PUBLIC_KEY_LEN {
        return Err(bad(&format!(
            "is {} bytes but the maximum is {MAX_DEV_SSH_PUBLIC_KEY_LEN}",
            key.len()
        )));
    }
    if key.bytes().any(|b| b.is_ascii_control()) {
        return Err(bad(
            "must be a single line (OpenSSH authorized format) with no control characters; \
             a newline could smuggle extra metadata entries",
        ));
    }
    let mut fields = key.split(' ').filter(|f| !f.is_empty());
    let Some(key_type) = fields.next() else {
        return Err(bad("is empty or only whitespace"));
    };
    if !key_type.starts_with("ssh-")
        || !key_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'@' | b'.'))
    {
        return Err(bad(&format!(
            // Debug formatting: untrusted injected value.
            "key type {key_type:?} must be an OpenSSH type like \"ssh-ed25519\""
        )));
    }
    let Some(material) = fields.next() else {
        return Err(bad("is missing the base64 key material"));
    };
    if !material
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(bad("key material must be base64"));
    }
    // A real OpenSSH public key's material is at least a few dozen
    // base64 characters for every standard algorithm; the floor
    // also keeps multi-word junk ("ssh-ed25519 not base64!!") from
    // sliding into the comment position and passing.
    if material.len() < 40 {
        return Err(bad(
            "key material is too short to be an OpenSSH public key (minimum 40 base64 characters)",
        ));
    }
    Ok(())
}

/// Validate the metadata-key login user (`LRD_SSH_USER`): a POSIX
/// login-name shape (ASCII letters/digits with interior `-`, `_`,
/// `.`), because the value becomes both the `user:` prefix of the
/// `ssh-keys` metadata entry and ssh's `-l` argument.
///
/// # Errors
///
/// A [`ValidationError`] on `dev_ssh_user` naming the problem.
pub fn validate_dev_ssh_user(user: &str) -> Result<(), ValidationError> {
    let bad = |message: &str| err("dev_ssh_user", message);
    if user.is_empty() {
        return Err(bad("must not be empty"));
    }
    if user.len() > MAX_DEV_SSH_USER_LEN {
        return Err(bad(&format!(
            "is {} bytes but the maximum is {MAX_DEV_SSH_USER_LEN}",
            user.len()
        )));
    }
    if !is_posix_login_name(user) {
        return Err(bad(&format!(
            // Debug formatting: untrusted injected value.
            "{user:?} must be a POSIX login name (ASCII letters/digits with interior '-', '_', '.')"
        )));
    }
    Ok(())
}

/// Build the `-var-file` JSON for the infra/ssh-poc module.
#[must_use]
pub fn to_tfvars(spec: &ValidatedSpec) -> serde_json::Value {
    let net = network_allocation(&spec.run_id);
    serde_json::json!({
        "project": spec.project,
        "region": spec.region,
        "zone": spec.zone,
        "prefix": spec.resource_prefix,
        "machine_type": spec.dev_machine_type,
        "rhel_image_family": spec.dev_image_family,
        "target_machine_type": spec.target_machine_type,
        "target_image_family": spec.target_image_family,
        "target_disk_gb": spec.target_disk_gb,
        "forge_token_enabled": spec.forge_token_enabled,
        // Work item #7 option A phase 1: swaps the dev VM's attached
        // identity to the per-run vm-launcher (which carries the
        // reader grants) and creates the launcher's IAM fence in the
        // backend module. False keeps the staging-reader-only shape
        // byte-identical to the pre-vm-launch tfvars.
        "vm_launch": spec.vm_launch,
        // Issue #19's narrow bridge: attach the per-run pull-only
        // narrow identity (lrd-<run id>-np) — the tf module binds
        // it to lrd-bootstrap alone, so the shared registry's
        // private images are out of reach (ADR-0006). NOT a
        // no-identity shape: the bootstrap image pull rides this
        // SA's metadata token.
        "dev_no_sa": spec.no_staging_reader,
        // The spec's egress.allowlist ADDITIONS, merged at generation
        // with the appliance's compiled floor (ALLOWED_SITES): the tf
        // module projects them into the appliance's instance metadata
        // (lrd-egress-allowlist) and the bootstrap merges +
        // invariant-checks them before writing squid.conf. Empty (the
        // default, and every checked-in spec today): the floor alone,
        // byte-identical to the pre-projection configs.
        "egress_allowlist": spec.egress_allowlist,
        // The seat (work item #16, slice 1): the unprivileged user
        // the agent session runs as, and whether it opts into
        // passwordless sudo. Consumed end to end (tfvars → instance
        // metadata → the bootstrap's useradd/sudoers), never
        // advisory. Defaults ("agent"/false) keep the tf module's
        // own defaults, so a hand-written tfvars without these keys
        // gets the same seat as the projected one.
        "agent_user": spec.agent_user,
        "agent_sudo": spec.agent_sudo,
        // Per-run network allocation: distinct run ids get
        // non-overlapping subnets so parallel environments coexist in
        // the shared project (variables.tf documents the scheme).
        "subnet_cidr": net.subnet_cidr,
        "appliance_subnet_cidr": net.appliance_subnet_cidr,
        "appliance_ip": net.appliance_ip,
        // The ssh-keys instance metadata lines for the dev VM, one
        // `<user>:<key>` per entry (GCE's multi-entry format): the
        // owner key (from LRD_SSH_PUBLIC_KEY) plus any extra
        // coordinator keys (AGENT_COORDINATOR_SSH_KEY). Empty when
        // unset: the tf module's default keeps OS Login on the dev
        // VM.
        "dev_ssh_keys": ssh_keys_metadata_lines(
            &spec.dev_ssh_user,
            spec.dev_ssh_public_key.as_deref(),
            &spec.dev_extra_ssh_public_keys,
        ),
    })
}

/// Compose the dev VM's `ssh-keys` instance metadata lines: GCE's
/// metadata `ssh-keys` value is newline-separated entries of the
/// form `<user>:<public key>`, so the owner's key and any extra
/// (coordinator) keys coexist as one line each, all under the same
/// login user. The keys themselves are validated at injection time
/// ([`validate_dev_ssh_public_key`], which rejects control
/// characters, so no entry can smuggle a newline); this function is
/// the single composition point both the tfvars projection and the
/// tests agree on. Order: extras first, then the owner key — the
/// order is cosmetic (sshd treats the lines as a set), only
/// stability matters for tf plans.
#[must_use]
pub fn ssh_keys_metadata_lines(
    user: &str,
    primary: Option<&str>,
    extras: &[String],
) -> Vec<String> {
    let mut lines: Vec<String> = extras.iter().map(|key| format!("{user}:{key}")).collect();
    if let Some(key) = primary {
        lines.push(format!("{user}:{key}"));
    }
    lines
}

/// The run id of the legacy single environment (the one whose state
/// still lives in `infra/ssh-poc/terraform.tfstate`): its networks
/// are the pre-allocation hardcodes, pinned here so the reference
/// environment keeps managing them in place.
pub const LEGACY_RUN_ID: &str = "ssh-poc";

/// The first allocatable slot: 0 and 1 are the legacy environment's
/// dev and appliance subnets.
const SLOT_MIN: u64 = 2;
/// The number of allocatable dev slots (2..=125); the matching
/// appliance slots are 126..=249, a disjoint range of the same /16
/// so a run's two subnets can never collide with each other.
const SLOT_SPAN: u64 = 124;
/// Offset from a run's dev slot to its appliance slot.
const APPLIANCE_SLOT_OFFSET: u64 = 124;
/// The appliance's host address inside its subnet, matching the
/// legacy `.10` convention.
const APPLIANCE_HOST: u64 = 10;

/// The per-run network allocation: the dev and appliance subnet
/// CIDRs plus the appliance's static IP, all inside the documented
/// `10.200.N.0/24` lrd space in `infra/ssh-poc/variables.tf`.
///
/// Deterministic in the run id (an FNV-1a hash picks the slot), so
/// the same run id always maps to the same networks — a re-run after
/// a crash reuses its slot, and CI's teardown derives the same
/// tfvars. Slot 0 and 1 stay reserved for the legacy single
/// environment ([`LEGACY_RUN_ID`]), which keeps its hardcoded
/// allocation.
///
/// RESIDUAL, stated honestly: distinct run ids can still hash to
/// the same slot (a birthday collision over 124 slots — at 17
/// concurrent environments the chance of at least one collision is
/// already ~68%, not negligible; it stays small only at low
/// counts, e.g. ~4% at 5 concurrent). GCP allows overlapping CIDRs
/// across the unpeered per-run VPCs, so a collision is not an
/// outage; it only breaks a hypothetical future peering. A real
/// allocator (GCP-reserved range negotiation) is future work —
/// and becomes REQUIRED, not optional, before any peering or
/// before fleet sizes where collisions are likely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAllocation {
    /// The dev (+ test subject) subnet CIDR.
    pub subnet_cidr: String,
    /// The appliance (sole-NAT) subnet CIDR.
    pub appliance_subnet_cidr: String,
    /// The appliance's static internal IP, inside
    /// [`NetworkAllocation::appliance_subnet_cidr`].
    pub appliance_ip: String,
}

/// FNV-1a (64-bit): a small, stable, dependency-free hash. NOT
/// `std::collections::hash_map::DefaultHasher`, whose algorithm is
/// allowed to change between Rust releases — the slot mapping must
/// stay stable or a re-run would land on different networks.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Derive the per-run network allocation from the trusted run id.
///
/// The run id must already be validated ([`is_valid_run_id`]); an
/// invalid one would still hash, but every caller validates first
/// and the derivation is pure data either way.
#[must_use]
pub fn network_allocation(run_id: &str) -> NetworkAllocation {
    if run_id == LEGACY_RUN_ID {
        // The legacy environment predates the allocation scheme; its
        // networks are pinned so its shared tf state keeps applying
        // unchanged.
        return NetworkAllocation {
            subnet_cidr: "10.200.0.0/24".to_string(),
            appliance_subnet_cidr: "10.200.1.0/24".to_string(),
            appliance_ip: "10.200.1.10".to_string(),
        };
    }
    let slot = (fnv1a(run_id.as_bytes()) % SLOT_SPAN) + SLOT_MIN;
    let appliance_slot = slot + APPLIANCE_SLOT_OFFSET;
    NetworkAllocation {
        subnet_cidr: format!("10.200.{slot}.0/24"),
        appliance_subnet_cidr: format!("10.200.{appliance_slot}.0/24"),
        appliance_ip: format!("10.200.{appliance_slot}.{APPLIANCE_HOST}"),
    }
}

/// Truncate a diagnostic blob for display, cutting at a UTF-8
/// character boundary so multibyte output cannot panic.
#[must_use]
fn truncate(s: &str) -> String {
    if s.len() <= STDERR_LIMIT {
        s.to_string()
    } else {
        let mut end = STDERR_LIMIT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}... [truncated]", &s[..end])
    }
}

/// Failures of [`run_resolve`] other than input parsing.
#[derive(Debug)]
pub enum ResolveError {
    /// The vendored Nickel interpreter failed to load, evaluate, or
    /// serialize the spec; carries its rendered diagnostic.
    Nickel {
        /// The rendered diagnostic of the failure.
        message: String,
    },
    /// The exported JSON did not parse.
    BadJson(String),
    /// Validation failed; exit code 2.
    Validation(ValidationError),
    /// The spec declares `outputs.targets`, which are cross-checked
    /// against the checked-in bounds — and the bounds file could not
    /// be read or parsed. Fail-closed: a declared narrowing without
    /// a legible ceiling is refused, never skipped. Exit code 2
    /// (spec-caused: the spec demanded a ceiling that is not there).
    Bounds {
        /// The read or parse failure, with the remedy.
        message: String,
    },
    /// The output path escapes the current directory.
    OutputConfined {
        /// The output path that escaped the sandbox, as given.
        path: String,
    },
    /// Opening the cwd-confined output directory failed.
    Sandbox(std::io::Error),
    /// Writing the output file failed; names the destination.
    WriteOutput {
        /// The destination path, as given.
        path: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nickel { message } => {
                write!(f, "nickel evaluation failed:\n{}", truncate(message))
            }
            Self::BadJson(e) => write!(f, "nickel export did not produce valid JSON: {e}"),
            Self::Validation(e) => write!(f, "invalid spec: {e}"),
            Self::Bounds { message } => write!(
                f,
                "invalid spec: outputs.targets are validated against the \
                 checked-in bounds and the ceiling could not be read: {message}"
            ),
            Self::OutputConfined { path } => write!(
                f,
                // Debug formatting: the path is untrusted user input.
                "output path {path:?} is confined to the current directory; \
                 absolute paths and '..' are not allowed"
            ),
            Self::Sandbox(e) => write!(f, "failed to open the output directory: {e}"),
            Self::WriteOutput { path, source } => {
                write!(f, "failed to write output file {path:?}: {source}")
            }
        }
    }
}

/// Serialize the tfvars and write them through a cwd-confined
/// capability directory. Absolute paths and any `..` component are
/// rejected with a clear error; cap-std additionally enforces this
/// by construction even if a check is ever missed. Subdirectories
/// inside the sandbox work when they exist.
///
/// # Errors
///
/// [`ResolveError::OutputConfined`] for escaping paths,
/// [`ResolveError::WriteOutput`] for serialization or I/O failures.
pub fn write_tfvars(
    dir: &cap_std::fs::Dir,
    path: &str,
    spec: &ValidatedSpec,
) -> Result<(), ResolveError> {
    let target = std::path::Path::new(path);
    if target.is_absolute()
        || target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ResolveError::OutputConfined {
            path: path.to_string(),
        });
    }
    let body = format!(
        "{}\n",
        serde_json::to_string_pretty(&to_tfvars(spec)).map_err(|e| ResolveError::WriteOutput {
            path: path.to_string(),
            source: std::io::Error::other(e)
        })?
    );
    dir.write(path, body)
        .map_err(|e| ResolveError::WriteOutput {
            path: path.to_string(),
            source: e,
        })
}

/// Run the `resolve` subcommand with output confined to the current
/// working directory.
///
/// # Errors
///
/// See [`ResolveError`]; the caller maps validation to exit code 2 and
/// everything else to exit code 1.
pub fn run_resolve(args: &ResolveArgs) -> Result<ExitCode, ResolveError> {
    let dir = cap_std::fs::Dir::open_ambient_dir(".", cap_std::ambient_authority())
        .map_err(ResolveError::Sandbox)?;
    run_resolve_with_dir(args, &dir)
}

/// Like [`run_resolve`], but writing through a caller-supplied
/// capability directory (tests sandbox a tempdir this way).
///
/// # Errors
///
/// See [`ResolveError`].
pub fn run_resolve_with_dir(
    args: &ResolveArgs,
    dir: &cap_std::fs::Dir,
) -> Result<ExitCode, ResolveError> {
    let spec = resolve_spec(&args.spec, &args.run_id)?;
    let out_path = args
        .output
        .clone()
        .unwrap_or_else(|| default_output_path(&spec));
    write_tfvars(dir, &out_path, &spec)?;
    println!("wrote {out_path}");
    Ok(ExitCode::SUCCESS)
}

/// Evaluate a Nickel spec in-process and validate it against the
/// trusted `run_id`, WITHOUT writing anything: the composing block
/// `lrd run` uses so it can place the tfvars itself (in the
/// infrastructure directory) through the same single source of truth.
/// Declared `outputs.targets` are cross-checked against the
/// checked-in bounds at the DEFAULT path (see
/// [`resolve_spec_with_bounds`] for the explicit-ceiling path).
///
/// # Errors
///
/// [`ResolveError::Nickel`] / [`ResolveError::BadJson`] if the spec
/// cannot be evaluated; [`ResolveError::Validation`] if it does not
/// validate; [`ResolveError::Bounds`] if it declares output targets
/// the checked-in bounds file cannot adjudicate.
pub fn resolve_spec(spec: &str, run_id: &str) -> Result<ValidatedSpec, ResolveError> {
    resolve_spec_with_bounds(spec, run_id, crate::bounds::DEFAULT_BOUNDS_PATH)
}

/// Like [`resolve_spec`], with the bounds file's path explicit: the
/// output-targets cross-check reads the checked-in ceiling from
/// `bounds_path` (tests and composing commands point it at the
/// repository's real file; the CLI uses the checkout-root default).
///
/// # Errors
///
/// See [`resolve_spec`].
pub fn resolve_spec_with_bounds(
    spec: &str,
    run_id: &str,
    bounds_path: &str,
) -> Result<ValidatedSpec, ResolveError> {
    let json = export_spec_to_json(spec)?;
    let validated = validate(&json, run_id).map_err(ResolveError::Validation)?;
    // The fail-closed boundary: a spec that declares output targets
    // is cross-checked against the checked-in ceiling HERE, at
    // generation, so an out-of-bounds target never provisions
    // anything. A spec that declares none skips the file read
    // entirely — the pre-contract behavior, unchanged.
    if !validated.output_targets.is_empty() {
        let bounds = crate::bounds::OutputBounds::load(std::path::Path::new(bounds_path))
            .map_err(|message| ResolveError::Bounds { message })?;
        validate_output_targets(&validated, &bounds).map_err(ResolveError::Validation)?;
    }
    Ok(validated)
}

/// Parsed arguments for the `policy-limits` subcommand: the resolver
/// projection the trusted CI lane (the gate the retired apply ran) used until retirement
/// use to narrow the `agentic-job policy` request, so the derivation
/// lives in tested Rust, not shell (the no-bootstrap-logic-in-shell
/// rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLimitsArgs {
    /// Path to the Nickel spec file (the same closed-world-selected
    /// `.ncl` the run provisions).
    pub spec: String,
    /// Trusted run id (the resolve rule: minted from caller
    /// identity, never picked by the spec).
    pub run_id: String,
    /// The repository the run's output targets (the dispatch's
    /// `TARGET_PROJECT`; a no-target run's gate compiles against the
    /// dispatching repo, which is what to pass here).
    pub target_repo: String,
    /// Whether the run is a merge-request proposal dispatch
    /// (`AGENT_PROPOSE_MR=1`: the branch policy kind).
    pub propose_mr: bool,
}

/// Parse failures for [`parse_policy_limits_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyLimitsParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// No spec file was given.
    MissingSpec,
    /// An unknown argument was passed.
    UnknownArgument(String),
    /// A flag requiring a value had none.
    MissingValue(&'static str),
    /// `--target-repo` was not given.
    MissingTargetRepo,
    /// `--target-repo` was given more than once.
    DuplicateTargetRepo,
    /// `--target-repo` is not a full project path.
    InvalidTargetRepo(String),
    /// `--run-id` was not given.
    MissingRunId,
    /// `--run-id` was given more than once.
    DuplicateRunId,
    /// `--run-id` is not a safe name component.
    InvalidRunId(String),
    /// `--run-id` is longer than [`MAX_RUN_ID_LEN`].
    RunIdTooLong(String),
}

impl std::fmt::Display for PolicyLimitsParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::MissingSpec => write!(f, "a spec file is required"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::MissingTargetRepo => write!(
                f,
                "--target-repo is required (the repository the run's output targets)"
            ),
            Self::DuplicateTargetRepo => write!(f, "--target-repo may only be given once"),
            Self::InvalidTargetRepo(repo) => write!(
                f,
                // Debug formatting: the target repo is untrusted input.
                "--target-repo {repo:?} is not a full project path like \
                 REPLACE_ME_GROUP/users/example-user/tracker"
            ),
            Self::MissingRunId => write!(f, "{RUN_ID_DERIVATION}"),
            Self::DuplicateRunId => write!(f, "--run-id may only be given once"),
            Self::InvalidRunId(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "invalid run id {id:?}: must be 1-{MAX_RUN_ID_LEN} characters of \
                 lowercase letters, digits, or interior hyphens (an RFC1035-style \
                 label), so it is safe as a resource-name component"
            ),
            Self::RunIdTooLong(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "run id {id:?} is {} characters but the maximum is {MAX_RUN_ID_LEN}",
                id.len()
            ),
        }
    }
}

/// Parse the argument list following `policy-limits`.
///
/// # Errors
///
/// [`PolicyLimitsParseError::HelpRequested`] asks the caller to print
/// usage; other variants are user input errors.
pub fn parse_policy_limits_args(
    args: &[String],
) -> Result<PolicyLimitsArgs, PolicyLimitsParseError> {
    use PolicyLimitsParseError as E;
    let mut spec: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut target_repo: Option<String> = None;
    let mut propose_mr = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(E::HelpRequested),
            "--run-id" => {
                let Some(v) = it.next() else {
                    return Err(E::MissingValue("--run-id"));
                };
                if run_id.is_some() {
                    return Err(E::DuplicateRunId);
                }
                if v.len() > MAX_RUN_ID_LEN {
                    return Err(E::RunIdTooLong(v.clone()));
                }
                if !is_valid_run_id(v) {
                    return Err(E::InvalidRunId(v.clone()));
                }
                run_id = Some(v.clone());
            }
            "--target-repo" => {
                let Some(v) = it.next() else {
                    return Err(E::MissingValue("--target-repo"));
                };
                if target_repo.is_some() {
                    return Err(E::DuplicateTargetRepo);
                }
                if !is_output_repo_path(v) {
                    return Err(E::InvalidTargetRepo(v.clone()));
                }
                target_repo = Some(v.clone());
            }
            "--propose-mr" => propose_mr = true,
            other => {
                if other.starts_with('-') || spec.is_some() {
                    return Err(E::UnknownArgument(other.to_string()));
                }
                spec = Some(other.to_string());
            }
        }
    }
    Ok(PolicyLimitsArgs {
        spec: spec.ok_or(E::MissingSpec)?,
        run_id: run_id.ok_or(E::MissingRunId)?,
        target_repo: target_repo.ok_or(E::MissingTargetRepo)?,
        propose_mr,
    })
}

/// Failures of [`run_policy_limits`] other than input parsing.
#[derive(Debug)]
pub enum PolicyLimitsError {
    /// Spec evaluation, validation, or the bounds cross-check
    /// failed (the resolver's own error).
    Resolve(ResolveError),
    /// The derivation refused the composition (a target repo outside
    /// the spec's declared set, or `--propose-mr` under a zero
    /// merge-request constraint).
    Validation(ValidationError),
}

impl std::fmt::Display for PolicyLimitsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(e) => write!(f, "{e}"),
            Self::Validation(e) => write!(f, "invalid spec: {e}"),
        }
    }
}

/// Run the `policy-limits` subcommand: resolve the spec through the
/// identical resolve path (validation + the bounds cross-check),
/// derive the narrowing for the target repo, and print it as one
/// JSON object on stdout — `{"declared":…,"outputs":"…",
/// "max_outputs":"…"}` — for the trusted jobs to substitute into the
/// `agentic-job policy` invocation. Nothing is written; the values
/// are engine ARGV shapes (see [`PolicyLimits`]) from validated,
/// closed-vocabulary data.
///
/// # Errors
///
/// [`PolicyLimitsError::Resolve`] if the spec cannot be evaluated or
/// validated; [`PolicyLimitsError::Validation`] if the target
/// composition is refused.
pub fn run_policy_limits(args: &PolicyLimitsArgs) -> Result<ExitCode, PolicyLimitsError> {
    let spec = resolve_spec(&args.spec, &args.run_id).map_err(PolicyLimitsError::Resolve)?;
    // The bounds feed only the declared-targets derivation (the
    // cross-check already ran inside resolve_spec, which loads the
    // file on the same condition); a non-declaring spec compiles to
    // the ceiling without reading it, so `policy-limits` works
    // wherever `lrd resolve` does.
    let limits = if spec.output_targets.is_empty() {
        PolicyLimits::ceiling()
    } else {
        let bounds = crate::bounds::OutputBounds::load(std::path::Path::new(
            crate::bounds::DEFAULT_BOUNDS_PATH,
        ))
        .map_err(|message| PolicyLimitsError::Resolve(ResolveError::Bounds { message }))?;
        policy_limits(&spec, &args.target_repo, args.propose_mr, &bounds)
            .map_err(PolicyLimitsError::Validation)?
    };
    println!(
        "{}",
        serde_json::json!({
            "declared": limits.declared,
            "outputs": limits.outputs,
            "max_outputs": limits.max_outputs,
        })
    );
    Ok(ExitCode::SUCCESS)
}

/// Evaluate a Nickel spec file IN-PROCESS with the vendored
/// interpreter and return its JSON export — the same
/// `eval_full_for_export` + JSON serialization path the `nickel
/// export` CLI uses, so the output is byte-identical to what the CLI
/// produced. Note the interpreter resolves `import`s against ambient
/// files: acceptable for operator-authored specs, a documented
/// residual for untrusted ones (see the module docs).
///
/// # Errors
///
/// [`ResolveError::Nickel`] if the spec cannot be loaded, parsed,
/// evaluated, or serialized; [`ResolveError::BadJson`] if the
/// serializer's output somehow fails to parse.
fn export_spec_to_json(spec: &str) -> Result<serde_json::Value, ResolveError> {
    // Renders a Nickel error with the program's own source database,
    // so diagnostics point at real positions in the spec file.
    fn render(program: &Program<CacheImpl>, error: impl Into<NickelError>) -> ResolveError {
        let mut files = program.files();
        let message = report_as_str(&mut files, error.into(), colorchoice::ColorChoice::Never);
        ResolveError::Nickel { message }
    }

    let mut program: Program<CacheImpl> =
        ProgramBuilder::new()
            .add_paths([spec])
            .build()
            .map_err(|e| ResolveError::Nickel {
                message: e.to_string(),
            })?;
    let value = program
        .eval_full_for_export()
        .map_err(|e| render(&program, e))?;
    serialize::validate(ExportFormat::Json, &value).map_err(|e| {
        render(
            &program,
            NickelError::export_error(program.pos_table().clone(), e),
        )
    })?;
    let mut buf = Vec::new();
    serialize::to_writer(&mut buf, ExportFormat::Json, &value).map_err(|e| {
        render(
            &program,
            NickelError::export_error(program.pos_table().clone(), e),
        )
    })?;
    serde_json::from_slice(&buf).map_err(|e| ResolveError::BadJson(e.to_string()))
}

impl std::fmt::Display for ResolveParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::MissingSpec => write!(f, "a spec file is required"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg:?}"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::DuplicateOutput => write!(f, "--output may only be given once"),
            Self::MissingRunId => write!(f, "{RUN_ID_DERIVATION}"),
            Self::DuplicateRunId => write!(f, "--run-id may only be given once"),
            Self::InvalidRunId(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "invalid run id {id:?}: must be 1-{MAX_RUN_ID_LEN} characters of \
                 lowercase letters, digits, or interior hyphens (an RFC1035-style \
                 label), so it is safe as a resource-name component"
            ),
            Self::RunIdTooLong(id) => write!(
                f,
                // Debug formatting: the run id is untrusted input.
                "run id {id:?} is {} characters but the maximum is {MAX_RUN_ID_LEN}: \
                 backend resource-name limits (GCP service-account IDs are capped \
                 at 30 characters, and the longest prefix-derived SA id is \
                 lrd-<run id>-appliance) constrain the run id until the \
                 tf naming scheme changes its suffixes",
                id.len()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GCP's service-account ID limits: the ID must be 6-30 chars.
    const GCP_SA_ID_MAX: usize = 30;
    const GCP_SA_ID_MIN: usize = 6;

    /// Every prefix-derived SA id template in the tf, as data:
    /// (resource, suffix appended to `lrd-<run id>-`). Mirrors
    /// infra/ssh-poc/main.tf (`lrd_staging_reader`) and
    /// infra/ssh-poc/appliance.tf (`appliance`). If a rename lands in
    /// the tf without updating this table (and `MAX_RUN_ID_LEN`), CI
    /// fails here rather than at `tofu apply` time.
    const SA_ID_SUFFIXES: &[(&str, &str)] = &[
        ("google_service_account.lrd_staging_reader (main.tf)", "-sr"),
        ("google_service_account.vm_launcher (main.tf)", "-vl"),
        ("google_service_account.lrd_narrow_pull (main.tf)", "-np"),
        (
            "google_service_account.appliance (appliance.tf)",
            "-appliance",
        ),
    ];

    #[test]
    fn sa_id_length_bound_is_consistent() {
        let mut max_suffix_len = 0;
        for (_, suffix) in SA_ID_SUFFIXES {
            max_suffix_len = max_suffix_len.max(suffix.len());
        }
        assert!(
            max_suffix_len > 0,
            "SA_ID_SUFFIXES must encode at least one template"
        );
        // The binding constraint is the longest suffix: with the
        // current one (`-appliance`), 4 + 16 + 10 = 30 exactly.
        assert!(
            "lrd-".len() + MAX_RUN_ID_LEN + max_suffix_len <= GCP_SA_ID_MAX,
            "MAX_RUN_ID_LEN {MAX_RUN_ID_LEN} plus the longest SA suffix \
             ({max_suffix_len} chars) would exceed GCP's {GCP_SA_ID_MAX}-char \
             SA-ID cap: every entry in SA_ID_SUFFIXES must fit"
        );
        for (resource, suffix) in SA_ID_SUFFIXES {
            let sa_id = format!("lrd-{}{}", "x".repeat(MAX_RUN_ID_LEN), suffix);
            assert!(
                sa_id.len() <= GCP_SA_ID_MAX,
                "{resource}: SA id {sa_id} exceeds the {GCP_SA_ID_MAX}-char cap"
            );
            // The floor is load-bearing: the shortest id this scheme
            // can produce (`lrd-` + the bare suffix, run id elided —
            // exactly what the live pre-enforcement staging reader
            // `lrd-sr` is) must still clear GCP's 6-char minimum.
            let shortest = format!("lrd-{}", suffix.trim_start_matches('-'));
            assert!(
                shortest.len() >= GCP_SA_ID_MIN,
                "{resource}: shortest SA id {shortest} is below GCP's \
                 {GCP_SA_ID_MIN}-char floor"
            );
        }
    }
}
