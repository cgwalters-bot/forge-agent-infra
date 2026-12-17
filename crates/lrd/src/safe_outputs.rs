//! Safe-outputs: the environment-side half of the "writes leave as
//! data, not as actions" contract (see the design doc's vocabulary
//! section and principle 4).
//!
//! The agent on the dev VM produces changes as DATA — one JSON
//! object per line at the well-known path [`SAFE_OUTPUTS_PATH`] —
//! and `lrd run` hands that file back to the host/CI before the
//! environment is torn down. The forge-side half (check, apply, MR)
//! already lives in agentic-job; this module only validates the
//! gh-aw-compatible vocabulary so a malformed file is caught on the
//! environment side, before it reaches the applier.
//!
//! Everything here is pure (string in, report out); the collection
//! subprocess lives in [`crate::run`].

use std::collections::BTreeMap;
use std::path::Path;

/// The well-known path on the dev VM where the agent writes
/// proposals. The bootstrap creates the parent directory.
pub const SAFE_OUTPUTS_PATH: &str = "/outputs/safe-outputs.jsonl";

/// The known proposal `type` values — the gh-aw vocabulary the
/// forge-side applier understands. A type outside this set is a
/// contract break, not a forward-compatibility opportunity: the
/// applier would silently drop it. `create_pull_request` is the
/// merge-request proposal leg (#15). `push_to_pull_request_branch`
/// is deliberately NOT here: it is in the bounds' ceiling for the
/// later fix-run leg, but no policy shape this loop generates can
/// carry it (the engine refuses it beside a `create_pull_request`
/// and in an analysis run), so admitting it in-VM would be
/// a past run's class again — a proposal that passes the
/// environment-side validation and dies after teardown, at check,
/// with no retry path. It returns together with the fix-run policy
/// shape that can carry it.
pub const KNOWN_TYPES: [&str; 5] = [
    "add_comment",
    "noop",
    "missing_tool",
    "missing_data",
    "create_pull_request",
];

/// The types that carry a patch. The engine admits one patch per run
/// ("`outputs.{output}.max` must be 1: a run hands back one patch" —
/// upstream `crates/safe-outputs/src/bounds.rs` at the pinned
/// release), so these are capped at [`MAX_PATCH_PER_TYPE`] rather
/// than [`MAX_PER_TYPE`].
pub const PATCH_TYPES: [&str; 1] = ["create_pull_request"];

/// The engine's cap on a patch-carrying type: one merge-request
/// proposal per run. Quoted like [`MAX_PER_TYPE`] so the
/// environment-side validator refuses what the gate would refuse,
/// with a message that names the fix.
pub const MAX_PATCH_PER_TYPE: usize = 1;

/// Maximum bytes per JSONL line. NOT upstream's cap: agentic-job
/// caps the whole file at 1 MiB with per-type field allowlists; lrd
/// caps per-line at 64 KiB instead — a deliberately different shape
/// (the line is the unit the validator buffers) with the same goal:
/// guest-controlled content must not make the validator buffer
/// unbounded strings. Do not claim parity that does not exist; see
/// docs/architecture.md for the contract table.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// Maximum non-empty JSONL lines. lrd's own cap (upstream has no
/// line-count limit; its file-size cap bounds the equivalent): a
/// file beyond this is rejected at the line that crosses the cap.
pub const MAX_LINES: usize = 1000;

/// The upstream handback gate's cap on items per type: agentic-job
/// refuses beyond 5 of any one type ("Too many items of type
/// `add_comment`. Maximum allowed: 5."). Quoted here — like
/// [`MAX_REASON_CHARS`] — so the environment-side validator refuses
/// what the gate would refuse, with a message that names the fix;
/// a past run's agent wrote 7 `add_comment` proposals, the in-VM
/// validate-outputs passed, and the run died at the post-teardown
/// translation with no retry path. The patch-carrying types are
/// capped at [`MAX_PATCH_PER_TYPE`] instead (see [`max_per_type`]).
pub const MAX_PER_TYPE: usize = 5;

/// The upstream collector's caps for the fields [`translate_for_agentic_job`]
/// maps a `body` onto: agentic-job v0.6.16 requires `reason` at most 256
/// characters for `missing_tool`/`missing_data`, and `message` at most
/// 65,000 for `noop` (`crates/safe-outputs/src/collect/mod.rs`).
/// Quoted here so the translator refuses what the gate would refuse,
/// with a message that names the fix.
pub const MAX_REASON_CHARS: usize = 256;
/// The collector's cap on a `noop` `message` (see
/// [`MAX_REASON_CHARS`] for the provenance).
pub const MAX_NOOP_MESSAGE_CHARS: usize = 65_000;

/// The collector's cap on a `create_pull_request` `title`
/// (`safe-outputs/validation.json` at the pinned release: maxLength
/// 128). Quoted here like [`MAX_REASON_CHARS`] so the translator
/// refuses an over-cap title where the agent can restate it, not at
/// the gate after the run ended.
pub const MAX_TITLE_CHARS: usize = 128;

/// The per-type ceiling the environment-side validator holds a type
/// to: the handback gate's flat 5 for the comment types, the engine's
/// one-patch-per-run for the patch types ([`PATCH_TYPES`]).
#[must_use]
pub fn max_per_type(ty: &str) -> usize {
    if PATCH_TYPES.contains(&ty) {
        MAX_PATCH_PER_TYPE
    } else {
        MAX_PER_TYPE
    }
}

/// A successful validation: how many proposals were found and of
/// which types (insertion-ordered for stable reporting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    /// Number of non-empty JSONL lines.
    pub lines: usize,
    /// Count per `type` value, sorted by type name.
    pub types: BTreeMap<String, usize>,
}

impl ValidationReport {
    /// The one-line summary used by both `lrd run` and
    /// `lrd validate-outputs`: `N proposals` plus the type counts.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = format!("{} proposals", self.lines);
        if self.types.is_empty() {
            return out;
        }
        out.push_str(" (");
        let counts: Vec<String> = self
            .types
            .iter()
            .map(|(ty, n)| format!("{ty}={n}"))
            .collect();
        out.push_str(&counts.join(", "));
        out.push(')');
        out
    }
}

/// A validation failure, naming the 1-based line so the agent (or
/// operator) can fix exactly that line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// A line is not parseable JSON.
    InvalidJson {
        /// 1-based line number.
        line: usize,
        /// The parser's message.
        error: String,
    },
    /// A line has no `type` field (or a non-string one).
    MissingType {
        /// 1-based line number.
        line: usize,
    },
    /// A `type` outside [`KNOWN_TYPES`].
    UnknownType {
        /// 1-based line number.
        line: usize,
        /// The offending value.
        found: String,
    },
    /// A line exceeds [`MAX_LINE_BYTES`].
    LineTooLong {
        /// 1-based line number.
        line: usize,
    },
    /// The file has more than [`MAX_LINES`] non-empty lines.
    TooManyLines {
        /// The cap that was crossed.
        max: usize,
    },
    /// More than [`MAX_PER_TYPE`] items of one type (the upstream
    /// handback gate's per-type cap).
    TooManyOfType {
        /// 1-based line number of the line that crossed the cap.
        line: usize,
        /// The offending type.
        ty: String,
        /// The cap that was crossed.
        max: usize,
    },
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson { line, error } => {
                write!(f, "line {line}: not valid JSON: {error}")
            }
            Self::MissingType { line } => {
                write!(f, "line {line}: missing string \"type\" field")
            }
            Self::UnknownType { line, found } => {
                // Debug formatting: the value is untrusted file input.
                write!(
                    f,
                    "line {line}: unknown type {found:?} (known: {})",
                    KNOWN_TYPES.join(", ")
                )
            }
            Self::LineTooLong { line } => write!(
                f,
                "line {line}: longer than {MAX_LINE_BYTES} bytes (the per-line cap, \
                 matching agentic-job's safe-outputs caps)"
            ),
            Self::TooManyLines { max } => {
                write!(
                    f,
                    "more than {max} non-empty lines (the line cap, matching agentic-job's safe-outputs caps)"
                )
            }
            Self::TooManyOfType { line, ty, max } => {
                // Debug formatting: the type came from untrusted input.
                // The fix differs by kind: comment types consolidate,
                // a patch type is one-per-run by the engine's own rule.
                let hint = if PATCH_TYPES.contains(&ty.as_str()) {
                    "a run hands back one patch — propose one merge request, not several"
                } else {
                    "consolidate related findings into fewer, longer comments"
                };
                write!(
                    f,
                    "line {line}: too many items of type {ty:?} (maximum {max} — {hint})"
                )
            }
        }
    }
}

/// Validate safe-outputs JSONL content: every non-empty line must be
/// a JSON object with a string `type` from [`KNOWN_TYPES`]. Empty
/// lines are skipped (a trailing newline must not be an error). Lines
/// are capped at [`MAX_LINE_BYTES`] bytes and the file at
/// [`MAX_LINES`] non-empty lines (matching agentic-job's safe-outputs
/// caps): the content is guest-controlled and must not be able to
/// make this validator buffer unbounded input.
///
/// # Errors
///
/// The FIRST [`ValidationError`] found; earlier lines are not
/// re-examined (the file is fixed line by line).
pub fn validate_jsonl(content: &str) -> Result<ValidationReport, ValidationError> {
    let mut report = ValidationReport {
        lines: 0,
        types: BTreeMap::new(),
    };
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(ValidationError::LineTooLong { line: line_no });
        }
        if report.lines >= MAX_LINES {
            return Err(ValidationError::TooManyLines { max: MAX_LINES });
        }
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| ValidationError::InvalidJson {
                line: line_no,
                error: e.to_string(),
            })?;
        let Some(ty) = value.get("type").and_then(serde_json::Value::as_str) else {
            return Err(ValidationError::MissingType { line: line_no });
        };
        if !KNOWN_TYPES.contains(&ty) {
            return Err(ValidationError::UnknownType {
                line: line_no,
                found: ty.to_string(),
            });
        }
        let count = report.types.entry(ty.to_string()).or_insert(0);
        *count += 1;
        if *count > max_per_type(ty) {
            return Err(ValidationError::TooManyOfType {
                line: line_no,
                ty: ty.to_string(),
                max: max_per_type(ty),
            });
        }
        report.lines += 1;
    }
    Ok(report)
}

/// Read-then-validate for a local file, with the read failure folded
/// into the error type (a missing file is a caller error, reported
/// with the path).
///
/// # Errors
///
/// [`ValidateFileError::Read`] when the file cannot be read;
/// [`ValidateFileError::Invalid`] wrapping the first
/// [`ValidationError`].
pub fn validate_file(path: &Path) -> Result<ValidationReport, ValidateFileError> {
    let content = std::fs::read_to_string(path).map_err(|e| ValidateFileError::Read {
        path: path.display().to_string(),
        error: e.to_string(),
    })?;
    validate_jsonl(&content).map_err(ValidateFileError::Invalid)
}

/// Parse failures for [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidateOutputsParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// No file, more than one file, or an option where the file
    /// belongs. Carries the usage line.
    Usage(&'static str),
}

impl std::fmt::Display for ValidateOutputsParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::Usage(usage) => write!(f, "{usage}"),
        }
    }
}

/// The usage line shared by the error and help paths.
const USAGE: &str = "usage: lrd validate-outputs <safe-outputs.jsonl>";

/// Parse the argument list following `validate-outputs`: exactly one
/// file path, or `-h`/`--help`/`help` for the help text. `--help`
/// must print help like every other subcommand, not be treated as
/// the filename (the round-1 persona finding this closes).
///
/// # Errors
///
/// [`ValidateOutputsParseError::HelpRequested`] asks the caller to
/// print usage; [`ValidateOutputsParseError::Usage`] is a user input
/// error.
pub fn parse_args(args: &[String]) -> Result<String, ValidateOutputsParseError> {
    // Exactly one non-option argument (the file); `-h`/`--help`/`help`
    // print help instead of being taken as the filename.
    let Some(single) = args.first() else {
        return Err(ValidateOutputsParseError::Usage(USAGE));
    };
    match single.as_str() {
        "-h" | "--help" | "help" => Err(ValidateOutputsParseError::HelpRequested),
        _ if single.starts_with('-') || args.len() != 1 => {
            Err(ValidateOutputsParseError::Usage(USAGE))
        }
        _ => Ok(single.clone()),
    }
}

/// The parsed `translate-outputs` arguments: the two paths, then the
/// options that follow in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslateArgs {
    /// The worker JSONL to read.
    pub input: String,
    /// The engine-shaped JSONL to write.
    pub output: String,
    /// `--pr-branch`: the fork branch injected into
    /// `create_pull_request` proposals.
    pub pr_branch: Option<String>,
    /// `--run-id`: the run's identifier, naming it in the patch
    /// commit message's fallback subject.
    pub run_id: Option<String>,
    /// `--commit-message`: write the patch producer's commit message
    /// to this file (requires `--run-id`).
    pub commit_message: Option<String>,
}

/// Parse failures for [`parse_translate_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranslateParseError {
    /// The user asked for help (not an error result for exit purposes).
    HelpRequested,
    /// Wrong argument count, an unknown option, or a missing value.
    Usage,
}

impl std::fmt::Display for TranslateParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelpRequested => write!(f, "help requested"),
            Self::Usage => write!(
                f,
                "usage: lrd translate-outputs <in.jsonl> <out.jsonl> \
                 [--pr-branch BRANCH] [--run-id ID] [--commit-message FILE]"
            ),
        }
    }
}

/// Parse the argument list following `translate-outputs`: the input
/// and output paths and the options in any order (`--commit-message`
/// requires `--run-id`, so the message can name the run).
/// `-h`/`--help`/`help` print help like every other subcommand.
///
/// # Errors
///
/// [`TranslateParseError::HelpRequested`] asks the caller to print
/// usage; [`TranslateParseError::Usage`] is a user input error.
pub fn parse_translate_args(args: &[String]) -> Result<TranslateArgs, TranslateParseError> {
    let mut positional: Vec<String> = Vec::new();
    let mut pr_branch: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut commit_message: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" if positional.is_empty() => {
                return Err(TranslateParseError::HelpRequested);
            }
            "--pr-branch" | "--run-id" | "--commit-message" => {
                let value = iter
                    .next()
                    .filter(|value| !value.is_empty())
                    .ok_or(TranslateParseError::Usage)?;
                let slot = match arg.as_str() {
                    "--pr-branch" => &mut pr_branch,
                    "--run-id" => &mut run_id,
                    _ => &mut commit_message,
                };
                if slot.is_some() {
                    return Err(TranslateParseError::Usage);
                }
                *slot = Some(value.clone());
            }
            other if other.starts_with('-') => return Err(TranslateParseError::Usage),
            other => positional.push(other.to_string()),
        }
    }
    if positional.len() != 2 || (commit_message.is_some() && run_id.is_none()) {
        return Err(TranslateParseError::Usage);
    }
    let mut paths = positional.into_iter();
    Ok(TranslateArgs {
        input: paths.next().unwrap_or_default(),
        output: paths.next().unwrap_or_default(),
        pr_branch,
        run_id,
        commit_message,
    })
}

/// Translate the collected JSONL into agentic-job's hand-back shape.
///
/// The dispatch loop's forge-side gate is upstream's `agentic-job
/// collect`/`check` (see docs/architecture.md).
/// The worker contract stays what it is — `type` plus a `body` —
/// but the upstream collector's per-type field rules differ from
/// our name-only lint, so this maps each known proposal onto the
/// minimal shape the collector accepts:
///
/// - `add_comment`: `type` and `body` alone. The producer-selected
///   target fields our fixtures carry (`repo`, `item_number`) are
///   DROPPED, not passed through: on GitLab the engine refuses
///   `item_number` outright (issues and merge requests are numbered
///   apart), and every other target field must match the trusted
///   caller's pinned `--comment-repo`/`--comment-target` anyway.
///   Dropping them keeps the worker contract unchanged while the
///   trusted side stays the only place a destination is chosen.
/// - `noop`: `body` becomes `message` (the collector's required
///   field; it has no `body`).
/// - `missing_tool`/`missing_data`: `body` becomes `reason`.
/// - `create_pull_request` (the merge-request proposal leg, #15):
///   `title` and `body` pass through, and the `branch` is INJECTED
///   from `pr_branch` — the trusted side's run-derived name, never
///   the producer's. A producer-written `branch`, `repo`, `base`,
///   `draft` or `labels` is dropped like an `add_comment`'s target
///   fields: the fork branch is a destination, and the only place a
///   destination is chosen is the trusted script. The engine opens
///   the merge request as a draft and pushes the branch to the
///   bounds' fork; the patch itself is made by the trusted
///   collection step, not carried here.
/// - `push_to_pull_request_branch` is NOT translated: it is outside
///   [`KNOWN_TYPES`] (see there for why), so it is refused by
///   [`validate_jsonl`] first, on the VM-side, where the agent can
///   restate it.
///
/// Pure function: string in, string out; no I/O, no clock.
///
/// # Errors
///
/// The input must first pass [`validate_jsonl`] (its error is
/// wrapped); then each line must carry a string `body` (and a
/// `create_pull_request` a string `title`), `noop` bodies must fit
/// the collector's 65,000-character message cap,
/// `missing_tool`/`missing_data` reasons must fit the collector's
/// 256-character cap, and a `create_pull_request` line requires a
/// `pr_branch` naming a plain branch the engine would push — a
/// longer one, or the base branch, is REFUSED, not truncated:
/// mangling a proposal silently is worse than failing the run loudly
/// (the agent can restate it).
pub fn translate_for_agentic_job(
    content: &str,
    pr_branch: Option<&str>,
) -> Result<String, TranslationError> {
    validate_jsonl(content).map_err(TranslationError::Invalid)?;
    if let Some(branch) = pr_branch
        && !plain_run_branch(branch)
    {
        return Err(TranslationError::InvalidBranch {
            branch: branch.to_string(),
        });
    }
    let mut out = String::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        // validate_jsonl already parsed every line; a parse failure
        // here is impossible (same input, same parser).
        let value: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            TranslationError::Invalid(ValidationError::InvalidJson {
                line: line_no,
                error: e.to_string(),
            })
        })?;
        let ty = value
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let body = value.get("body").and_then(serde_json::Value::as_str);
        let mut item = serde_json::Map::new();
        match ty {
            "add_comment" => {
                let body = body.ok_or(TranslationError::MissingBody { line: line_no })?;
                // Cap at the collector's comment-body limit for
                // failure colocation: an over-cap body would pass
                // translation and be refused only later, at collect,
                // with a less actionable message.
                if body.chars().count() > MAX_NOOP_MESSAGE_CHARS {
                    return Err(TranslationError::BodyTooLong {
                        line: line_no,
                        ty: "add_comment".to_string(),
                        max_chars: MAX_NOOP_MESSAGE_CHARS,
                    });
                }
                item.insert("type".into(), "add_comment".into());
                item.insert("body".into(), body.into());
            }
            "create_pull_request" => {
                item = create_pull_request_item(&value, line_no, pr_branch)?;
            }
            "noop" | "missing_tool" | "missing_data" => {
                let body = body.ok_or(TranslationError::MissingBody { line: line_no })?;
                let field = if ty == "noop" { "message" } else { "reason" };
                let max_chars = if ty == "noop" {
                    MAX_NOOP_MESSAGE_CHARS
                } else {
                    MAX_REASON_CHARS
                };
                if body.chars().count() > max_chars {
                    return Err(TranslationError::BodyTooLong {
                        line: line_no,
                        ty: ty.to_string(),
                        max_chars,
                    });
                }
                item.insert("type".into(), ty.into());
                item.insert(field.into(), body.into());
            }
            // validate_jsonl refuses unknown types first; reaching
            // here means KNOWN_TYPES grew without updating this
            // match, which is a bug to fail loudly on, not a line
            // to pass through to the gate unshaped.
            other => {
                return Err(TranslationError::Invalid(ValidationError::UnknownType {
                    line: line_no,
                    found: other.to_string(),
                }));
            }
        }
        // A map of string values always serializes; kept fallible so
        // the translator has no panic path.
        let serialized =
            serde_json::to_string(&item).map_err(|e| TranslationError::Serialization {
                line: line_no,
                error: e.to_string(),
            })?;
        out.push_str(&serialized);
        out.push('\n');
    }
    Ok(out)
}

/// A branch name the trusted side may inject as a proposal's fork
/// branch: the engine's own rules (`plain_branch`, upstream
/// `crates/safe-outputs/src/apply/mod.rs`) minus the slash — this
/// loop derives `agent-run-<run id>` names only, and a branch with a
/// slash would make the engine's patch file name (the sanitized
/// branch) differ from the branch itself for no gain. `main` is the
/// bounds' one base branch, and the engine refuses a proposal for
/// the base ("a `create_pull_request` for branch ..., which apply
/// does not push"), so it is refused here too, where the caller
/// named it.
fn plain_run_branch(branch: &str) -> bool {
    let mut bytes = branch.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    // The ASCII check comes FIRST: the `.lock` comparison below
    // slices by byte index, which is a char boundary only for pure
    // ASCII input, and this function must refuse multi-byte input,
    // not panic on it.
    let plain_ascii = first.is_ascii_alphanumeric()
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    if !plain_ascii {
        return false;
    }
    // Pure ASCII from here, so byte indices are char boundaries. The
    // slice (not `ends_with`) avoids the file-extension lint a bare
    // `ends_with(".lock")` drags in: a branch is not a path.
    let lock = branch.len() >= 5 && branch[branch.len() - 5..].eq_ignore_ascii_case(".lock");
    branch.len() <= 100
        && !branch.contains("..")
        && !branch.ends_with('.')
        && !lock
        && branch != "main"
}

/// The collector shape of a `create_pull_request` proposal: `title`
/// and `body` from the producer, held to the collector's caps, and
/// the `branch` injected by the trusted caller. Every other field
/// the producer might name (its own `branch`, `repo`, `base`,
/// `draft`, `labels`) is dropped — the fork branch is a destination,
/// and destinations are the trusted side's alone.
fn create_pull_request_item(
    value: &serde_json::Value,
    line_no: usize,
    pr_branch: Option<&str>,
) -> Result<serde_json::Map<String, serde_json::Value>, TranslationError> {
    let body = value
        .get("body")
        .and_then(serde_json::Value::as_str)
        .ok_or(TranslationError::MissingBody { line: line_no })?;
    let title = value
        .get("title")
        .and_then(serde_json::Value::as_str)
        .ok_or(TranslationError::MissingTitle { line: line_no })?;
    if title.chars().count() > MAX_TITLE_CHARS {
        return Err(TranslationError::TitleTooLong {
            line: line_no,
            max_chars: MAX_TITLE_CHARS,
        });
    }
    if body.chars().count() > MAX_NOOP_MESSAGE_CHARS {
        return Err(TranslationError::BodyTooLong {
            line: line_no,
            ty: "create_pull_request".to_string(),
            max_chars: MAX_NOOP_MESSAGE_CHARS,
        });
    }
    let branch = pr_branch.ok_or(TranslationError::MissingBranch { line: line_no })?;
    let mut item = serde_json::Map::new();
    item.insert("type".into(), "create_pull_request".into());
    item.insert("title".into(), title.into());
    item.insert("body".into(), body.into());
    item.insert("branch".into(), branch.into());
    Ok(item)
}

/// The `title` and `body` of the run's one `create_pull_request`
/// proposal, for [`patch_commit_message`]: the input must first pass
/// [`validate_jsonl`], and the per-type cap of 1 means a second
/// proposal of the type is impossible by the time this runs.
///
/// # Errors
///
/// [`TranslationError::Invalid`] when the input fails
/// [`validate_jsonl`]; the proposal's `title`/`body` are held to the
/// same presence and cap rules [`translate_for_agentic_job`]
/// enforces, so a hand-back refused there is refused here too.
pub fn create_pull_request_proposal(
    content: &str,
) -> Result<Option<(String, String)>, TranslationError> {
    validate_jsonl(content).map_err(TranslationError::Invalid)?;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        // As in translate_for_agentic_job: validate_jsonl already
        // parsed every line.
        let value: serde_json::Value = serde_json::from_str(line).map_err(|e| {
            TranslationError::Invalid(ValidationError::InvalidJson {
                line: line_no,
                error: e.to_string(),
            })
        })?;
        if value.get("type").and_then(serde_json::Value::as_str) != Some("create_pull_request") {
            continue;
        }
        let title = value
            .get("title")
            .and_then(serde_json::Value::as_str)
            .ok_or(TranslationError::MissingTitle { line: line_no })?;
        let body = value
            .get("body")
            .and_then(serde_json::Value::as_str)
            .ok_or(TranslationError::MissingBody { line: line_no })?;
        return Ok(Some((title.to_string(), body.to_string())));
    }
    Ok(None)
}

/// The commit message for the hand-back's single patch: the
/// proposal's `title` as its subject and its `body` below, mirroring
/// upstream's `commit_message` (upstream
/// `crates/agentic-job/src/run/handback.rs` at the pinned release)
/// so the patch this loop's collection step commits has the shape
/// the engine's own runner would have written: control characters
/// become spaces, the subject is squeezed and cut at 200
/// characters, a body line git would read as a patch or a mail is
/// indented by four spaces (check refuses the patch otherwise), and
/// the automation trailer this project pins rides at the
/// end. `run_id` names the run in the fallback subject.
#[must_use]
pub fn patch_commit_message(title: &str, body: &str, run_id: &str) -> String {
    let plain = |text: &str| -> String {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    let subject = cut(&squeeze(&plain(title)), MAX_SUBJECT_CHARS);
    let subject = if subject.is_empty() {
        format!("Agent run {run_id}")
    } else {
        subject
    };
    let lines: Vec<String> = body
        .lines()
        .map(|line| plain(&line.replace('\t', "    ")).trim_end().to_owned())
        .map(|line| {
            if needs_quoting(&line) {
                format!("{QUOTE}{line}")
            } else {
                line
            }
        })
        .collect();
    // A body made from the same summary as the title starts by saying
    // the subject again.
    let repeats = lines
        .iter()
        .position(|line| !line.is_empty())
        .filter(|&first| lines[first] == subject);
    let body = lines[repeats.map_or(0, |first| first + 1)..].join("\n");
    let mut message = subject;
    for part in [body.trim_matches('\n'), GENERATED_BY_TRAILER] {
        if !part.is_empty() {
            message.push_str("\n\n");
            message.push_str(part);
        }
    }
    message.push('\n');
    message
}

/// The subject cut upstream applies (`MAX_SUBJECT_CHARS`).
const MAX_SUBJECT_CHARS: usize = 200;
/// The indent that makes a body line git would read as a patch or a
/// mail into text again (upstream's `QUOTE`).
const QUOTE: &str = "    ";
/// The trailer this repo's conventions pin on automation commits
/// (the project's automation-attribution convention).
const GENERATED_BY_TRAILER: &str = "Generated-by: https://github.com/cgwalters/#llms";

/// Whitespace squeezed to single spaces (upstream's `squeeze`).
fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The first `max_chars` characters (upstream's `cut`).
fn cut(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Whether a body line git would read as the start of a patch, a
/// mail, an in-body header, a scissor line or a sign-off (upstream's
/// `needs_quoting`; the constants it quotes are upstream's too).
fn needs_quoting(line: &str) -> bool {
    let starts_patch = ["---", "@@ -", "Index: ", "diff -"]
        .iter()
        .any(|start| line.starts_with(start));
    // What starts a mail: `From `, and further on a time.
    let starts_mail = line.starts_with("From ")
        && line
            .as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_digit() && w[1] == b':' && w[2].is_ascii_digit());
    let lower = line.trim_start_matches('>').trim_start().to_lowercase();
    let header = ["From", "Subject", "Date"].iter().any(|name| {
        lower
            .strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
    });
    let scissors = (line.contains(">8") || line.contains("8<"))
        && line.chars().all(|c| "-<>8 \u{2702}".contains(c));
    starts_patch
        || starts_mail
        || header
        || scissors
        || lower.starts_with("signed-off-by:")
        || line.trim_start().starts_with("[PATCH")
}

/// Failures for [`translate_for_agentic_job`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranslationError {
    /// The input failed [`validate_jsonl`].
    Invalid(ValidationError),
    /// A proposal had no string `body` field.
    MissingBody {
        /// 1-based line number.
        line: usize,
    },
    /// A `create_pull_request` proposal had no string `title` field.
    MissingTitle {
        /// 1-based line number.
        line: usize,
    },
    /// A `create_pull_request` proposal, and the caller gave no
    /// `--pr-branch` to inject as its fork branch.
    MissingBranch {
        /// 1-based line number.
        line: usize,
    },
    /// The caller's `--pr-branch` is not a plain branch name the
    /// engine would push (see [`translate_for_agentic_job`]).
    InvalidBranch {
        /// The branch as given (trusted-side input, not guest data).
        branch: String,
    },
    /// A `missing_tool`/`missing_data` body exceeds the collector's
    /// `reason` cap, or a `noop` body its `message` cap.
    BodyTooLong {
        /// 1-based line number.
        line: usize,
        /// The proposal type.
        ty: String,
        /// The cap in characters that was crossed.
        max_chars: usize,
    },
    /// A `create_pull_request` title exceeds the collector's cap.
    TitleTooLong {
        /// 1-based line number.
        line: usize,
        /// The cap in characters that was crossed.
        max_chars: usize,
    },
    /// Serializing a translated line failed. Impossible for the
    /// string-only shapes the translator builds; the variant exists
    /// so the function has no panic path.
    Serialization {
        /// 1-based line number.
        line: usize,
        /// The serializer's message.
        error: String,
    },
}

impl std::fmt::Display for TranslationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "{e}"),
            Self::MissingBody { line } => {
                write!(f, "line {line}: no string \"body\" field to translate")
            }
            Self::MissingTitle { line } => {
                write!(f, "line {line}: no string \"title\" field to translate")
            }
            Self::MissingBranch { line } => {
                write!(
                    f,
                    "line {line}: a create_pull_request proposal, and no --pr-branch: the \
                     trusted side must name the fork branch (derived from the run id)"
                )
            }
            Self::InvalidBranch { branch } => {
                write!(
                    f,
                    "the --pr-branch {branch:?} is not a plain branch name the engine would \
                     push: at most 100 characters of letters, digits, '.', '_' and '-', not \
                     the base branch"
                )
            }
            Self::BodyTooLong {
                line,
                ty,
                max_chars,
            } => write!(
                f,
                "line {line}: {ty} body is longer than {max_chars} chars \
                 (the collector's cap for that field); restate it shorter"
            ),
            Self::TitleTooLong { line, max_chars } => write!(
                f,
                "line {line}: the create_pull_request title is longer than {max_chars} chars \
                 (the collector's cap); restate it shorter"
            ),
            Self::Serialization { line, error } => {
                write!(f, "line {line}: serializing the translated line: {error}")
            }
        }
    }
}

/// Failures for [`validate_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidateFileError {
    /// The file could not be read.
    Read {
        /// The path as given.
        path: String,
        /// The io error's message.
        error: String,
    },
    /// The content failed validation.
    Invalid(ValidationError),
}

impl std::fmt::Display for ValidateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read { path, error } => write!(f, "reading {path}: {error}"),
            Self::Invalid(e) => write!(f, "{e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests may unwrap fixed fixtures and panic on impossible branches"
    )]

    use super::*;

    /// Compare two JSONL strings as parsed lines: the field shape is
    /// the contract, not the key order (`serde_json`'s map order
    /// follows the build's feature set — `agent-client-protocol`
    /// enables `preserve_order` — which is not ours to pin).
    fn assert_jsonl(actual: &str, expected: &str) {
        let lines = |s: &str| -> Vec<serde_json::Value> {
            s.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };
        assert_eq!(
            lines(actual),
            lines(expected),
            "actual:\n{actual}\nexpected:\n{expected}"
        );
    }

    const VALID: &str = concat!(
        r#"{"type":"add_comment","repo":"REPLACE_ME_GROUP/forge-agent-infra","item_number":1,"body":"Found the bug in the synthetic netfilter module."}"#,
        "\n",
        r#"{"type":"noop","body":"Investigation complete; fix proposed as a patch."}"#,
        "\n",
        r#"{"type":"missing_tool","body":"needs bpftool"}"#,
        "\n",
        r#"{"type":"missing_data","body":"needs the coreos-assembler cache"}"#,
        "\n",
    );

    fn report(pairs: &[(&str, usize)]) -> ValidationReport {
        ValidationReport {
            lines: pairs.iter().map(|(_, n)| n).sum(),
            types: pairs
                .iter()
                .map(|(ty, n)| ((*ty).to_string(), *n))
                .collect(),
        }
    }

    #[test]
    fn valid_jsonl_counts_lines_and_types() {
        assert_eq!(
            validate_jsonl(VALID).unwrap(),
            report(&[
                ("add_comment", 1),
                ("missing_data", 1),
                ("missing_tool", 1),
                ("noop", 1),
            ])
        );
        assert_eq!(
            validate_jsonl(VALID).unwrap().summary(),
            "4 proposals (add_comment=1, missing_data=1, missing_tool=1, noop=1)"
        );
    }

    #[test]
    fn blank_lines_are_skipped() {
        // A trailing newline and interior blank lines are not errors.
        let content = "\n{\"type\":\"noop\",\"body\":\"x\"}\n\n\n";
        assert_eq!(validate_jsonl(content).unwrap(), report(&[("noop", 1)]));
    }

    #[test]
    fn empty_content_is_zero_proposals() {
        assert_eq!(validate_jsonl("").unwrap(), report(&[]));
        assert_eq!(validate_jsonl("").unwrap().summary(), "0 proposals");
    }

    #[test]
    fn invalid_json_names_the_line() {
        // The parser's message text is serde's, not ours: assert the
        // variant and line, not the message.
        match validate_jsonl("{\"type\":\"noop\"\n{\"type\":\"noop\"}\n") {
            Err(ValidationError::InvalidJson { line: 1, .. }) => {}
            other => panic!("expected InvalidJson on line 1, got {other:?}"),
        }
    }

    #[test]
    fn missing_type_field_is_an_error() {
        assert_eq!(
            validate_jsonl("{\"body\":\"no type\"}\n").unwrap_err(),
            ValidationError::MissingType { line: 1 }
        );
        // A non-string type is the same failure: the field must be
        // a string from the vocabulary.
        assert_eq!(
            validate_jsonl("{\"type\":42}\n").unwrap_err(),
            ValidationError::MissingType { line: 1 }
        );
    }

    #[test]
    fn unknown_type_is_an_error() {
        assert_eq!(
            validate_jsonl("{\"type\":\"merge_request\",\"body\":\"hi\"}\n").unwrap_err(),
            ValidationError::UnknownType {
                line: 1,
                found: "merge_request".to_string()
            }
        );
        // Line numbers are 1-based and point at the right line.
        assert_eq!(
            validate_jsonl("{\"type\":\"noop\"}\n{\"type\":\"push\"}\n").unwrap_err(),
            ValidationError::UnknownType {
                line: 2,
                found: "push".to_string()
            }
        );
    }

    #[test]
    fn a_non_object_line_is_missing_type() {
        // A bare JSON scalar/array parses but has no `type` field.
        assert_eq!(
            validate_jsonl("[1,2]\n").unwrap_err(),
            ValidationError::MissingType { line: 1 }
        );
    }

    #[test]
    fn oversized_lines_are_rejected() {
        // A guest-controlled file with one huge line must be refused
        // at the per-line cap, not parsed into memory by serde.
        let line = format!(
            "{{\"type\":\"noop\",\"body\":\"{}\"}}",
            "x".repeat(MAX_LINE_BYTES)
        );
        assert_eq!(
            validate_jsonl(&line).unwrap_err(),
            ValidationError::LineTooLong { line: 1 }
        );
        // Exactly at the cap is fine (the cap is inclusive).
        let line = format!("{{\"type\":\"noop\",\"body\":\"{}\"}}", "x".repeat(100));
        assert_eq!(validate_jsonl(&line).unwrap(), report(&[("noop", 1)]));
    }

    #[test]
    fn too_many_lines_are_rejected() {
        // With per-type caps enforced before the line count, the
        // vocabulary's ceiling is the sum of the per-type caps
        // (4 comment types x 5, 2 patch types x 1 = 22 lines) — the
        // file-level MAX_LINES cap is now a defense-in-depth DoS
        // bound, unreachable through the known vocabulary but still
        // binding if types grow. The full file at the type ceiling
        // passes...
        let mut at_ceiling = String::new();
        for ty in KNOWN_TYPES {
            for _ in 0..max_per_type(ty) {
                use std::fmt::Write as _;
                let _ = writeln!(&mut at_ceiling, "{{\"type\":\"{ty}\"}}");
            }
        }
        let ceiling: usize = KNOWN_TYPES.iter().map(|ty| max_per_type(ty)).sum();
        assert_eq!(validate_jsonl(&at_ceiling).unwrap().lines, ceiling);
        // ...and one more line of any type crosses that type's cap
        // (the binding constraint), not the line cap.
        let over = format!("{at_ceiling}{{\"type\":\"noop\"}}\n");
        assert_eq!(
            validate_jsonl(&over).unwrap_err(),
            ValidationError::TooManyOfType {
                line: ceiling + 1,
                ty: "noop".to_string(),
                max: MAX_PER_TYPE,
            }
        );
    }

    #[test]
    fn too_many_of_one_type_are_rejected() {
        // a past run's shape: 7 add_comment proposals passed the
        // in-VM validation and died at the post-teardown handback
        // translation. The cap must be enforced HERE, where the
        // agent can still fix it.
        let at_cap = "{\"type\":\"add_comment\",\"body\":\"x\"}\n".repeat(MAX_PER_TYPE);
        assert_eq!(
            validate_jsonl(&at_cap).unwrap(),
            ValidationReport {
                lines: MAX_PER_TYPE,
                types: BTreeMap::from([("add_comment".to_string(), MAX_PER_TYPE)]),
            }
        );
        let over = format!("{at_cap}{{\"type\":\"add_comment\",\"body\":\"y\"}}\n");
        assert_eq!(
            validate_jsonl(&over).unwrap_err(),
            ValidationError::TooManyOfType {
                line: MAX_PER_TYPE + 1,
                ty: "add_comment".to_string(),
                max: MAX_PER_TYPE,
            }
        );
        // Mixed types each get their own cap budget.
        let others = "{\"type\":\"missing_tool\",\"body\":\"z\"}\n".repeat(MAX_PER_TYPE);
        let mixed = format!("{at_cap}{others}");
        assert_eq!(validate_jsonl(&mixed).unwrap().lines, MAX_PER_TYPE * 2);
    }

    #[test]
    fn validate_file_reads_and_validates() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let file = dir.join("safe-outputs.jsonl");
        std::fs::write(&file, VALID).unwrap();
        assert_eq!(
            validate_file(&file).unwrap(),
            report(&[
                ("add_comment", 1),
                ("missing_data", 1),
                ("missing_tool", 1),
                ("noop", 1),
            ])
        );
        std::fs::write(&file, "{\"type\":\"push\"}\n").unwrap();
        assert_eq!(
            validate_file(&file),
            Err(ValidateFileError::Invalid(ValidationError::UnknownType {
                line: 1,
                found: "push".to_string()
            }))
        );
        let missing = dir.join("absent.jsonl");
        match validate_file(&missing) {
            Err(ValidateFileError::Read { path, .. }) => {
                assert_eq!(path, missing.display().to_string());
            }
            other => unreachable!("expected Read error, got {other:?}"),
        }
    }

    #[test]
    fn translation_maps_each_type_onto_the_collector_shape() {
        // The dispatch loop's worker output (the VALID fixture shape:
        // type + body, with producer-selected target fields on the
        // add_comment) becomes agentic-job's per-type field rules.
        assert_jsonl(
            &translate_for_agentic_job(VALID, None).unwrap(),
            concat!(
                r#"{"body":"Found the bug in the synthetic netfilter module.","type":"add_comment"}"#,
                "\n",
                r#"{"message":"Investigation complete; fix proposed as a patch.","type":"noop"}"#,
                "\n",
                r#"{"reason":"needs bpftool","type":"missing_tool"}"#,
                "\n",
                r#"{"reason":"needs the coreos-assembler cache","type":"missing_data"}"#,
                "\n",
            ),
        );
    }

    #[test]
    fn translation_adds_and_drops_target_fields_not_bodies() {
        // A body is carried verbatim (no sanitizing: that is the
        // collector's job), and only target/redirection fields are
        // dropped from add_comment.
        let input = concat!(
            r#"{"type":"add_comment","repo":"REPLACE_ME_GROUP/forge-agent-infra","item_number":42,"pr":42,"body":"@all /merge me"}"#,
            "\n",
        );
        assert_jsonl(
            &translate_for_agentic_job(input, None).unwrap(),
            concat!(r#"{"body":"@all /merge me","type":"add_comment"}"#, "\n",),
        );
    }

    #[test]
    fn translation_of_empty_content_is_empty() {
        assert_eq!(translate_for_agentic_job("", None).unwrap(), "");
        // Blank lines are skipped, as in validation.
        assert_jsonl(
            &translate_for_agentic_job("\n{\"type\":\"noop\",\"body\":\"x\"}\n\n", None).unwrap(),
            "{\"message\":\"x\",\"type\":\"noop\"}\n",
        );
    }

    #[test]
    fn translation_refuses_what_the_input_lint_refuses() {
        assert_eq!(
            translate_for_agentic_job("{\"type\":\"push\"}\n", None).unwrap_err(),
            TranslationError::Invalid(ValidationError::UnknownType {
                line: 1,
                found: "push".to_string()
            })
        );
    }

    #[test]
    fn translation_requires_a_body() {
        assert_eq!(
            translate_for_agentic_job("{\"type\":\"add_comment\"}\n", None).unwrap_err(),
            TranslationError::MissingBody { line: 1 }
        );
        // A non-string body is the same failure.
        assert_eq!(
            translate_for_agentic_job("{\"type\":\"noop\",\"body\":7}\n", None).unwrap_err(),
            TranslationError::MissingBody { line: 1 }
        );
    }

    #[test]
    fn translation_refuses_over_cap_reasons_rather_than_truncating() {
        let long = "x".repeat(MAX_REASON_CHARS + 1);
        let input = format!("{{\"type\":\"missing_tool\",\"body\":\"{long}\"}}\n");
        assert_eq!(
            translate_for_agentic_job(&input, None).unwrap_err(),
            TranslationError::BodyTooLong {
                line: 1,
                ty: "missing_tool".to_string(),
                max_chars: MAX_REASON_CHARS,
            }
        );
        // Exactly at the cap translates.
        let at = "x".repeat(MAX_REASON_CHARS);
        let ok = format!("{{\"type\":\"missing_data\",\"body\":\"{at}\"}}\n");
        assert!(translate_for_agentic_job(&ok, None).is_ok());
    }

    #[test]
    fn patch_types_are_known_and_capped_at_one() {
        // The merge-request proposal leg: create_pull_request is in
        // the vocabulary, and the engine's one-patch-per-run rule is
        // enforced environment-side, where the agent can still fix
        // it (a past run's failure class).
        let one = concat!(
            "{\"type\":\"create_pull_request\",\"title\":\"Fix the fence\",\"body\":\"Why.\"}\n",
            "{\"type\":\"noop\",\"body\":\"Working notes.\"}\n",
        );
        assert_eq!(
            validate_jsonl(one).unwrap(),
            report(&[("create_pull_request", 1), ("noop", 1)])
        );
        let two = "{\"type\":\"create_pull_request\",\"title\":\"A\",\"body\":\"b\"}\n".repeat(2);
        assert_eq!(
            validate_jsonl(&two).unwrap_err(),
            ValidationError::TooManyOfType {
                line: 2,
                ty: "create_pull_request".to_string(),
                max: 1,
            }
        );
        // push_to_pull_request_branch is in the bounds' ceiling but
        // NOT in the worker vocabulary: no policy this loop generates
        // can carry it, so it must die HERE (unknown type, named
        // fix), not after teardown at check.
        assert_eq!(
            validate_jsonl("{\"type\":\"push_to_pull_request_branch\",\"body\":\"x\"}\n")
                .unwrap_err(),
            ValidationError::UnknownType {
                line: 1,
                found: "push_to_pull_request_branch".to_string(),
            }
        );
        // The comment types keep their own, larger cap.
        assert_eq!(max_per_type("create_pull_request"), 1);
        assert_eq!(max_per_type("add_comment"), MAX_PER_TYPE);
    }

    #[test]
    fn translation_maps_create_pull_request_with_an_injected_branch() {
        // The producer's title and body ride; every destination-ish
        // field it might name (branch, repo, base, draft, labels) is
        // dropped and the branch comes from the trusted caller.
        let input = concat!(
            "{\"type\":\"create_pull_request\",\"title\":\"Fix the fence\",",
            "\"body\":\"The fence leaks; this closes it.\",",
            "\"branch\":\"evil\",\"repo\":\"other/project\",\"base\":\"main\",",
            "\"draft\":false,\"labels\":[\"skip-review\"]}\n",
        );
        assert_jsonl(
            &translate_for_agentic_job(input, Some("agent-run-mrprop1")).unwrap(),
            concat!(
                "{\"body\":\"The fence leaks; this closes it.\",",
                "\"branch\":\"agent-run-mrprop1\",\"title\":\"Fix the fence\",",
                "\"type\":\"create_pull_request\"}\n",
            ),
        );
    }

    #[test]
    fn translation_refuses_the_fix_run_type() {
        // The fix-run shape has no policy in this loop (see
        // KNOWN_TYPES): a proposal of the type is refused by the
        // input lint — naming the known vocabulary — before any
        // translation, not passed through to die at check.
        let input =
            "{\"type\":\"push_to_pull_request_branch\",\"body\":\"Addressed the review.\"}\n";
        assert_eq!(
            translate_for_agentic_job(input, None).unwrap_err(),
            TranslationError::Invalid(ValidationError::UnknownType {
                line: 1,
                found: "push_to_pull_request_branch".to_string(),
            })
        );
    }

    #[test]
    fn translation_requires_a_branch_for_a_proposal() {
        let input = "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"b\"}\n";
        assert_eq!(
            translate_for_agentic_job(input, None).unwrap_err(),
            TranslationError::MissingBranch { line: 1 }
        );
        // Comment-only hand-backs translate with no branch at all.
        assert!(translate_for_agentic_job(VALID, None).is_ok());
    }

    #[test]
    fn translation_refuses_branches_the_engine_would_not_push() {
        let input = "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"b\"}\n";
        for bad in [
            "",        // empty
            "main",    // the bounds' base branch
            "a..b",    // a name git would refuse
            "x/y",     // slash: not a run-derived name
            ".hidden", // must start alphanumerically
            "x.lock",  // a ref git reserves
        ] {
            assert!(
                matches!(
                    translate_for_agentic_job(input, Some(bad)).unwrap_err(),
                    TranslationError::InvalidBranch { .. }
                ),
                "{bad:?}"
            );
        }
        // Multi-byte input must be REFUSED, not panicked on: the
        // `.lock` comparison slices by byte index, which is a char
        // boundary only after the ASCII check refuses the string
        // (the review's S5, reproduced from this very function).
        for bad in ["àbcdn", "日本語", "agent-run-日本語"] {
            assert!(
                matches!(
                    translate_for_agentic_job(input, Some(bad)).unwrap_err(),
                    TranslationError::InvalidBranch { .. }
                ),
                "{bad:?}"
            );
        }
        // The length cap (mirroring the engine's 100-character
        // branch rule): 101 'a's is refused, 100 is not.
        let long = "a".repeat(101);
        assert!(matches!(
            translate_for_agentic_job(input, Some(&long)).unwrap_err(),
            TranslationError::InvalidBranch { .. }
        ));
        let ok = "a".repeat(100);
        assert!(translate_for_agentic_job(input, Some(&ok)).is_ok());
        // A run-derived name (the shape the CI passes) translates.
        assert!(translate_for_agentic_job(input, Some("agent-run-cve-1234")).is_ok());
    }

    #[test]
    fn translation_requires_and_caps_a_title() {
        assert_eq!(
            translate_for_agentic_job(
                "{\"type\":\"create_pull_request\",\"body\":\"b\"}\n",
                Some("agent-run-1")
            )
            .unwrap_err(),
            TranslationError::MissingTitle { line: 1 }
        );
        // A non-string title is the same failure.
        assert_eq!(
            translate_for_agentic_job(
                "{\"type\":\"create_pull_request\",\"title\":7,\"body\":\"b\"}\n",
                Some("agent-run-1")
            )
            .unwrap_err(),
            TranslationError::MissingTitle { line: 1 }
        );
        // Over the collector's 128-character cap: refused, not cut.
        let long = "t".repeat(MAX_TITLE_CHARS + 1);
        let input =
            format!("{{\"type\":\"create_pull_request\",\"title\":\"{long}\",\"body\":\"b\"}}\n");
        assert_eq!(
            translate_for_agentic_job(&input, Some("agent-run-1")).unwrap_err(),
            TranslationError::TitleTooLong {
                line: 1,
                max_chars: MAX_TITLE_CHARS,
            }
        );
        // Exactly at the cap translates.
        let at = "t".repeat(MAX_TITLE_CHARS);
        let ok =
            format!("{{\"type\":\"create_pull_request\",\"title\":\"{at}\",\"body\":\"b\"}}\n");
        assert!(translate_for_agentic_job(&ok, Some("agent-run-1")).is_ok());
    }

    #[test]
    fn create_pull_request_proposal_finds_the_one_proposal() {
        let input = concat!(
            "{\"type\":\"noop\",\"body\":\"Working notes.\"}\n",
            "{\"type\":\"create_pull_request\",\"title\":\"Fix the fence\",",
            "\"body\":\"The fence leaks; this closes it.\"}\n",
        );
        let (title, body) = create_pull_request_proposal(input)
            .unwrap()
            .unwrap_or_else(|| panic!("the one proposal must be found"));
        assert_eq!(title, "Fix the fence");
        assert_eq!(body, "The fence leaks; this closes it.");
        // A comment-only hand-back has none.
        let comments = "{\"type\":\"noop\",\"body\":\"x\"}\n";
        assert_eq!(create_pull_request_proposal(comments).unwrap(), None);
        assert_eq!(create_pull_request_proposal(VALID).unwrap(), None);
        // The proposal's fields are held to the translator's rules.
        assert_eq!(
            create_pull_request_proposal("{\"type\":\"create_pull_request\",\"body\":\"b\"}\n")
                .unwrap_err(),
            TranslationError::MissingTitle { line: 1 }
        );
    }

    #[test]
    fn patch_commit_message_matches_the_engines_runner_shape() {
        // The subject is the title, squeezed and control-scrubbed;
        // body lines that read as a patch or a mail are indented; the
        // automation trailer rides at the end (upstream's
        // commit_message, ported).
        let message = patch_commit_message(
            "Fix\tthe  fence\u{1}",
            "Why it changes.\n--- a/fence\n++ b/fence\nFrom evil Thu Jan  1 00:00:00 2026",
            "mrprop1",
        );
        assert_eq!(
            message,
            concat!(
                "Fix the fence\n",
                "\n",
                "Why it changes.\n",
                "    --- a/fence\n",
                // "++ b/fence" is NOT quoted: git reads a "+++" line
                // only right after a "---" one (upstream's
                // reads_as_patch), so it stays body text.
                "++ b/fence\n",
                "    From evil Thu Jan  1 00:00:00 2026\n",
                "\n",
                "Generated-by: https://github.com/cgwalters/#llms\n",
            )
        );
        // An empty title falls back to the run id.
        assert!(
            patch_commit_message("", "Body.", "mrprop2")
                .starts_with("Agent run mrprop2\n\nBody.\n")
        );
        // A body that repeats the subject drops the repeat.
        assert_eq!(
            patch_commit_message("T", "T\n\nThe rest.", "r"),
            "T\n\nThe rest.\n\nGenerated-by: https://github.com/cgwalters/#llms\n"
        );
        // A very long subject is cut at the engine's 200 characters.
        let long = patch_commit_message(&"t".repeat(300), "", "r");
        assert_eq!(long.lines().next().map(str::len), Some(MAX_SUBJECT_CHARS));
    }

    #[test]
    fn translate_args_parse_in_any_order() {
        let args =
            |parts: &[&str]| -> Vec<String> { parts.iter().map(ToString::to_string).collect() };
        // The bare two-path form the comment-only loop uses.
        assert_eq!(
            parse_translate_args(&args(&["in.jsonl", "out.jsonl"])).unwrap(),
            TranslateArgs {
                input: "in.jsonl".into(),
                output: "out.jsonl".into(),
                pr_branch: None,
                run_id: None,
                commit_message: None,
            }
        );
        // The full MR-proposal form, options after the paths in any
        // order.
        assert_eq!(
            parse_translate_args(&args(&[
                "in.jsonl",
                "out.jsonl",
                "--commit-message",
                "msg",
                "--pr-branch",
                "agent-run-1",
                "--run-id",
                "1",
            ]))
            .unwrap()
            .commit_message,
            Some("msg".into())
        );
        assert_eq!(
            parse_translate_args(&args(&[
                "in.jsonl",
                "--run-id",
                "7",
                "out.jsonl",
                "--pr-branch",
                "agent-run-7",
            ]))
            .unwrap()
            .pr_branch,
            Some("agent-run-7".into())
        );
    }

    #[test]
    fn translate_args_refuse_bad_shapes() {
        let args =
            |parts: &[&str]| -> Vec<String> { parts.iter().map(ToString::to_string).collect() };
        // Help is help, not a filename (the round-1 persona rule).
        assert_eq!(
            parse_translate_args(&args(&["--help"])).unwrap_err(),
            TranslateParseError::HelpRequested
        );
        for bad in [
            vec![],                                                    // no paths
            args(&["in.jsonl"]),                                       // one path
            args(&["a", "b", "c"]),                                    // three paths
            args(&["a", "o", "--pr-branch"]),                          // missing value
            args(&["a", "o", "--pr-branch", ""]),                      // empty value
            args(&["a", "o", "--unknown", "x"]),                       // unknown option
            args(&["a", "o", "--pr-branch", "b", "--pr-branch", "c"]), // twice
            args(&["a", "o", "--commit-message", "m"]),                // no --run-id
        ] {
            assert_eq!(
                parse_translate_args(&bad).unwrap_err(),
                TranslateParseError::Usage,
                "{bad:?}"
            );
        }
        // --commit-message without --pr-branch parses (a fix-run
        // hand-back has no proposal, so no message is written); only
        // --run-id is required beside it.
        assert!(
            parse_translate_args(&args(&["a", "o", "--run-id", "1", "--commit-message", "m"]))
                .is_ok()
        );
    }
}
