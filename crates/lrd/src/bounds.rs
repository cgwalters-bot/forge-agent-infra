//! The checked-in safe-outputs bounds: the CALLER-OWNED ceiling every
//! run's output is held to (`.gitlab/agentic-job/bounds.toml`), parsed
//! here for the output-targets contract (docs/architecture.md).
//!
//! The file belongs to the ENGINE: `agentic-job policy --allow` reads
//! it and compiles the per-run policy, and the engine's check/apply
//! enforce that policy before any write. lrd parses the SAME bytes
//! for the SPEC-BOUNDARY cross-check — the egress-allowlist overlap
//! discipline applied to writes: the resolver refuses a spec whose
//! `outputs.targets` name a repository (or forge, or per-type count)
//! the ceiling does not admit, at generation time, so the run never
//! starts (docs/architecture.md, "The output-targets
//! contract"). The engine still enforces its own policy downstream;
//! this module is the early, offline refusal, never a second
//! enforcement authority — the admission semantics here mirror the
//! engine's (see [`glob_matches`]) so the two never disagree about
//! what the ceiling admits.
//!
//! Everything here is pure except [`OutputBounds::load`]; parsing is
//! serde over the subset the cross-check consumes, and unknown fields
//! in the file are ignored (the engine owns the full schema).

use std::collections::BTreeMap;
use std::path::Path;

/// Where the checked-in bounds live, relative to the repository
/// checkout root: every existing flow that resolves a spec (the CI
/// jobs, `lrd run`) runs from the checkout root, so the
/// default resolves; a spec that declares `outputs.targets` resolved
/// from anywhere else fails closed with the path named in the error.
pub const DEFAULT_BOUNDS_PATH: &str = ".gitlab/agentic-job/bounds.toml";

/// The forges an output target may name, mapped to the host the
/// bounds' `hosts` list carries. The engine's publishers are
/// GitLab's and GitHub's; the mapping is the contract's spelling of
/// "repositories on both forges are in scope for targets".
#[must_use]
pub fn forge_host(forge: &str) -> Option<&'static str> {
    match forge {
        "gitlab" => Some("gitlab.com"),
        "github" => Some("github.com"),
        _ => None,
    }
}

/// The parsed subset of the bounds file the output-targets contract
/// consumes: the host ceiling, the repository ceiling, the
/// whole-batch ceiling, and the per-forge per-type maxima.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputBounds {
    /// The `hosts` ceiling: the forges whose repositories may receive
    /// output.
    hosts: Vec<String>,
    /// The `repos` ceiling: glob patterns (`*` within one path
    /// segment, `**` anything, case-insensitive — the engine's
    /// semantics, see [`glob_matches`]).
    repos: Vec<String>,
    /// The `max_outputs` whole-batch ceiling.
    max_outputs: u32,
    /// Per-forge per-type maxima: `("gitlab", "add_comment") -> 5`
    /// from `[gitlab.outputs].add_comment.max`.
    type_maxima: BTreeMap<(String, String), u32>,
}

/// The serde shape of the bounds file: only the fields the
/// cross-check reads; everything else in the file is the engine's.
#[derive(serde::Deserialize)]
struct BoundsFile {
    hosts: Vec<String>,
    repos: Vec<String>,
    max_outputs: u32,
    #[serde(default)]
    gitlab: Option<ForgeSection>,
    #[serde(default)]
    github: Option<ForgeSection>,
}

/// One forge section (`[gitlab]` / `[github]`): the per-type output
/// maxima under its `outputs` table.
#[derive(serde::Deserialize)]
struct ForgeSection {
    #[serde(default)]
    outputs: BTreeMap<String, TypeBound>,
}

/// One per-type bound (`add_comment = { max = 5 }`); fields other
/// than `max` (e.g. `branches`) belong to the engine and are ignored.
#[derive(serde::Deserialize)]
struct TypeBound {
    max: u32,
}

impl OutputBounds {
    /// Parse the bounds file's text. A file that does not carry the
    /// subset (missing `hosts`/`repos`/`max_outputs`, a non-numeric
    /// or negative `max`) is an error, never a silent default: the
    /// ceiling must be legible to be a ceiling.
    ///
    /// # Errors
    ///
    /// A message naming the parse failure.
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: BoundsFile =
            toml::from_str(text).map_err(|e| format!("cannot parse the bounds file: {e}"))?;
        let mut type_maxima = BTreeMap::new();
        for (forge, section) in [("gitlab", file.gitlab), ("github", file.github)] {
            for (ty, bound) in section.into_iter().flat_map(|s| s.outputs) {
                type_maxima.insert((forge.to_string(), ty), bound.max);
            }
        }
        Ok(Self {
            hosts: file.hosts,
            repos: file.repos,
            max_outputs: file.max_outputs,
            type_maxima,
        })
    }

    /// Load and parse the bounds file at `path`.
    ///
    /// # Errors
    ///
    /// A message naming the read or parse failure (a missing file is
    /// named with the remedy, since the default path is
    /// checkout-root-relative).
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "cannot read the bounds file {} ({e}); the checked-in ceiling \
                 lives at {DEFAULT_BOUNDS_PATH} relative to the repository checkout \
                 root — run from the checkout root",
                path.display()
            )
        })?;
        Self::parse(&text)
    }

    /// Whether the bounds' `hosts` ceiling admits `host` (an exact,
    /// case-insensitive match — hosts are forge hostnames, not globs).
    #[must_use]
    pub fn admits_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Whether the bounds' `repos` ceiling admits `repo`: any pattern
    /// matching, with the engine's glob semantics.
    #[must_use]
    pub fn admits_repo(&self, repo: &str) -> bool {
        self.repos.iter().any(|p| glob_matches(p, repo))
    }

    /// The whole-batch ceiling (`max_outputs`).
    #[must_use]
    pub fn batch_max(&self) -> u32 {
        self.max_outputs
    }

    /// The `hosts` ceiling, verbatim, for diagnostics (a ceiling
    /// named in a refusal is a ceiling the spec author can go read).
    #[must_use]
    pub fn host_list(&self) -> &[String] {
        &self.hosts
    }

    /// The `repos` ceiling, verbatim, for diagnostics; see
    /// [`OutputBounds::host_list`].
    #[must_use]
    pub fn repo_list(&self) -> &[String] {
        &self.repos
    }

    /// The per-type ceiling for `ty` on `forge`, from the forge's
    /// `outputs` table; `None` when the bounds carry no such entry
    /// (the cross-check refuses a target of that type — fail-closed,
    /// never an assumed ceiling).
    #[must_use]
    pub fn type_max(&self, forge: &str, ty: &str) -> Option<u32> {
        self.type_maxima
            .get(&(forge.to_string(), ty.to_string()))
            .copied()
    }
}

/// Whether `pattern` matches `value` with the engine's repository
/// glob semantics: `*` is anything within one path segment, `**`
/// anything at all, every other character itself, and case is
/// ignored (forges ignore it in names). Mirrors agentic-job's `glob`
/// (`crates/safe-outputs/src/contract.rs`, the `glob_cased` compile)
/// so the resolver's cross-check admits exactly the repositories the
/// engine's policy compile would — a divergence would either refuse
/// a run the engine would admit (annoying) or, far worse, admit a
/// target the engine would refuse only after the run had already
/// spent its environment. (The mirror folds case in ASCII where the
/// engine compiles a Unicode `(?i)` — unreachable as a divergence:
/// [`is_output_repo_path`](crate::resolve::is_output_repo_path)
/// admits only ASCII repository paths, and the patterns are the
/// checked-in bounds' own.)
#[must_use]
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    fn matches(p: &[u8], v: &[u8]) -> bool {
        match p.first() {
            None => v.is_empty(),
            // `**` (and any longer run of stars): matches anything at
            // all, including `/`.
            Some(b'*') if p.get(1) == Some(&b'*') => {
                let mut rest = &p[1..];
                while rest.first() == Some(&b'*') {
                    rest = &rest[1..];
                }
                (0..=v.len()).any(|i| matches(rest, &v[i..]))
            }
            // A single `*`: anything within one path segment.
            Some(b'*') => {
                for i in 0..=v.len() {
                    if matches(&p[1..], &v[i..]) {
                        return true;
                    }
                    if v.get(i) == Some(&b'/') {
                        break;
                    }
                }
                false
            }
            Some(&c) => match v.first() {
                Some(&first) if c.eq_ignore_ascii_case(&first) => matches(&p[1..], &v[1..]),
                _ => false,
            },
        }
    }
    matches(pattern.as_bytes(), value.as_bytes())
}
