//! `lrd homegit`: the developer-owned configuration repo (prompts,
//! skills, agents, opencode tuning) materialized onto the dev VM
//! before the agent runs — the dispatch-time slice of the design
//! doc's "homegit: developer-owned configuration" section and
//! ROADMAP item 12.
//!
//! Contract (docs/agentic-dev-environment-design.md):
//!
//! - Homegit is an **input, never an authority**. The org ceiling
//!   intersects it: it can shrink and tune (drop model entries, add
//!   prompts/skills), never widen egress, never replace the
//!   bootstrap-written inference wiring. Here that merge rule is
//!   placement-shaped: homegit's `opencode/` subtree lands ALONGSIDE
//!   `~/.config/opencode/opencode.json` as symlinks, and a homegit
//!   `opencode/opencode.json` is a hard refusal — the compiler
//!   refuses, never silently ignores.
//! - **Pinned, not floating**: `AGENT_HOMEGIT_REF` may name a branch or
//!   tag (the default is the remote HEAD), but the clone script
//!   prints the RESOLVED commit SHA back to the dispatching job,
//!   which records it in the trace and the run artifacts.
//! - **No secrets in homegit, ever**: after clone, the file list is
//!   checked against secret shapes ([`is_secret_shaped`]) and any
//!   match fails the run. The check runs on the dispatching side
//!   (this module) over the list the clone script reports, so the
//!   policy stays in tested Rust; the VM-side script is mechanical.
//!   Residual (shape, not content): a symlink inside the tree can
//!   point anywhere — `git ls-files` reports names only — so the
//!   linked entries in `~/.config/opencode/` may be symlinks with
//!   arbitrary targets; the egress appliance bounds what such an
//!   entry can DO, not where it points.
//!   Residual (redirects): git smart-HTTP follows server redirects
//!   and re-sends the Authorization header to the redirect target;
//!   the URL allowlist gates only the initial URL. The squid egress
//!   allowlist on the VM is the actual boundary here.
//!
//! Credential flow (honest, because the appliance cannot serve it):
//! the appliance's squid allowlist already admits
//! `.gitlab.com` and `github.com` for git smart-HTTP, but
//! its forge-token injection is DISABLED until a TLS-terminating
//! forge proxy exists (see
//! [`crate::bootstrap::appliance::squid_conf`]). So the fallback is a
//! per-dispatch read-only token passed as a MASKED pipeline variable
//! (`AGENT_HOMEGIT_TOKEN`), read from the environment by `lrd
//! homegit clone-script` (never argv), embedded only into the
//! generated script's `http.extraHeader` via `GIT_CONFIG_*`
//! environment variables (never the remote URL — nothing secret
//! lands in `.git/config` — never argv, never a file on the VM), and
//! delivered over the base64-over-iap-ssh stdin channel. The
//! dispatching job captures the script in a shell variable it never
//! prints. Public repos work with no token at all.
//!
//! Testing contract (bootstrap module docs): no subprocesses, no
//! network. The unit-testable surface is the pure validation,
//! planning, and script-generation functions below; the VM-side
//! execution is verified by real environment runs.

use crate::bootstrap::appliance::validate_forge_token;
use crate::bootstrap::dev::PROXY_URL;

/// Forge hosts a homegit URL may point at — exactly the squid
/// allowlist's git-smart-HTTP entries
/// (`.gitlab.com`, `github.com`). A URL anywhere else is
/// refused before anything clones it: homegit must arrive through the
/// appliance proxy, and an arbitrary host would not.
pub const FORGE_HOSTS: [&str; 2] = ["gitlab.com", "github.com"];

/// Where the clone lands on the dev VM, relative to the seat's home
/// (`$LRD_SEAT_HOME` when the dispatching job sets it — the seat
/// slice's root-side-run/seat-side-placement split, see
/// [`clone_script`] — else `$HOME`): `~/.config/homegit`, the same
/// XDG tree opencode reads.
pub const HOMEGIT_DIR_REL: &str = ".config/homegit";

/// The opencode config dir on the dev VM (relative to `$HOME`): the
/// bootstrap writes `opencode.json` here; homegit's `opencode/`
/// subtree is symlinked in alongside it.
pub const OPENCODE_CONFIG_DIR_REL: &str = ".config/opencode";

/// The subdirectory of a homegit checkout whose entries are placed
/// into [`OPENCODE_CONFIG_DIR_REL`] (opencode's own layout: `skill/`,
/// `command/`, `agent/`, prompts, extra config files).
pub const OPENCODE_SOURCE_SUBDIR: &str = "opencode";

/// The one name in [`OPENCODE_SOURCE_SUBDIR`] that is a hard refusal:
/// the bootstrap-written `opencode.json` carries the inference
/// provider wiring (org ceiling ∩ homegit — homegit can shrink and
/// tune, never break the inference config).
pub const REFUSED_OPENCODE_ENTRY: &str = "opencode/opencode.json";

/// Whether `path` is the refused opencode entry in either form: the
/// file itself, OR a directory named `opencode/opencode.json/`
/// containing anything (a nested file reports as
/// `opencode/opencode.json/<file>`). The link step's `ln -sfn` would
/// unlink and replace the bootstrap-written regular file through
/// either form, so the check must be fail-closed on both.
fn is_refused_opencode_entry(path: &str) -> bool {
    path == REFUSED_OPENCODE_ENTRY
        || path
            .strip_prefix(REFUSED_OPENCODE_ENTRY)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Basenames that are secrets by shape, whatever directory they sit
/// in. `id_rsa` etc. also match as prefixes (`id_rsa.pub`,
/// id_ed25519-cert) — refusing a public key alongside is fail-closed
/// and cheap.
const SECRET_BASENAMES: [&str; 7] = [
    ".env",
    "secrets.env",
    ".git-credentials",
    ".netrc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
];

/// Basename prefixes that mark key material (covers `id_ed25519`,
/// `id_ed25519.pub`, `id_rsa-cert`, ...).
const SECRET_PREFIXES: [&str; 2] = ["id_rsa", "id_ed25519"];

/// Basename prefixes that mark dotenv-family secret files:
/// `.env.local`, `.env.production`, `.envrc`, a trackable `.env.`
/// or `.env ` (trailing dot/space) — the dotenv-flow family is
/// among the most common real secret filenames, and exact-match on
/// `.env` alone let all of them through.
const SECRET_BASENAME_PREFIXES: [&str; 2] = [".env", ".envrc"];

/// Filename suffixes that mark key/certificate material.
const SECRET_SUFFIXES: [&str; 5] = [".pem", ".key", ".p12", ".pfx", ".keystore"];

/// Validate a homegit URL: https only, one of the squid-allowlisted
/// forge hosts, no userinfo/query/fragment, a non-empty path, and no
/// character that could escape the single-quoted embedding in the
/// generated script.
///
/// # Errors
///
/// A message naming the violated rule (never any secret).
pub fn validate_homegit_url(url: &str) -> Result<(), String> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        "homegit URL must be https:// (no other scheme can transit the appliance proxy)".to_string()
    })?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let host = host_port
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !FORGE_HOSTS.contains(&host.as_str()) {
        return Err(format!(
            "homegit URL host '{host}' is not an allowlisted forge (one of {}); homegit must be readable through the appliance proxy",
            FORGE_HOSTS.join(", ")
        ));
    }
    if host_port.contains('@') {
        return Err(
            "homegit URL must not carry userinfo; credentials ride the token channel, not the URL"
                .to_string(),
        );
    }
    if path.len() <= 1 {
        return Err("homegit URL has no repository path".to_string());
    }
    if url.contains(['?', '#']) {
        return Err("homegit URL must not carry a query or fragment".to_string());
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '"' || c == '\\')
    {
        return Err(
            "homegit URL contains whitespace, quotes, or backslashes (not embeddable in the clone script)"
                .to_string(),
        );
    }
    if url.len() > 512 {
        return Err("homegit URL is implausibly long (>512 chars)".to_string());
    }
    Ok(())
}

/// Validate an optional ref (branch, tag, or commit SHA). Empty means
/// the remote's default branch (its HEAD). The same embedding rules
/// as the URL apply; `..` and leading `-` are refused so the value
/// can never be read as a path traversal or a git flag.
///
/// # Errors
///
/// A message naming the violated rule.
pub fn validate_homegit_ref(refspec: &str) -> Result<(), String> {
    if refspec.is_empty() {
        return Ok(());
    }
    if refspec.len() > 200 {
        return Err("homegit ref is implausibly long (>200 chars)".to_string());
    }
    if refspec.starts_with('-') || refspec.starts_with('/') || refspec.ends_with('/') {
        return Err("homegit ref must not start with '-' or '/' or end with '/'".to_string());
    }
    if refspec
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-')))
        || refspec.chars().any(char::is_whitespace)
    {
        return Err(
            "homegit ref may contain only [A-Za-z0-9._/-] (branch, tag, or commit SHA)".to_string(),
        );
    }
    if refspec.split('/').any(|c| c == "..") {
        return Err("homegit ref must not contain '..'".to_string());
    }
    Ok(())
}

/// Does this relative path (as `git ls-files` reports it) have the
/// SHAPE of a secret? Path-shape only — content scanning is future
/// work (see the design doc's corrected-claims discipline); the rule
/// is fail-closed on names key material and credential files are
/// known to wear.
#[must_use]
pub fn is_secret_shaped(path: &str) -> bool {
    let Some(name) = path.rsplit('/').next() else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    SECRET_BASENAMES.contains(&lower.as_str())
        || SECRET_PREFIXES.iter().any(|p| lower.starts_with(p))
        || SECRET_BASENAME_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
        || SECRET_SUFFIXES.iter().any(|s| lower.ends_with(s))
}

/// The verdict of [`check_tree`] on a homegit file list.
#[derive(Debug, PartialEq, Eq)]
pub struct HomegitCheck {
    /// Number of files examined.
    pub files: usize,
    /// The resolved commit SHA reported by the clone script, when the
    /// input carried the `HOMEGIT_RESOLVED_SHA` line (the pinning /
    /// audit record).
    pub resolved_sha: Option<String>,
}

/// Parse the clone script's report (the iap-ssh stdout the
/// dispatching job captured): `HOMEGIT_RESOLVED_SHA <sha>` and one
/// `HOMEGIT_FILE\t<path>` per tracked file. Other lines are ignored
/// (git writes progress to stderr, but stay robust to noise).
///
/// # Errors
///
/// Hard failure (the run fails) naming up to five offending paths if
/// any file is secret-shaped or the merge rule is violated — the
/// design contract: homegit with secrets, or a homegit
/// `opencode/opencode.json`, is refused, never silently ignored.
pub fn check_tree(report: &str) -> Result<HomegitCheck, String> {
    let mut files = 0;
    let mut resolved_sha = None;
    let mut violations: Vec<String> = Vec::new();
    for line in report.lines() {
        if let Some(sha) = line.strip_prefix("HOMEGIT_RESOLVED_SHA ") {
            if resolved_sha.is_none() {
                resolved_sha = Some(sha.trim().to_string());
            }
        } else if let Some(path) = line.strip_prefix("HOMEGIT_FILE\t") {
            files += 1;
            let path = path.trim_end_matches('\r');
            if is_secret_shaped(path) {
                violations.push(format!("{path} (secret shape)"));
            } else if is_refused_opencode_entry(path) {
                violations.push(format!(
                    "{path} (would clobber the bootstrap-written opencode.json; homegit can shrink and tune the inference config, never replace it — keep tuning in entries alongside it)"
                ));
            }
        }
    }
    if !violations.is_empty() {
        let shown: Vec<&str> = violations.iter().take(5).map(String::as_str).collect();
        let more = violations.len() - shown.len();
        let mut msg = format!(
            "homegit check refused {} file(s): {}",
            violations.len(),
            shown.join(", ")
        );
        if more > 0 {
            use std::fmt::Write as _;
            let _ = write!(msg, " (and {more} more)");
        }
        msg.push_str("; no secrets in homegit, ever — remove the file(s) and redispatch");
        return Err(msg);
    }
    Ok(HomegitCheck {
        files,
        resolved_sha,
    })
}

/// The git credential header value for a read token: HTTP Basic with
/// the fixed `oauth2` username (the form gitlab forges accept for git
/// smart-HTTP), base64-encoded in Rust so the token itself never
/// appears in the generated script as anything but the header value.
fn basic_auth_header(token: &str) -> String {
    use base64::Engine as _;
    format!(
        "Authorization: Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("oauth2:{token}"))
    )
}

/// The VM-side clone script (plain text; the dispatching job wraps it
/// in base64 for the iap-ssh stdin channel). Mechanical by design —
/// every policy decision lives in this module and runs on the
/// dispatching side; the script only transports bytes.
///
/// With `token`, the credential rides `GIT_CONFIG_*` environment
/// variables (env-only: never argv, never the remote URL, so nothing
/// secret is written into `.git/config` or the process table), and
/// the script text is then SECRET-BEARING: the caller must pipe it,
/// never print it. Without a token the clone is anonymous (public
/// repos).
///
/// The script prints the pinning/audit record to stdout:
/// `HOMEGIT_RESOLVED_SHA <sha>` and `HOMEGIT_FILE\t<path>` per
/// tracked file — the input [`check_tree`] consumes.
///
/// # Errors
///
/// Propagates URL/ref/token validation errors before any script is
/// produced.
pub fn clone_script(
    url: &str,
    refspec: Option<&str>,
    token: Option<&str>,
) -> Result<String, String> {
    validate_homegit_url(url)?;
    let refspec = refspec.unwrap_or("");
    validate_homegit_ref(refspec)?;
    let mut header_line = String::new();
    if let Some(token) = token {
        // Same embeddability rule as the appliance's forge token.
        validate_forge_token(token)?;
        header_line = format!(
            "export GIT_CONFIG_COUNT=1\n\
             export GIT_CONFIG_KEY_0=http.extraHeader\n\
             export GIT_CONFIG_VALUE_0='{}'\n",
            basic_auth_header(token)
        );
    }
    // fetch target: HEAD (the remote's default branch) or the given
    // ref — the init+fetch+checkout(FETCH_HEAD) shape handles branch,
    // tag, and full-SHA refs identically, and always yields a SHA we
    // can pin.
    let fetch_target = if refspec.is_empty() { "HEAD" } else { refspec };
    Ok(format!(
        concat!(
            "set -euo pipefail\n",
            "# lrd homegit clone: developer-owned config onto the dev VM.\n",
            "# Generated by `lrd homegit clone-script`; policy (URL allowlist,\n",
            "# secret-shape refusal, merge rules) lives in tested Rust on the\n",
            "# dispatching side (`lrd homegit check`).\n",
            "# Egress through the appliance proxy (this is not a login shell:\n",
            "# no profile.d, so the proxy env must be set here).\n",
            "export http_proxy={PROXY_URL}\n",
            "export https_proxy={PROXY_URL}\n",
            "export no_proxy=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev\n",
            "export NO_PROXY=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev\n",
            "# The seat slice (work item #16): the clone still runs ROOT-side\n",
            "# (the dispatching job pipes it over iap-ssh as the SSH login\n",
            "# user, keeping any token-bearing env out of the seat's process\n",
            "# table), but the tree must land in the SEAT's home — the agent\n",
            "# session's opencode reads it from there. The job exports\n",
            "# LRD_SEAT_HOME for the remote shell; unset (operator use), the\n",
            "# script falls back to $HOME exactly as before. Deliberately NOT\n",
            "# chowned to the seat: root-owned, world-readable homegit is\n",
            "# read-only config input for the seat, which cannot then rewrite\n",
            "# its own provenance.\n",
            "HOMEGIT_URL='{url}'\n",
            "SEAT_HOME=\"${{LRD_SEAT_HOME:-$HOME}}\"\n",
            "HOMEGIT_DIR=\"$SEAT_HOME/{HOMEGIT_DIR_REL}\"\n",
            "{HEADER}",
            "# Anonymous when no credential block precedes this line; the\n",
            "# credential, when present, is env-only (see the Rust docs).\n",
            "rm -rf \"$HOMEGIT_DIR\"\n",
            "mkdir -p \"$HOMEGIT_DIR\"\n",
            "git init -q \"$HOMEGIT_DIR\"\n",
            "git -C \"$HOMEGIT_DIR\" remote add origin \"$HOMEGIT_URL\"\n",
            "git -C \"$HOMEGIT_DIR\" fetch --depth 1 origin '{fetch_target}'\n",
            "git -C \"$HOMEGIT_DIR\" checkout -q --detach FETCH_HEAD\n",
            "# The pinning/audit record: what this run actually got.\n",
            "echo \"HOMEGIT_RESOLVED_SHA $(git -C \"$HOMEGIT_DIR\" rev-parse HEAD)\"\n",
            "git -C \"$HOMEGIT_DIR\" ls-files | sed 's/^/HOMEGIT_FILE\\t/'\n",
        ),
        PROXY_URL = PROXY_URL,
        url = url,
        HOMEGIT_DIR_REL = HOMEGIT_DIR_REL,
        HEADER = header_line,
        fetch_target = fetch_target,
    ))
}

/// The VM-side placement script: symlink homegit's `opencode/`
/// entries into `~/.config/opencode/`, alongside (never over) the
/// bootstrap-written `opencode.json`. Org ceiling ∩ homegit in
/// placement form: homegit files land next to the inference config;
/// the one clobbering name was already refused by [`check_tree`].
#[must_use]
pub fn link_script() -> &'static str {
    concat!(
        "set -euo pipefail\n",
        "# lrd homegit link: merge homegit's opencode/ subtree into the\n",
        "# opencode config dir. Symlinks (not copies) so the checkout stays\n",
        "# the single source of truth; the bootstrap-written inference\n",
        "# config is never touched — `lrd homegit check` refused the one\n",
        "# entry that would collide. Same seat-home override as the clone\n",
        "# script: the links must land in the SEAT's config dir (the agent\n",
        "# session's HOME), while the script itself runs root-side.\n",
        "SEAT_HOME=\"${LRD_SEAT_HOME:-$HOME}\"\n",
        "SRC=\"$SEAT_HOME/.config/homegit/opencode\"\n",
        "DST=\"$SEAT_HOME/.config/opencode\"\n",
        "if [ -d \"$SRC\" ]; then\n",
        "  mkdir -p \"$DST\"\n",
        "  for entry in \"$SRC\"/*; do\n",
        "    [ -e \"$entry\" ] || continue\n",
        "    name=\"$(basename \"$entry\")\"\n",
        "    ln -sfn \"$entry\" \"$DST/$name\"\n",
        "  done\n",
        "fi\n",
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]

    use super::*;

    const GH_URL: &str = "https://github.com/example-user/homegit";
    const COM_URL: &str = "https://gitlab.com/example-user/homegit";

    #[test]
    fn url_validation_accepts_only_allowlisted_forges() {
        for ok in [
            GH_URL,
            COM_URL,
            "https://github.com/example-user/homegit.git",
        ] {
            assert!(validate_homegit_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://gitlab.com/example-user/homegit",
            "https://gitlab.example.org/example-user/homegit",
            "https://evil.com/gitlab.com/example-user/homegit",
            "https://user@gitlab.com/example-user/homegit",
            "https://gitlab.com",
            "https://gitlab.com/",
            "https://gitlab.com/example-user/homegit?x=1",
            "https://gitlab.com/example-user/homegit#frag",
            "https://gitlab.com/walt ers/homegit",
            "https://gitlab.com/example-user/home'git",
            "",
        ] {
            assert!(validate_homegit_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn url_validation_error_names_the_rule() {
        let err = validate_homegit_url("https://example.org/x/y").unwrap_err();
        assert!(err.contains("not an allowlisted forge"), "{err}");
        let err = validate_homegit_url("http://gitlab.com/x/y").unwrap_err();
        assert!(err.contains("https"), "{err}");
    }

    #[test]
    fn ref_validation_accepts_branches_tags_and_shas() {
        for ok in [
            "",
            "main",
            "refs/heads/topic-1",
            "v1.2.3",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert!(validate_homegit_ref(ok).is_ok(), "{ok}");
        }
        for bad in [
            "--upload-pack",
            "../escape",
            "a b",
            "a'b",
            "a\nb",
            "-x",
            "/leading",
            "trailing/",
        ] {
            assert!(validate_homegit_ref(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn secret_shapes_match_by_basename_prefix_and_suffix() {
        for hit in [
            ".env",
            "secrets.env",
            "config/.env",
            "opencode/.env",
            "id_rsa",
            "keys/id_rsa",
            "id_rsa.pub",
            "id_ed25519",
            "id_ed25519-cert",
            "server.pem",
            "a/b/c/server.pem",
            "ca.key",
            "bundle.p12",
            "store.pfx",
            "java.keystore",
            ".git-credentials",
            "home/.netrc",
        ] {
            assert!(is_secret_shaped(hit), "{hit}");
        }
        for miss in [
            "AGENTS.md",
            "opencode/skill/review/skill.md",
            "opencode.json",
            "environment",
            "README.md",
            "notes.txt",
            "penmont.md",
            "dotEnv.md",
            "key-notes.md",
        ] {
            assert!(!is_secret_shaped(miss), "{miss}");
        }
        // Fail-closed by prefix: anything named id_rsa*/id_ed25519* is
        // refused, including benign suffixed names.
        for hit in ["id_rsa_escaping.md", "id_ed25519_old"] {
            assert!(is_secret_shaped(hit), "{hit}");
        }
        // The dotenv-flow family: exact `.env` alone let these
        // through, and they are among the most common real secret
        // filenames. Includes the trackable trailing-dot/space forms.
        for hit in [
            ".env.local",
            ".env.production",
            ".envrc",
            "config/.env.staging",
            ".env.",
            ".env ",
        ] {
            assert!(is_secret_shaped(hit), "{hit}");
        }
    }

    #[test]
    fn check_tree_accepts_a_clean_report_and_records_the_pin() {
        let report = "cloning into ...\n\
                      HOMEGIT_RESOLVED_SHA 0123456789abcdef0123456789abcdef01234567\n\
                      HOMEGIT_FILE\tAGENTS.md\n\
                      HOMEGIT_FILE\topencode/skill/review/skill.md\r\n";
        let check = check_tree(report).unwrap();
        assert_eq!(check.files, 2);
        assert_eq!(
            check.resolved_sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn check_tree_refuses_secret_shapes_naming_the_paths() {
        let report = "HOMEGIT_RESOLVED_SHA abc\n\
                      HOMEGIT_FILE\tAGENTS.md\n\
                      HOMEGIT_FILE\topencode/secrets.env\n\
                      HOMEGIT_FILE\tkeys/id_rsa\n";
        let err = check_tree(report).unwrap_err();
        assert!(err.contains("opencode/secrets.env"), "{err}");
        assert!(err.contains("keys/id_rsa"), "{err}");
        assert!(err.contains("no secrets in homegit"), "{err}");
        // Not the secret itself, and not the clean file.
        assert!(!err.contains("AGENTS.md"), "{err}");
    }

    #[test]
    fn check_tree_caps_the_violation_list() {
        let mut report = String::new();
        for i in 0..9 {
            use std::fmt::Write as _;
            let _ = writeln!(report, "HOMEGIT_FILE\tdir{i}/creds.pem");
        }
        let err = check_tree(&report).unwrap_err();
        assert!(err.contains("refused 9 file(s)"), "{err}");
        assert!(err.contains("and 4 more"), "{err}");
        assert!(err.contains("dir0/creds.pem"), "{err}");
        assert!(!err.contains("dir8"), "{err}");
    }

    #[test]
    fn check_tree_refuses_the_opencode_json_clobber() {
        let report = "HOMEGIT_RESOLVED_SHA abc\n\
                      HOMEGIT_FILE\topencode/opencode.json\n";
        let err = check_tree(report).unwrap_err();
        assert!(err.contains("opencode/opencode.json"), "{err}");
        assert!(err.contains("bootstrap-written opencode.json"), "{err}");
    }

    #[test]
    fn check_tree_refuses_the_opencode_json_clobber_in_directory_form() {
        // A DIRECTORY named opencode/opencode.json/ reports its
        // contents as opencode/opencode.json/<file>, which an
        // exact-path comparison let through; the link step's
        // `ln -sfn` would then unlink and replace the bootstrap
        // regular file through the directory's entry. Both forms
        // must be refused — fail-closed on the merge rule.
        let report = "HOMEGIT_RESOLVED_SHA abc\n\
                      HOMEGIT_FILE\topencode/opencode.json/inner.json\n";
        let err = check_tree(report).unwrap_err();
        assert!(err.contains("opencode/opencode.json/inner.json"), "{err}");
        assert!(err.contains("bootstrap-written opencode.json"), "{err}");
    }

    #[test]
    fn clone_script_is_anonymous_without_a_token() {
        let script = clone_script(GH_URL, Some("main"), None).unwrap();
        assert!(
            script.contains(&format!("HOMEGIT_URL='{GH_URL}'")),
            "{script}"
        );
        assert!(script.contains("fetch --depth 1 origin 'main'"), "{script}");
        assert!(script.contains("HOMEGIT_RESOLVED_SHA"), "{script}");
        assert!(script.contains("HOMEGIT_FILE"), "{script}");
        // No credential plumbing at all in the anonymous form.
        assert!(!script.contains("GIT_CONFIG"), "{script}");
        assert!(!script.contains("Authorization"), "{script}");
        // Egress only through the appliance proxy.
        assert!(
            script.contains(&format!("export http_proxy={PROXY_URL}")),
            "{script}"
        );
        // The seat-home override (work item #16): the tree lands in
        // the SEAT's home when the dispatching job exports
        // LRD_SEAT_HOME, and in $HOME (the operator behavior)
        // otherwise. Pinned because the drift would be silent — a
        // spec-less script would clone into root's home and the
        // dropped session would never see the config.
        assert!(
            script.contains("HOMEGIT_DIR=\"$SEAT_HOME/.config/homegit\""),
            "{script}"
        );
        assert!(
            script.contains("SEAT_HOME=\"${LRD_SEAT_HOME:-$HOME}\""),
            "{script}"
        );
        // Default ref: the remote's HEAD.
        let script = clone_script(GH_URL, None, None).unwrap();
        assert!(script.contains("fetch --depth 1 origin 'HEAD'"), "{script}");
    }

    #[test]
    fn clone_script_carries_the_token_env_only() {
        let script = clone_script(COM_URL, None, Some("glpat-abc123")).unwrap();
        // Env-only credential: GIT_CONFIG_* exports, never the remote
        // URL (nothing secret lands in .git/config), never argv.
        assert!(script.contains("export GIT_CONFIG_COUNT=1"), "{script}");
        assert!(
            script.contains("export GIT_CONFIG_KEY_0=http.extraHeader"),
            "{script}"
        );
        assert!(
            script.contains("export GIT_CONFIG_VALUE_0='Authorization: Basic "),
            "{script}"
        );
        // The token itself never appears: only its base64 Basic form.
        assert!(!script.contains("glpat-abc123"), "{script}");
        assert!(!script.contains("oauth2:"), "{script}");
        // And the URL stays credential-free.
        assert!(
            script.contains(&format!("HOMEGIT_URL='{COM_URL}'")),
            "{script}"
        );
    }

    #[test]
    fn clone_script_refuses_bad_inputs_before_producing_anything() {
        assert!(clone_script("https://evil.com/x/y", None, None).is_err());
        assert!(clone_script(GH_URL, Some("--upload-pack=x"), None).is_err());
        assert!(clone_script(GH_URL, None, Some("has space")).is_err());
        assert!(clone_script(GH_URL, None, Some("has\"quote")).is_err());
    }

    #[test]
    fn basic_auth_header_is_the_gitlab_smart_http_form() {
        use base64::Engine as _;
        let header = basic_auth_header("tok");
        let b64 = header.strip_prefix("Authorization: Basic ").unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
            b"oauth2:tok"
        );
    }

    #[test]
    fn link_script_places_alongside_without_clobbering() {
        let script = link_script();
        assert!(script.contains(".config/homegit/opencode"), "{script}");
        assert!(script.contains(".config/opencode"), "{script}");
        assert!(script.contains("ln -sfn"), "{script}");
        // The seat-home override, same as the clone script: the links
        // land in the SEAT's config dir (the dropped session's
        // HOME), while the script itself runs root-side.
        assert!(
            script.contains("SEAT_HOME=\"${LRD_SEAT_HOME:-$HOME}\""),
            "{script}"
        );
        assert!(
            script.contains("SRC=\"$SEAT_HOME/.config/homegit/opencode\""),
            "{script}"
        );
        assert!(
            script.contains("DST=\"$SEAT_HOME/.config/opencode\""),
            "{script}"
        );
        // It must never write opencode.json itself (the collision was
        // refused upstream, and the link loop only names entries from
        // the homegit subtree).
        assert!(!script.contains("opencode.json"), "{script}");
    }
}
