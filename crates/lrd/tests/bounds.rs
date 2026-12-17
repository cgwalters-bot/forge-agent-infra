//! Integration tests for `lrd::bounds`: the checked-in safe-outputs
//! ceiling (`.gitlab/agentic-job/bounds.toml`) as the output-targets
//! contract's boundary — the parsed subset, the engine's repository
//! glob semantics, and the fail-closed cross-check. The REAL
//! checked-in file is parsed by these tests (the source-reading pin
//! pattern from tests/artifact.rs), so a bounds change that breaks
//! the subset the resolver consumes fails here, not mid-dispatch.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::PathBuf;

use lrd::bounds::{self, OutputBounds};
use lrd::resolve::{self, ValidatedSpec};

/// The repository checkout root, where the checked-in bounds live.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The REAL checked-in bounds file.
fn real_bounds() -> OutputBounds {
    OutputBounds::load(&repo_root().join(bounds::DEFAULT_BOUNDS_PATH)).unwrap()
}

/// A validated spec whose output targets are set directly (the
/// resolver's pure cross-check entry point; the field-level
/// validation is exercised in tests/resolve.rs).
fn spec_with_targets(targets: Vec<resolve::OutputTarget>) -> ValidatedSpec {
    let mut spec = base_spec();
    spec.output_targets = targets;
    spec
}

/// The minimal validated-spec skeleton the cross-check reads (the
/// targets alone matter; the other fields are inert for it).
fn base_spec() -> ValidatedSpec {
    let json: serde_json::Value = serde_json::from_str(MINIMAL_SPEC).unwrap();
    resolve::validate(&json, "mr1-p2").unwrap()
}

/// A spec JSON with no `outputs` at all: every field the cross-check
/// ignores, one of each it requires.
const MINIMAL_SPEC: &str = r#"{
  "schema_version": 0,
  "name": "ssh-poc",
  "egress": { "mode": "get-proxy", "allowlist": [], "dns": "appliance-only" },
  "gcp": { "project": "REPLACE_ME_PROJECT", "region": "us-east1", "zone": "us-east1-b" },
  "instances": {
    "dev": {
      "machine_type": "e2-small",
      "image": { "project": "rhel-cloud", "family": "rhel-9" }
    },
    "target-1": {
      "machine_type": "n2-standard-2",
      "image": { "project": "rhel-cloud", "family": "rhel-9" },
      "disk_gb": 50
    }
  }
}"#;

/// One output target, for the cross-check tests.
fn target(forge: &str, repo: &str, comments: u64, mrs: u64) -> resolve::OutputTarget {
    resolve::OutputTarget {
        forge: forge.to_string(),
        repo: repo.to_string(),
        max_comments: comments,
        max_merge_requests: mrs,
    }
}

// --- the real checked-in file ---

#[test]
fn the_checked_in_bounds_parse_to_the_documented_ceiling() {
    // THE pin: the file the engine's policy compile reads is the
    // file the resolver's cross-check reads, and the subset the
    // contract consumes parses to exactly the values the docs quote
    // (docs/architecture.md's quota table). A reviewed
    // change to the ceiling updates this test with it.
    let bounds = real_bounds();
    assert_eq!(
        bounds.host_list(),
        ["gitlab.com", "github.com"],
        "hosts: the bounds' forge ceiling"
    );
    // The repos ceiling: the dispatching repo plus the users/*
    // namespace depths (bounds.toml's own comment). Every entry is a
    // REPLACE_ME placeholder — the public checked-in ceiling admits
    // nothing real by construction.
    assert_eq!(
        bounds.repo_list(),
        [
            "REPLACE_ME_GROUP/forge-agent-infra",
            "REPLACE_ME_GROUP/users/*",
            "REPLACE_ME_GROUP/users/*/*",
            "REPLACE_ME_GROUP/users/*/*/*",
        ]
    );
    assert_eq!(bounds.batch_max(), 10, "max_outputs: the whole-batch cap");
    assert_eq!(bounds.type_max("gitlab", "add_comment"), Some(5));
    assert_eq!(bounds.type_max("gitlab", "create_pull_request"), Some(1));
    assert_eq!(bounds.type_max("github", "add_comment"), Some(5));
    assert_eq!(bounds.type_max("github", "create_pull_request"), Some(1));
    // The write-nothing bookkeeping types every narrowed policy
    // request keeps naming (the note flow's --outputs): a bounds edit
    // dropping one fails HERE, offline — not at the dispatched run's
    // policy compile, post-provision.
    for forge in ["gitlab", "github"] {
        assert!(
            ["noop", "missing_tool", "missing_data"]
                .iter()
                .all(|ty| bounds.type_max(forge, ty).is_some()),
            "the bookkeeping types must stay in [{forge}.outputs]"
        );
    }
    // The engine requires max = 1 for the patch types ("a run hands
    // back one patch"); the bounds' create_pull_request value is
    // pinned to it so a ceiling bump cannot silently widen what the
    // environment-side vocabulary caps at one.
    assert_eq!(
        bounds.type_max("gitlab", "create_pull_request"),
        Some(u32::try_from(lrd::safe_outputs::MAX_PATCH_PER_TYPE).unwrap())
    );
    // The comment-type ceiling matches the environment-side
    // validator's per-type cap: the two halves of the contract quote
    // the same number (MAX_PER_TYPE's provenance comment).
    assert_eq!(
        bounds.type_max("gitlab", "add_comment"),
        Some(u32::try_from(lrd::safe_outputs::MAX_PER_TYPE).unwrap())
    );
    // The GitHub section carries the same ceilings as the GitLab
    // one: the checked-in example is forge-agnostic by construction.
    assert_eq!(
        bounds.type_max("github", "add_comment"),
        Some(u32::try_from(lrd::safe_outputs::MAX_PER_TYPE).unwrap())
    );
    assert_eq!(
        bounds.type_max("github", "create_pull_request"),
        Some(u32::try_from(lrd::safe_outputs::MAX_PATCH_PER_TYPE).unwrap())
    );
}

#[test]
fn the_tracker_demo_repo_is_within_the_real_ceiling() {
    // A users/*-shaped example target sits inside the bounds'
    // repos ceiling, so the output-targets path is exercised against
    // the same shapes the ceiling admits.
    let bounds = real_bounds();
    let repo = "REPLACE_ME_GROUP/users/example-user/tracker";
    assert!(bounds.admits_repo(repo));
    assert!(bounds.admits_host("gitlab.com"));
    resolve::validate_output_targets(
        &spec_with_targets(vec![target("gitlab", repo, 1, 1)]),
        &bounds,
    )
    .unwrap();
}

// --- the glob semantics (the engine's, mirrored) ---

#[test]
fn repo_globs_match_one_segment_stars_only() {
    // `*` stays within one path segment; `**` crosses; case is
    // ignored; every other character is itself. These mirror the
    // engine's `glob` (crates/safe-outputs/src/contract.rs) — the
    // shapes here are the ones the bounds' own patterns use, plus
    // the near-misses that would silently widen if `*` crossed `/`.
    let cases: &[(&str, &str, bool)] = &[
        ("users/*", "users/example-user", true),
        ("users/*", "users/example-user/rpms/example-project", false),
        ("users/*/*", "users/example-user/rpms", true),
        ("users/*/*", "users/example-user", false),
        (
            "users/*/*/*",
            "users/example-user/rpms/example-project",
            true,
        ),
        ("users/**", "users/example-user/rpms/example-project", true),
        ("a/b", "a/b", true),
        ("a/b", "a/b/c", false),
        ("a/b", "a/c", false),
        ("a/*", "a/", true),
        ("USERS/*", "users/ExampleUser", true),
        ("users/*", "users/", true),
        ("users/*", "users", false),
    ];
    for (pattern, value, expected) in cases {
        assert_eq!(
            bounds::glob_matches(pattern, value),
            *expected,
            "{pattern:?} vs {value:?}"
        );
    }
}

// --- the fail-closed cross-check ---

#[test]
fn an_out_of_bounds_repo_is_refused_with_the_ceiling_named() {
    let bounds = real_bounds();
    let e = resolve::validate_output_targets(
        &spec_with_targets(vec![target("gitlab", "someone-else/their-repo", 1, 1)]),
        &bounds,
    )
    .unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    let msg = e.message();
    assert!(msg.contains("outside the bounds' repos ceiling"), "{msg}");
    // The ceiling is NAMED in the refusal: the spec author can go
    // read exactly what the bounds admit.
    assert!(msg.contains("users/*"), "{msg}");
    assert!(
        msg.contains(bounds::DEFAULT_BOUNDS_PATH),
        "the remedy names the checked-in file: {msg}"
    );
}

#[test]
fn a_forge_outside_hosts_is_refused() {
    // The checked-in ceiling admits both forges, so the hosts leg is
    // exercised against a synthetic one-host ceiling: a forge whose
    // host the bounds do not carry fails the hosts check first.
    let bounds = OutputBounds::parse(
        "hosts = [\"gitlab.com\"]\nrepos = [\"example/repo\"]\nmax_outputs = 10\n\
         [gitlab.outputs]\nadd_comment = { max = 5 }\n",
    )
    .unwrap_or_else(|e| panic!("the synthetic ceiling parses: {e}"));
    let e = resolve::validate_output_targets(
        &spec_with_targets(vec![target("github", "example-org/agent-board", 1, 1)]),
        &bounds,
    )
    .unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    let msg = e.message();
    assert!(msg.contains("outside the bounds' hosts ceiling"), "{msg}");
    assert!(msg.contains("github.com"), "{msg}");
}

#[test]
fn a_constraint_above_the_per_type_ceiling_is_refused_as_widening() {
    // The spec may only NARROW within the ceiling: a max_comments
    // above the bounds' add_comment maximum (5) is a widening
    // attempt, refused with the value and the remedy — never a
    // silent clamp to the ceiling.
    let bounds = real_bounds();
    let e = resolve::validate_output_targets(
        &spec_with_targets(vec![target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            6,
            1,
        )]),
        &bounds,
    )
    .unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    let msg = e.message();
    assert!(msg.contains("max_comments 6"), "{msg}");
    assert!(msg.contains("maximum 5"), "{msg}");
    assert!(msg.contains("only narrow"), "{msg}");

    // The merge-request ceiling is 1 (one patch per run, the
    // engine's own rule): max_merge_requests 2 is refused.
    let e = resolve::validate_output_targets(
        &spec_with_targets(vec![target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            1,
            2,
        )]),
        &bounds,
    )
    .unwrap_err();
    assert!(
        e.message().contains("max_merge_requests 2"),
        "{}",
        e.message()
    );

    // At the ceiling exactly: admitted (the ceiling is the ceiling,
    // not the ceiling minus one).
    resolve::validate_output_targets(
        &spec_with_targets(vec![target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            5,
            1,
        )]),
        &bounds,
    )
    .unwrap();
}

#[test]
fn every_declared_target_is_checked_even_unconsumed_ones() {
    // The current loop compiles ONE policy for ONE repo, but the
    // cross-check validates EVERY declared entry: a spec smuggling
    // an out-of-bounds second target is refused even when the first
    // would have satisfied the run.
    let bounds = real_bounds();
    let e = resolve::validate_output_targets(
        &spec_with_targets(vec![
            target(
                "gitlab",
                "REPLACE_ME_GROUP/users/example-user/tracker",
                1,
                1,
            ),
            target("gitlab", "elsewhere/other", 1, 1),
        ]),
        &bounds,
    )
    .unwrap_err();
    assert!(e.message().contains("elsewhere/other"), "{}", e.message());
}

#[test]
fn an_empty_declaration_needs_no_bounds() {
    // The pre-contract behavior, unchanged: a spec with no declared
    // targets skips the ceiling read entirely (the resolver wires
    // this; the cross-check itself is a no-op on an empty list).
    let bounds = real_bounds();
    resolve::validate_output_targets(&spec_with_targets(Vec::new()), &bounds).unwrap();
}

// --- the parse discipline ---

#[test]
fn a_malformed_bounds_file_is_an_error_never_a_default() {
    for bad in [
        "",
        "hosts = []",
        "hosts = [\"gitlab.com\"]\nrepos = []",
        // max_outputs must be a plain non-negative integer.
        "hosts = [\"gitlab.com\"]\nrepos = []\nmax_outputs = -1",
        "hosts = [\"gitlab.com\"]\nrepos = []\nmax_outputs = \"ten\"",
        // A per-type max must be a number.
        "hosts = [\"gitlab.com\"]\nrepos = []\nmax_outputs = 10\n[gitlab.outputs]\nadd_comment = { max = \"five\" }",
    ] {
        let e = OutputBounds::parse(bad).unwrap_err();
        assert!(e.contains("cannot parse the bounds file"), "{bad:?}: {e}");
    }
    // The subset ignores the engine's other fields (push_repo,
    // branches, protected, ...) — the engine owns the full schema.
    let ok = OutputBounds::parse(
        "hosts = [\"gitlab.com\"]\nrepos = [\"a/b\"]\nmax_outputs = 10\nbases = [\"main\"]\n\
         [gitlab]\npush_repo = \"fork/repo\"\n[gitlab.outputs]\n\
         add_comment = { max = 5 }\n\
         push_to_pull_request_branch = { max = 1, branches = [\"agent-run-*\"] }",
    )
    .unwrap();
    assert_eq!(ok.type_max("gitlab", "add_comment"), Some(5));
    assert_eq!(
        ok.type_max("gitlab", "push_to_pull_request_branch"),
        Some(1)
    );
    assert_eq!(ok.batch_max(), 10);
    assert!(ok.admits_repo("a/b"));
}

#[test]
fn a_missing_bounds_file_names_the_remedy() {
    let e = OutputBounds::load(std::path::Path::new("/nonexistent/bounds.toml")).unwrap_err();
    assert!(e.contains("cannot read the bounds file"), "{e}");
    assert!(e.contains("checkout root"), "{e}");
}
