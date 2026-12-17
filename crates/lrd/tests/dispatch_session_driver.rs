//! The dispatch script's session-driver forwarding — sol's LOW on
//! the ACP canary: the driver (and its accelerated-clock budget)
//! could only be selected by a hand-rolled pipeline API request,
//! because scripts/agent-dispatch.sh's variable set was closed.
//! The fix put `--session-driver`/`--budget-min` on the dispatch;
//! these pins hold its forwarding contract. The `--gh-token`
//! opt-in's forwarding (the flag → `AGENT_FORWARD_GH_TOKEN=1`, the
//! mode flag; nothing → no variable) is pinned here too — same
//! contract class, one more closed-set knob. The `--steering`
//! opt-in (the relay's flag → `AGENT_SESSION_STEERING=1`; unset →
//! no variable) is pinned here the same way — a fifth knob in
//! the same class.
//!
//! The pins read the REAL scripts/agent-dispatch.sh and RUN the
//! pipeline-body python it embeds (the source-reading pattern from
//! tests/artifact.rs, taken one step further — the
//! `tests/teardown_note.rs` precedent — so the variable list tested
//! is the list the dispatch builds; a script edit that breaks the
//! shape fails here), plus the dispatch's own session-driver
//! forwarding. (The job-side half in .gitlab-ci.yml that used to
//! carry this pin was deleted with the `SaaS` phase jobs.)
//!
//! The fixture environment below sets EVERY variable the wrapper
//! exports to the body python — the wrapper initializes each flag
//! at arg parsing (`SESSION_DRIVER="run"`, `BUDGET_MIN=""`,
//! `FORWARD_GH_TOKEN=false`), so the body's strict
//! `os.environ[...]` reads are correct in production and a fixture
//! that omits one fails here with a `KeyError` naming it. That is
//! the drift alarm working: a new wrapper variable must be added
//! to this fixture in the same change (the pipeline 3155957653
//! lesson — a dispatch-script change IS a Rust-test change,
//! because these pins execute the real script; run the full
//! `cargo check` for any of them).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

/// The repo root (the `CARGO_MANIFEST_DIR`/../.. pattern the
/// source-reading tests use).
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The pipeline-body python embedded in scripts/agent-dispatch.sh:
/// the heredoc fed to `python3 - <<'PYEOF'` by the `BODY=$(RUN_ID=…`
/// assignment — the ONLY place the dispatch's variable list is
/// built. Extracted verbatim (the terminator line excluded), so the
/// code run below is the code the dispatch runs.
fn body_python() -> String {
    let script = std::fs::read_to_string(repo_root().join("scripts/agent-dispatch.sh"))
        .expect("read scripts/agent-dispatch.sh");
    let mut lines = script.lines();
    let opener = lines
        .find(|line| line.starts_with("BODY=$(RUN_ID="))
        .expect("the BODY=$(RUN_ID=… assignment line");
    assert!(
        opener.ends_with("python3 - <<'PYEOF'"),
        "the BODY assignment no longer feeds a quoted PYEOF heredoc: {opener:?}"
    );
    let mut out = Vec::new();
    for line in lines {
        if line == "PYEOF" {
            return out.join("\n");
        }
        out.push(line.to_owned());
    }
    panic!("the BODY heredoc has no PYEOF terminator");
}

/// Run the extracted body python under the fixture environment of a
/// bare dispatch (every optional flag off, empty target variables)
/// plus the given driver, budget, gh-token and steering opt-ins,
/// returning its variable list as a key→value map. Every wrapper-exported
/// variable is set (see the module doc): the fixture mirrors the
/// wrapper's reality, so the body's strict reads stay strict.
fn body_variables(
    session_driver: &str,
    budget_min: &str,
    forward_gh_token: &str,
    session_model: &str,
    steering: &str,
) -> BTreeMap<String, String> {
    let output = Command::new("python3")
        .env("RUN_ID", "t1")
        .env("TASK", "x")
        .env("PROVISION", "false")
        .env("PROPOSE_MR", "false")
        .env("HOMEGIT_URL", "")
        .env("HOMEGIT_REF", "")
        .env("HOMEGIT_TOKEN", "")
        .env("SSH_KEY", "")
        .env("REPOS", "")
        .env("BUILD_ENV", "")
        .env("BUILD_ENV_LAYER", "false")
        .env("AGENT_TOOLS", "")
        .env("SPEC", "")
        .env("CONTAINER_AUTH", "")
        .env("TARGET_VARS_JSON", "[]")
        .env("SESSION_DRIVER", session_driver)
        .env("BUDGET_MIN", budget_min)
        .env("FORWARD_GH_TOKEN", forward_gh_token)
        .env("SESSION_MODEL", session_model)
        .env("STEERING", steering)
        .args(["-c", &body_python()])
        .output()
        .expect("run the extracted body python");
    assert!(
        output.status.success(),
        "the body python failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the body python printed JSON");
    body["variables"]
        .as_array()
        .expect("the body's variables list")
        .iter()
        .map(|v| {
            (
                v["key"].as_str().expect("variable key").to_owned(),
                v["value"].as_str().expect("variable value").to_owned(),
            )
        })
        .collect()
}

#[test]
fn the_session_model_forwards_only_when_explicitly_set() {
    // Bare dispatch: no AGENT_SESSION_MODEL variable at all — the
    // job's checked-in glm default applies, same minimal-variable
    // discipline as the driver pair.
    let vars = body_variables("run", "", "false", "", "false");
    assert!(!vars.contains_key("AGENT_SESSION_MODEL"));
    // Explicit selections ride the wire composed (provider/key),
    // exactly what opencode wants.
    let vars = body_variables("acp", "", "false", "glm", "false");
    assert_eq!(
        vars.get("AGENT_SESSION_MODEL").map(String::as_str),
        Some("example/example/glm")
    );
    let vars = body_variables("acp", "", "false", "sol", "false");
    assert_eq!(
        vars.get("AGENT_SESSION_MODEL").map(String::as_str),
        Some("example/example/sol")
    );
}

#[test]
fn the_run_default_forwards_no_driver_variables() {
    // The positive leg first (the anti-vacuity discipline: an
    // extraction that ran nothing must not pass as silence) — the
    // extracted python really built a body for the run id and task —
    // then the contract: the run default (the flag's default, and
    // what a bare dispatch sends) forwards NEITHER driver variable,
    // and no gh-token opt-in either. The job's own checked-in
    // default applies; the pipeline variable set stays minimal. The
    // job-side half of that contract is pinned by the test below.
    let vars = body_variables("run", "", "false", "", "false");
    assert_eq!(vars.get("AGENT_RUN_ID").map(String::as_str), Some("t1"));
    assert_eq!(vars.get("AGENT_TASK").map(String::as_str), Some("x"));
    assert!(!vars.contains_key("AGENT_SESSION_DRIVER"));
    assert!(!vars.contains_key("AGENT_SESSION_BUDGET_MIN"));
    assert!(!vars.contains_key("AGENT_FORWARD_GH_TOKEN"));
}

#[test]
fn an_acp_selection_forwards_only_the_driver() {
    // An explicit acp selection rides the dispatch as exactly one
    // variable — the budget stays unset unless --budget-min named
    // it (the empty-default skip: the CI-variable deadline applies).
    let vars = body_variables("acp", "", "false", "", "false");
    assert_eq!(
        vars.get("AGENT_SESSION_DRIVER").map(String::as_str),
        Some("acp")
    );
    assert!(!vars.contains_key("AGENT_SESSION_BUDGET_MIN"));
}

#[test]
fn a_budget_rides_only_with_the_acp_driver() {
    // The accelerated clock, verbatim: --budget-min 13 forwards
    // AGENT_SESSION_BUDGET_MIN=13 (the canary's value) alongside
    // the driver. The run+budget combination never reaches the body
    // — the dispatch refuses it at the flag check, before any
    // network call (pinned in rust-lint's end-to-end refusals) —
    // so the pairing here is the only shape that lands.
    let vars = body_variables("acp", "13", "false", "", "false");
    assert_eq!(
        vars.get("AGENT_SESSION_DRIVER").map(String::as_str),
        Some("acp")
    );
    assert_eq!(
        vars.get("AGENT_SESSION_BUDGET_MIN").map(String::as_str),
        Some("13")
    );
}

#[test]
fn a_steering_optin_forwards_only_the_mode_flag() {
    // The --steering opt-in's forwarding shape: the flag maps to
    // exactly ONE variable, AGENT_SESSION_STEERING="1" — a MODE
    // knob for the relay (attach.md §5.4), unread by anything
    // until the acp-session client opts the relay in.
    let vars = body_variables("acp", "", "false", "", "true");
    assert_eq!(
        vars.get("AGENT_SESSION_STEERING").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        vars.get("AGENT_SESSION_DRIVER").map(String::as_str),
        Some("acp")
    );
    let vars = body_variables("run", "", "false", "", "false");
    assert!(!vars.contains_key("AGENT_SESSION_STEERING"));
}

#[test]
fn a_gh_token_optin_forwards_only_the_mode_flag() {
    // The --gh-token opt-in's forwarding shape: the flag maps to
    // exactly ONE variable, AGENT_FORWARD_GH_TOKEN="1" — a MODE
    // flag, never the token VALUE (which never rides the dispatch;
    // the phase jobs read the project CI variable). The pairing
    // discipline of the driver pins applies: the opt-in is
    // orthogonal to the driver/budget knobs, so a run-default
    // dispatch with the opt-in forwards the "1" and nothing else
    // new. The flag's refusal shape (--gh-token without
    // --provision dies before any network call) is pinned in
    // rust-lint's end-to-end legs; the job-side half (the
    // check-gh-token guard and the profile.d drop — retired with
    // the phase jobs) live in
    // .gitlab-ci.yml.
    let vars = body_variables("run", "", "true", "", "false");
    assert_eq!(
        vars.get("AGENT_FORWARD_GH_TOKEN").map(String::as_str),
        Some("1")
    );
    assert!(!vars.contains_key("AGENT_SESSION_DRIVER"));
    assert!(!vars.contains_key("AGENT_SESSION_BUDGET_MIN"));
}
