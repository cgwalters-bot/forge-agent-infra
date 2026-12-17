//! Data tests for the runner dispatch lane's host-side publisher
//! (`crates/lrd/src/runner_publish.rs`): the publish plan and its
//! refusal rules, the charset guards for everything that reaches
//! agentic-job argv, the argv builders (the `SaaS` agent-apply job's
//! exact invocation shapes, pinned golden), the curated child
//! environments (the token reaches the apply child and NOTHING
//! else), the URL builders, and the fail-closed sha256 check.
//! No subprocesses, no network — the real-effect steps are verified
//! by real runs, per the testing contract.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::Path;

use lrd::runner_exec;
use lrd::runner_publish::{
    self, PublishPlan, apply_argv, apply_child_env, base_child_env, bounds_fetch_url, check_argv,
    collect_argv, engine_download_url, is_branch_name, is_commit_sha, is_issue_iid,
    is_project_path, is_safe_url, parse_policy_limits, policy_argv, policy_limits_argv,
    publish_plan, sha256_hex, translate_argv,
};

fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// The identity facts of a well-formed dispatch, as the driver
/// environment would carry them.
fn dispatch_env() -> Vec<(String, String)> {
    env(&[
        ("CUSTOM_ENV_SAFE_OUTPUTS_TOKEN", "glpat-secret"),
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "42"),
        (
            "CUSTOM_ENV_CI_PROJECT_PATH",
            "REPLACE_ME_GROUP/forge-agent-infra",
        ),
        ("CUSTOM_ENV_CI_SERVER_URL", "https://gitlab.com"),
        (
            "CUSTOM_ENV_CI_PIPELINE_URL",
            "https://gitlab.com/x/y/-/pipelines/1",
        ),
        ("CUSTOM_ENV_CI_API_V4_URL", "https://gitlab.com/api/v4"),
        ("CUSTOM_ENV_CI_PROJECT_ID", "12345"),
        (
            "CUSTOM_ENV_CI_COMMIT_SHA",
            "0123456789abcdef0123456789abcdef01234567",
        ),
        ("CUSTOM_ENV_CI_DEFAULT_BRANCH", "main"),
        ("CUSTOM_ENV_AGENT_TASK", "do the thing"),
        ("CUSTOM_ENV_CI_JOB_TOKEN", "glcbt-never-forwarded"),
    ])
}

// --- the publish plan ---

#[test]
fn a_full_dispatch_compiles_to_a_ready_plan() {
    let PublishPlan::Ready(inputs) = publish_plan(&dispatch_env()).unwrap() else {
        panic!("a full dispatch must be a Ready plan");
    };
    assert_eq!(inputs.target_project, "REPLACE_ME_GROUP/forge-agent-infra");
    assert_eq!(inputs.target_issue, "42");
    assert_eq!(inputs.server_url, "https://gitlab.com");
    assert_eq!(inputs.api_root, "https://gitlab.com/api/v4");
    assert_eq!(inputs.project_id, "12345");
    assert_eq!(
        inputs.commit_sha,
        "0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(inputs.default_branch, "main");
    // The plan carries NO token: it lives only in the environment
    // and only ever reaches the apply child's curated env.
    let rendered = format!("{inputs:?}");
    assert!(!rendered.contains("glpat-secret"), "{rendered}");
}

#[test]
fn no_token_is_a_skip_not_an_error() {
    // Every non-dispatch lrd-tagged job lands here (rust-lint-lrd):
    // its driver environment has no scoped token at all.
    let PublishPlan::Skip(why) = publish_plan(&env(&[])).unwrap() else {
        panic!("no token must skip");
    };
    assert!(why.contains("SAFE_OUTPUTS_TOKEN"), "{why}");
    // A job with a task but no token (a manual run on an unprotected
    // ref, where the protected environment-scoped token is
    // invisible): still a skip.
    let PublishPlan::Skip(_) = publish_plan(&env(&[
        ("CUSTOM_ENV_AGENT_TASK", "hello"),
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "42"),
    ]))
    .unwrap() else {
        panic!("token absence must skip");
    };
}

#[test]
fn no_target_issue_is_a_skip_and_the_bridge_sentinel_normalizes() {
    let PublishPlan::Skip(why) =
        publish_plan(&env(&[("CUSTOM_ENV_SAFE_OUTPUTS_TOKEN", "glpat-secret")])).unwrap()
    else {
        panic!("no issue must skip");
    };
    assert!(why.contains("AGENT_TARGET_ISSUE"), "{why}");
    // The narrow bridge's tracker_issue input defaults to 0 — the
    // same normalization agent-apply applies.
    let PublishPlan::Skip(_) = publish_plan(&env(&[
        ("CUSTOM_ENV_SAFE_OUTPUTS_TOKEN", "glpat-secret"),
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "0"),
    ]))
    .unwrap() else {
        panic!("the 0 sentinel must read as no target");
    };
}

#[test]
fn a_cross_project_target_is_a_loud_skip() {
    // The narrow bridge targets the tracker; the SaaS lane publishes
    // there. This lane posts to the dispatching project only, so a
    // foreign target SKIPS (loudly) rather than posting to the
    // wrong project's issue number.
    let mut hostile = dispatch_env();
    hostile.push((
        "CUSTOM_ENV_AGENT_TARGET_PROJECT".to_string(),
        "REPLACE_ME_GROUP/users/example-user/tracker".to_string(),
    ));
    let PublishPlan::Skip(why) = publish_plan(&hostile).unwrap() else {
        panic!("a cross-project target must skip");
    };
    assert!(why.contains("tracker"), "{why}");
    assert!(why.contains("`SaaS`-only"), "{why}");
    // The same project named explicitly: fine, not a skip.
    let mut same = dispatch_env();
    same.push((
        "CUSTOM_ENV_AGENT_TARGET_PROJECT".to_string(),
        "REPLACE_ME_GROUP/forge-agent-infra".to_string(),
    ));
    assert!(matches!(
        publish_plan(&same).unwrap(),
        PublishPlan::Ready(_)
    ));
}

#[test]
fn malformed_dispatch_values_are_refusals_never_skips() {
    // A broken dispatch must fail loud, never silently skip.
    for (name, value) in [
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "-4"),
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "12x"),
        ("CUSTOM_ENV_AGENT_TARGET_ISSUE", "012"),
        ("CUSTOM_ENV_CI_PROJECT_PATH", "not-a-path"),
        ("CUSTOM_ENV_CI_PROJECT_PATH", "trailing/"),
        ("CUSTOM_ENV_CI_SERVER_URL", "http://insecure"),
        ("CUSTOM_ENV_CI_SERVER_URL", "https://x 'evil'"),
        ("CUSTOM_ENV_CI_PIPELINE_URL", "https://x/$HOME"),
        ("CUSTOM_ENV_CI_API_V4_URL", ""),
        ("CUSTOM_ENV_CI_PROJECT_ID", "abc"),
        ("CUSTOM_ENV_CI_COMMIT_SHA", "short"),
        ("CUSTOM_ENV_CI_DEFAULT_BRANCH", "main; rm -rf /"),
    ] {
        let mut broken = dispatch_env();
        // remove any existing value for the knob, then plant the
        // broken one.
        broken.retain(|(k, _)| k != name);
        if !value.is_empty() {
            broken.push((name.to_string(), value.to_string()));
        }
        let err = publish_plan(&broken).unwrap_err();
        assert!(
            err.contains(name.trim_start_matches("CUSTOM_ENV_")),
            "{name}: {err}"
        );
    }
    // An unset identity fact is a refusal too (the runner always
    // provides them; absence means a broken environment).
    for name in [
        "CUSTOM_ENV_CI_PROJECT_PATH",
        "CUSTOM_ENV_CI_SERVER_URL",
        "CUSTOM_ENV_CI_PIPELINE_URL",
        "CUSTOM_ENV_CI_API_V4_URL",
        "CUSTOM_ENV_CI_PROJECT_ID",
        "CUSTOM_ENV_CI_COMMIT_SHA",
        "CUSTOM_ENV_CI_DEFAULT_BRANCH",
    ] {
        let mut missing = dispatch_env();
        missing.retain(|(k, _)| k != name);
        let err = publish_plan(&missing).unwrap_err();
        assert!(
            err.contains(name.trim_start_matches("CUSTOM_ENV_")),
            "{name}: {err}"
        );
    }
}

// --- the charset guards ---

#[test]
fn the_charset_guards_match_the_saas_shapes() {
    assert!(is_project_path("a/b"));
    assert!(is_project_path(
        "REPLACE_ME_GROUP/users/example-user/tracker"
    ));
    assert!(!is_project_path("a"));
    assert!(!is_project_path("/a/b"));
    assert!(!is_project_path("a//b"));
    assert!(!is_project_path("a/b\nc/d"));
    assert!(is_issue_iid("42"));
    assert!(is_issue_iid("1"));
    assert!(!is_issue_iid("0"));
    assert!(!is_issue_iid("042"));
    assert!(!is_issue_iid("123456789"));
    assert!(!is_issue_iid("42;"));
    assert!(is_commit_sha("0123456789abcdef0123456789abcdef01234567"));
    assert!(!is_commit_sha("0123456789ABCDEF0123456789abcdef0123456X"));
    assert!(!is_commit_sha("short"));
    assert!(is_safe_url("https://gitlab.com"));
    assert!(!is_safe_url("http://gitlab.com"));
    assert!(!is_safe_url("https://git lab.com"));
    assert!(!is_safe_url("https://x'y"));
    assert!(is_branch_name("main"));
    assert!(is_branch_name("release/1.0"));
    assert!(!is_branch_name(""));
    assert!(!is_branch_name("main; rm"));
}

// --- the policy-limits JSON ---

#[test]
fn policy_limits_json_parses_the_ceiling_and_narrowings() {
    // The checked-in specs declare no outputs.targets: the ceiling.
    assert_eq!(
        parse_policy_limits(r#"{"declared":false,"outputs":"all","max_outputs":"max"}"#).unwrap(),
        ("all".to_string(), "max".to_string())
    );
    // A narrowing (what a spec that declared targets compiles to).
    assert_eq!(
        parse_policy_limits(r#"{"declared":true,"outputs":"add_comment","max_outputs":"1"}"#)
            .unwrap(),
        ("add_comment".to_string(), "1".to_string())
    );
    assert_eq!(
        parse_policy_limits(r#"{"declared":true,"outputs":"add_comment,noop","max_outputs":"3"}"#)
            .unwrap(),
        ("add_comment,noop".to_string(), "3".to_string())
    );
    // Refusals: missing fields, and anything outside the engine's
    // closed argv vocabulary.
    assert!(parse_policy_limits("not json").is_err());
    assert!(parse_policy_limits("{}").is_err());
    assert!(parse_policy_limits(r#"{"outputs":"all"}"#).is_err());
    assert!(parse_policy_limits(r#"{"outputs":"all","max_outputs":"max","extra":1}"#).is_ok());
    assert!(parse_policy_limits(r#"{"outputs":"ALL","max_outputs":"max"}"#).is_err());
    assert!(parse_policy_limits(r#"{"outputs":"add comment","max_outputs":"max"}"#).is_err());
    assert!(parse_policy_limits(r#"{"outputs":"all","max_outputs":"0"}"#).is_err());
    assert!(parse_policy_limits(r#"{"outputs":"all","max_outputs":"01"}"#).is_err());
    assert!(parse_policy_limits(r#"{"outputs":"all","max_outputs":"1x"}"#).is_err());
    // A multi-line hostile value is refused by structure (grep
    // line-based bypasses cannot ride a JSON parse).
    assert!(parse_policy_limits("{\"outputs\":\"junk\nall\",\"max_outputs\":\"max\"}").is_err());
}

// --- the argv builders (the SaaS agent-apply shapes, golden) ---

#[test]
fn the_translate_and_policy_limits_argv_match_lrd_reexec() {
    let argv = translate_argv(
        Path::new("/var/lib/lrd-runner/job1-safe-outputs.jsonl"),
        Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/handback/outputs.jsonl"),
    );
    assert_eq!(argv[1], "translate-outputs");
    assert_eq!(argv[2], "/var/lib/lrd-runner/job1-safe-outputs.jsonl");
    assert_eq!(
        argv[3],
        "/var/lib/lrd-runner/.lrd-runner/job1/publish/handback/outputs.jsonl"
    );
    let argv = policy_limits_argv(
        Path::new("/var/lib/lrd-runner/.lrd-runner/job1/spec.ncl"),
        "job1",
        "REPLACE_ME_GROUP/forge-agent-infra",
    );
    assert_eq!(argv[1], "policy-limits");
    assert_eq!(argv[2], "/var/lib/lrd-runner/.lrd-runner/job1/spec.ncl");
    assert_eq!(argv[3], "--run-id");
    assert_eq!(argv[4], "job1");
    assert_eq!(argv[5], "--target-repo");
    assert_eq!(argv[6], "REPLACE_ME_GROUP/forge-agent-infra");
}

#[test]
fn the_policy_argv_matches_the_saas_comment_path() {
    let engine = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/agentic-job");
    let bounds = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/bounds.toml");
    let repo = "REPLACE_ME_GROUP/forge-agent-infra";
    // policy: the SaaS comment-path shape — kind analysis, NO
    // --job-token (apply holds the real token).
    let argv = policy_argv(
        engine,
        bounds,
        repo,
        "https://gitlab.com/x.git",
        "main",
        "all",
        "max",
    );
    assert_eq!(
        argv,
        vec![
            engine.display().to_string(),
            "policy".to_string(),
            "--allow".to_string(),
            bounds.display().to_string(),
            "--repo".to_string(),
            repo.to_string(),
            "--clone-url".to_string(),
            "https://gitlab.com/x.git".to_string(),
            "--base".to_string(),
            "main".to_string(),
            "--kind".to_string(),
            "analysis".to_string(),
            "--outputs".to_string(),
            "all".to_string(),
            "--max-outputs".to_string(),
            "max".to_string(),
        ]
    );
}

#[test]
fn the_collect_and_check_argv_match_the_saas_gate_shapes() {
    let engine = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/agentic-job");
    let policy = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/gate/policy.json");
    let handback = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/handback");
    let collected = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/gate/collected.json");
    let checked = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/checked");
    let repo = "REPLACE_ME_GROUP/forge-agent-infra";

    assert_eq!(
        collect_argv(engine, policy, handback, collected),
        vec![
            engine.display().to_string(),
            "collect".to_string(),
            "--policy".to_string(),
            policy.display().to_string(),
            "--outputs".to_string(),
            handback.display().to_string(),
            "--collected".to_string(),
            collected.display().to_string(),
        ]
    );

    // check: the SaaS check shape with the issue-target comment args;
    // the report derives from the checked directory.
    assert_eq!(
        check_argv(engine, policy, handback, collected, checked, repo, "42"),
        vec![
            engine.display().to_string(),
            "check".to_string(),
            "--policy".to_string(),
            policy.display().to_string(),
            "--outputs".to_string(),
            handback.display().to_string(),
            "--collected".to_string(),
            collected.display().to_string(),
            "--report".to_string(),
            format!("{}/report.json", checked.display()),
            "--stage".to_string(),
            checked.display().to_string(),
            "--comment-repo".to_string(),
            repo.to_string(),
            "--comment-target".to_string(),
            "42".to_string(),
        ]
    );
}

#[test]
fn the_apply_argv_matches_the_saas_issue_target_shape() {
    let engine = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/agentic-job");
    let policy = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/gate/policy.json");
    let checked = Path::new("/var/lib/lrd-runner/.lrd-runner/job1/publish/checked");
    let repo = "REPLACE_ME_GROUP/forge-agent-infra";
    assert_eq!(
        apply_argv(
            engine,
            "https://gitlab.com",
            repo,
            policy,
            checked,
            "https://gitlab.com/x/-/pipelines/1",
            "42"
        ),
        vec![
            engine.display().to_string(),
            "apply".to_string(),
            "--forge".to_string(),
            "gitlab".to_string(),
            "--server".to_string(),
            "https://gitlab.com".to_string(),
            "--repo".to_string(),
            repo.to_string(),
            "--policy".to_string(),
            policy.display().to_string(),
            "--checked".to_string(),
            checked.display().to_string(),
            "--run-url".to_string(),
            "https://gitlab.com/x/-/pipelines/1".to_string(),
            "--comment-target".to_string(),
            "42".to_string(),
            "--comment-target-kind".to_string(),
            "issue".to_string(),
        ]
    );
}

// --- the URL builders and the pin ---

#[test]
fn the_url_builders_are_pinned() {
    assert_eq!(
        bounds_fetch_url(
            "https://gitlab.com/api/v4/",
            "12345",
            "0123456789abcdef0123456789abcdef01234567"
        ),
        "https://gitlab.com/api/v4/projects/12345/repository/files/\
         .gitlab%2Fagentic-job%2Fbounds.toml/raw?ref=0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(
        engine_download_url(),
        "https://github.com/cgwalters-forge/agentic-job/releases/download/\
         v0.6.21/agentic-job-x86_64-unknown-linux-musl"
    );
    // The pin itself: the SAME values the SaaS jobs carry in their
    // yaml variables (they are duplicated there; this is the
    // compiled-in copy).
    assert_eq!(runner_publish::AGENTIC_JOB_RELEASE, "v0.6.21");
    assert_eq!(
        runner_publish::AGENTIC_JOB_SHA256,
        "3b2de1f39540dd0e4fdd2240af8d10b5715f136c62872fcc63347edba1d46c11"
    );
    // The sha256 check is the real digest function.
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// --- the curated child environments ---

#[test]
fn the_apply_child_env_carries_the_token_and_nothing_else() {
    let mut driver_env = dispatch_env();
    driver_env.push(("PATH".to_string(), "/usr/local/bin:/usr/bin".to_string()));
    driver_env.push(("HOME".to_string(), "/var/lib/lrd-runner".to_string()));
    let child = apply_child_env(&driver_env);
    assert_eq!(
        child,
        vec![
            ("PATH".to_string(), "/usr/local/bin:/usr/bin".to_string()),
            ("HOME".to_string(), "/var/lib/lrd-runner".to_string()),
            ("GITLAB_TOKEN".to_string(), "glpat-secret".to_string()),
        ]
    );
    // Nothing else rides along: no CUSTOM_ENV_* (the job token, the
    // task), no bare secret names.
    assert!(!child.iter().any(|(k, _)| k.starts_with("CUSTOM_ENV_")));
    assert!(!child.iter().any(|(k, _)| k == "SAFE_OUTPUTS_TOKEN"));
    // The offline steps' env carries NO token at all.
    let offline = base_child_env(&driver_env);
    assert_eq!(offline.len(), 2);
    assert!(!offline.iter().any(|(_, v)| v.contains("glpat-secret")));
    assert!(
        !offline
            .iter()
            .any(|(k, _)| k == "GITLAB_TOKEN" || k.starts_with("CUSTOM_ENV_"))
    );
}

#[test]
fn the_task_staging_and_publish_share_the_driver_constants() {
    // The guest script (scripts/dispatch-agent.sh) hardcodes
    // /tmp/lrd-task; the driver's constant must not drift from it.
    assert_eq!(runner_exec::GUEST_TASK_PATH, "/tmp/lrd-task");
    assert_eq!(runner_exec::TASK_ENV, "CUSTOM_ENV_AGENT_TASK");
}
