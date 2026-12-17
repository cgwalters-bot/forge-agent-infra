//! Tests for the agentic-job gate translator (`translate_for_agentic_job`).
//! Argv/env-as-data only, no subprocesses, per the testing contract.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

#[test]
fn translator_refuses_over_cap_add_comment_bodies_at_translate_time() {
    // Failure colocation: an over-cap comment body is refused by the
    // TRANSLATOR (actionable, names the line) rather than passing
    // through and dying later at the engine's collect step.
    let long_body = "x".repeat(65_001);
    let input = format!("{{\"type\":\"add_comment\",\"body\":\"{long_body}\"}}\n");
    let err = lrd::safe_outputs::translate_for_agentic_job(&input, None).unwrap_err();
    assert!(format!("{err}").contains("65"), "{err}");
    // Exactly at cap: passes.
    let ok_body = "x".repeat(65_000);
    let input = format!("{{\"type\":\"add_comment\",\"body\":\"{ok_body}\"}}\n");
    let translated = lrd::safe_outputs::translate_for_agentic_job(&input, None).unwrap();
    assert!(translated.contains("add_comment"));
}

#[test]
fn translator_admits_the_merge_request_proposal_type() {
    // Issue #15: the worker contract grows the proposal type. The
    // proposal's title and body ride; the branch is the trusted
    // side's (never the producer's). The fix-run push type is in the
    // bounds' ceiling but NOT in the worker vocabulary — no policy
    // this loop generates can carry it, so it is refused here, where
    // the agent can restate it, not post-run at check.
    let input = concat!(
        "{\"type\":\"add_comment\",\"body\":\"Notes for the reviewer.\"}\n",
        "{\"type\":\"create_pull_request\",\"title\":\"Docs: describe the proposal leg\",",
        "\"body\":\"Closes the docs gap.\",\"branch\":\"attacker-chosen\",\"repo\":\"x/y\"}\n",
    );
    let translated =
        lrd::safe_outputs::translate_for_agentic_job(input, Some("agent-run-mr1")).unwrap();
    // Compared as parsed lines: the field shape is the contract, not
    // the key order (`serde_json`'s map order follows the build's
    // feature set — `agent-client-protocol` enables `preserve_order`
    // — which is not ours to pin).
    let parse = |s: &str| -> Vec<serde_json::Value> {
        s.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    assert_eq!(
        parse(&translated),
        parse(concat!(
            "{\"body\":\"Notes for the reviewer.\",\"type\":\"add_comment\"}\n",
            "{\"body\":\"Closes the docs gap.\",\"branch\":\"agent-run-mr1\",",
            "\"title\":\"Docs: describe the proposal leg\",\"type\":\"create_pull_request\"}\n",
        )),
        "{translated}"
    );

    let fix = "{\"type\":\"push_to_pull_request_branch\",\"body\":\"Addressed the review.\"}\n";
    let err = lrd::safe_outputs::translate_for_agentic_job(fix, None).unwrap_err();
    assert!(
        format!("{err}").contains("push_to_pull_request_branch"),
        "{err}"
    );
    assert!(format!("{err}").contains("known:"), "{err}");

    // A proposal without a trusted branch is refused where the run
    // can still be fixed, not at the gate after teardown.
    let err = lrd::safe_outputs::translate_for_agentic_job(
        "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"b\"}\n",
        None,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("--pr-branch"), "{err}");
}

#[test]
fn the_branch_lint_refuses_multibyte_input_rather_than_panicking() {
    // The review's S5: the `.lock` check slices by byte index, which
    // is a char boundary only for pure ASCII — multi-byte input must
    // take the refusal path, never the panic path.
    let input = "{\"type\":\"create_pull_request\",\"title\":\"T\",\"body\":\"b\"}\n";
    for bad in ["àbcdn", "日本語.lock", "agent-run-ñ"] {
        let err = lrd::safe_outputs::translate_for_agentic_job(input, Some(bad)).unwrap_err();
        assert!(
            matches!(
                err,
                lrd::safe_outputs::TranslationError::InvalidBranch { .. }
            ),
            "{bad:?}: {err}"
        );
    }
}

#[test]
fn patch_commit_message_is_derivable_from_the_proposal() {
    // The collection step commits the working tree with the message
    // the engine's own runner would write (upstream commit_message,
    // ported): title as subject, body below, trailer at the end.
    let input = concat!(
        "{\"type\":\"create_pull_request\",\"title\":\"Fix the thing\",",
        "\"body\":\"Why.\\n--- a/x\\n\"}\n",
    );
    let Some((title, body)) = lrd::safe_outputs::create_pull_request_proposal(input).unwrap()
    else {
        panic!("the proposal must be found");
    };
    let message = lrd::safe_outputs::patch_commit_message(&title, &body, "mr2");
    assert_eq!(
        message,
        concat!(
            "Fix the thing\n",
            "\n",
            "Why.\n",
            "    --- a/x\n",
            "\n",
            "Generated-by: https://github.com/cgwalters/#llms\n",
        )
    );
}
