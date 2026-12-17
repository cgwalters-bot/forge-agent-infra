//! Tests for the artifact channel's validation layer
//! (`crates/lrd/src/artifact.rs`): the confused-deputy hardening of
//! sol's seat-runner review CRITICAL 1, generalized to the
//! converged finalization architecture.
//!
//! Everything here is pure data over fixtures (the module's testing
//! contract): the path rule, the spec tables (including the pins
//! against the REAL .gitlab-ci.yml wiring — the session-artifact
//! `artifacts: false` declarations and the declared-ceiling sync),
//! the listing/tree validation, the session-outcome decision, the
//! tfstate namespace fence, the tf-source address parse, the
//! scratch validation, and the argument parsers. The HTTP fetch
//! itself is real-run-verified, never faked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use lrd::artifact::session_outcome;
use lrd::artifact::{
    self, ArtifactCommand, Consumer, FileKind, FileSpec, ListedFile, STATE_RESOURCE_TYPES,
    SessionOutcome,
};

/// A throwaway directory removed on drop (`tempfile::TempDir`).
struct TempDir(tempfile::TempDir);

impl TempDir {
    fn new() -> Self {
        Self(tempfile::tempdir().expect("create temp dir"))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

/// Write `bytes` under `root` at `path`, creating parents.
fn put(root: &Path, path: &str, bytes: &[u8]) {
    let destination = root.join(path);
    std::fs::create_dir_all(destination.parent().expect("parent")).expect("create parent");
    std::fs::write(destination, bytes).expect("write");
}

/// The repo root (the `CARGO_MANIFEST_DIR`/../.. pattern the tf
/// source-reading tests use).
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A minimal VALID tfstate for run `run_id`: one managed instance
/// and one service account, all names AND ids in the run's
/// namespace (the google provider's id shapes: instances are
/// `projects/P/zones/Z/instances/NAME`, service accounts are the
/// `projects/P/serviceAccounts/EMAIL` FQDN for BOTH `id` and
/// `name`, IAM members are `resource/role/member`). The SA entry
/// mirrors the acp-prove-2 run's real state verbatim — its `name`
/// is the provider's FQDN, the shape whose bare-prefix refusal
/// broke that run's teardown (work item #22), and it carries the
/// `member` the real state records — so the accept paths exercise
/// reality, not a lint-friendly stand-in.
fn good_tfstate(run_id: &str) -> String {
    let prefix = format!("lrd-{run_id}-");
    format!(
        r#"{{
  "version": 4,
  "resources": [
    {{
      "mode": "managed",
      "type": "google_compute_instance",
      "name": "dev",
      "instances": [{{ "attributes": {{
        "id": "projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/{prefix}vm",
        "name": "{prefix}vm",
        "status": "RUNNING",
        "labels": {{"app": "lrd"}},
        "metadata": {{"items": [{{"key": "startup-script", "value": "anything"}}]}}
      }} }}]
    }},
    {{
      "mode": "managed",
      "type": "google_service_account",
      "name": "lrd_staging_reader",
      "instances": [{{ "attributes": {{
        "id": "projects/REPLACE_ME_PROJECT/serviceAccounts/{prefix}sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        "name": "projects/REPLACE_ME_PROJECT/serviceAccounts/{prefix}sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        "account_id": "{prefix}sr",
        "email": "{prefix}sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        "member": "serviceAccount:{prefix}sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com"
      }} }}]
    }},
    {{
      "mode": "managed",
      "type": "google_project_iam_member",
      "name": "vm_launcher",
      "instances": [{{ "attributes": {{
        "id": "REPLACE_ME_PROJECT/roles/lrd_vm_launcher/serviceAccount:{prefix}vl@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        "role": "projects/REPLACE_ME_PROJECT/roles/lrd_vm_launcher",
        "member": "serviceAccount:{prefix}vl@REPLACE_ME_PROJECT.iam.gserviceaccount.com"
      }} }}]
    }},
    {{
      "mode": "data",
      "type": "google_compute_instance",
      "name": "something_read",
      "instances": [{{ "attributes": {{ "name": "totally-foreign-name" }} }}]
    }}
  ]
}}
"#
    )
}

// --- the path rule ---

#[test]
fn artifact_paths_valid_and_invalid_shapes() {
    for good in [
        "checked/report.json",
        "e2e4-safe-outputs.jsonl",
        "e2e4-session-status",
        "handback/aw-agent-run-e2e4.patch",
        "a/b/c/d/e/f/g/h",
        "weird.but-legal_name",
    ] {
        artifact::validate_artifact_path(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "",
        "/etc/passwd",
        "checked/../report.json",
        "checked/./report.json",
        "./report.json",
        "../escape",
        "checked//report.json",
        "checked/",
        "checked\\report.json",
        "checked/re\0port.json",
        "checked/rep ort.json",
        "checked/report$.json",
        "a/b/c/d/e/f/g/h/i",
    ] {
        assert!(
            artifact::validate_artifact_path(bad).is_err(),
            "{bad:?} must be refused"
        );
    }
}

// --- the spec tables ---

#[test]
fn declared_set_covers_the_session_artifact_shapes() {
    for run_id in ["abc", "mr123", "e2e4", "job123456"] {
        let declared: Vec<String> = artifact::session_declared(run_id)
            .iter()
            .map(|s| s.path.clone())
            .collect();
        for expected in [
            format!("{run_id}-safe-outputs.jsonl"),
            format!("{run_id}-agent.log"),
            format!("{run_id}-session-status"),
            "checked/report.json".to_string(),
            format!("checked/aw-agent-run-{run_id}.patch"),
            "gate/policy.json".to_string(),
            "gate/collected.json".to_string(),
            "handback/outputs.jsonl".to_string(),
            "handback/base.json".to_string(),
            format!("handback/aw-agent-run-{run_id}.patch"),
            "homegit-report.txt".to_string(),
        ] {
            assert!(
                declared.contains(&expected),
                "run {run_id}: {expected} missing from the declared set"
            );
        }
        // The ceiling is all-optional (presence rules belong to the
        // CONSUMED sets).
        assert!(
            artifact::session_declared(run_id)
                .iter()
                .all(|s| !s.required),
            "run {run_id}: the declared ceiling must not require presence"
        );
    }
    assert_eq!(
        artifact::proposal_patch_path("abc"),
        "checked/aw-agent-run-abc.patch"
    );
}

#[test]
fn consumed_sets_match_the_consumers() {
    // Teardown: the note-decision pair, both optional.
    let teardown = artifact::teardown_consumed("abc");
    let paths: Vec<&str> = teardown.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, vec!["abc-session-status", "abc-safe-outputs.jsonl"]);
    assert!(teardown.iter().all(|s| !s.required));

    // Apply, analysis mode: the report alone, required.
    let apply = artifact::apply_consumed("abc", false);
    assert_eq!(apply.len(), 1);
    assert_eq!(apply[0].path, "checked/report.json");
    assert!(apply[0].required);

    // Apply, proposal mode: the report and the staged patch, both
    // required.
    let apply = artifact::apply_consumed("abc", true);
    let paths: Vec<&str> = apply.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["checked/report.json", "checked/aw-agent-run-abc.patch"]
    );
    assert!(apply.iter().all(|s| s.required));

    // The Consumer dispatch agrees.
    assert_eq!(
        Consumer::Teardown.consumed_specs("abc"),
        artifact::teardown_consumed("abc")
    );
    assert_eq!(
        Consumer::Apply { propose_mr: true }.consumed_specs("abc"),
        artifact::apply_consumed("abc", true)
    );
}

// --- the session outcome ---

#[test]
fn session_outcome_is_fail_closed() {
    assert_eq!(session_outcome("success\n"), SessionOutcome::Success);
    assert_eq!(session_outcome("success"), SessionOutcome::Success);
    for marker in ["failed", "canceled", "", "garbage", "SUCCESS"] {
        assert_eq!(
            session_outcome(marker),
            SessionOutcome::Failed,
            "{marker:?} must read as failed"
        );
    }
}

// --- listing validation ---

fn listed(path: &str, size: u64) -> ListedFile {
    ListedFile {
        path: path.to_string(),
        size: Some(size),
    }
}

#[test]
fn listing_accepts_declared_paths_and_refuses_planted_ones() {
    let specs = artifact::teardown_consumed("abc");
    // A subset of declared paths, in bounds.
    artifact::validate_listing(
        &[
            listed("abc-session-status", 7),
            listed("abc-safe-outputs.jsonl", 10),
        ],
        &specs,
    )
    .expect("declared, in-bounds listing validates");

    // The full declared ceiling validates too (presence is not
    // required for the optional teardown specs).
    let declared: Vec<ListedFile> = artifact::session_declared("abc")
        .iter()
        .map(|s| listed(&s.path, 1))
        .collect();
    artifact::validate_listing(&declared, &artifact::session_declared("abc"))
        .expect("the declared ceiling validates");

    // A planted path is refused, NAMED (the negative test's core).
    let err = artifact::validate_listing(
        &[listed("abc-session-status", 7), listed("evil.sh", 2)],
        &specs,
    )
    .expect_err("a planted path must be refused");
    assert!(err.message.contains("evil.sh"), "{err}");
    assert!(err.message.contains("planted"), "{err}");

    // Overlap shapes the confused-deputy attack actually takes: a
    // path under the trusted scratch or the checkout.
    for planted in [
        ".lrd-runs/abc/terraform.tfstate",
        "crates/lrd/src/lib.rs",
        "checked/../../../etc/passwd",
    ] {
        let err = artifact::validate_listing(
            &[listed("abc-session-status", 7), listed(planted, 2)],
            &artifact::session_declared("abc"),
        )
        .expect_err("an overlapping planted path must be refused");
        assert!(err.message.contains(planted), "{err}");
    }

    // An oversize declared path is refused.
    let err = artifact::validate_listing(&[listed("abc-session-status", 65)], &specs)
        .expect_err("an oversize file must be refused");
    assert!(err.message.contains("65"), "{err}");

    // A missing REQUIRED file is refused (the apply consumer).
    let apply = artifact::apply_consumed("abc", false);
    let err =
        artifact::validate_listing(&[], &apply).expect_err("the required report must be present");
    assert!(err.message.contains("checked/report.json"), "{err}");

    // Present required files pass.
    artifact::validate_listing(&[listed("checked/report.json", 10)], &apply)
        .expect("a present required file validates");
}

// --- local tree validation ---

#[test]
fn tree_validation_checks_kinds_and_refuses_planted_files() {
    let tmp = TempDir::new();
    put(tmp.path(), "abc-session-status", b"failed\n");
    put(
        tmp.path(),
        "abc-safe-outputs.jsonl",
        b"{\"type\":\"add_comment\"}\n",
    );
    let specs = artifact::teardown_consumed("abc");
    artifact::validate_tree(tmp.path(), &specs, "abc")
        .expect("a good teardown quarantine validates");

    // A planted file is refused.
    let tmp = TempDir::new();
    put(tmp.path(), "abc-session-status", b"failed\n");
    put(tmp.path(), "evil.sh", b"#!/bin/sh\n");
    let err = artifact::validate_tree(tmp.path(), &specs, "abc")
        .expect_err("a planted file must be refused");
    assert!(err.message.contains("evil.sh"), "{err}");

    // A symlink is refused (never dereferenced).
    let tmp = TempDir::new();
    put(tmp.path(), "abc-session-status", b"failed\n");
    std::os::unix::fs::symlink("/etc/passwd", tmp.path().join("abc-safe-outputs.jsonl"))
        .expect("symlink");
    let err =
        artifact::validate_tree(tmp.path(), &specs, "abc").expect_err("a symlink must be refused");
    assert!(err.message.contains("symlink"), "{err}");

    // A binary status marker (not UTF-8) is refused.
    let tmp = TempDir::new();
    put(tmp.path(), "abc-session-status", &[0xff, 0xfe, 0x00]);
    let err = artifact::validate_tree(tmp.path(), &specs, "abc")
        .expect_err("a non-UTF-8 marker must be refused");
    assert!(err.message.contains("UTF-8"), "{err}");

    // The apply consumer's report must parse as JSON.
    let apply = artifact::apply_consumed("abc", false);
    let tmp = TempDir::new();
    put(tmp.path(), "checked/report.json", b"not json");
    let err = artifact::validate_tree(tmp.path(), &apply, "abc")
        .expect_err("a non-JSON report must be refused");
    assert!(err.message.contains("JSON"), "{err}");
    let tmp = TempDir::new();
    put(tmp.path(), "checked/report.json", br#"{"ok": true}"#);
    artifact::validate_tree(tmp.path(), &apply, "abc").expect("a JSON report validates");
}

// --- the tfstate namespace fence ---

fn parse_state(text: &str) -> serde_json::Value {
    serde_json::from_str(text).expect("fixture state parses")
}

/// The trusted scope [`good_tfstate`]'s identities live in — what
/// the scratch's own tfvars carries for the fixture (the scope
/// `validate_scratch` threads out of the tfvars before the fence
/// runs).
fn good_scope() -> artifact::TrustedScope {
    artifact::TrustedScope {
        project: "REPLACE_ME_PROJECT".to_string(),
        zone: "us-east1-b".to_string(),
    }
}

#[test]
fn tfstate_fence_accepts_in_namespace_state() {
    for run_id in ["abc", "e2e4"] {
        let state = parse_state(&good_tfstate(run_id));
        assert!(
            artifact::tfstate_refusal(&state, run_id, None, Some(&good_scope())).is_none(),
            "run {run_id}: the good state must pass"
        );
        // The address leg: with the trusted module's addresses
        // supplied, the fixture's addresses are unknown to it —
        // supply them as the known set and it passes.
        let known = vec![
            "google_compute_instance.dev".to_string(),
            "google_service_account.lrd_staging_reader".to_string(),
            "google_project_iam_member.vm_launcher".to_string(),
        ];
        assert!(
            artifact::tfstate_refusal(&state, run_id, Some(&known), Some(&good_scope())).is_none(),
            "run {run_id}: the good state with its own addresses as known must pass"
        );
    }
}

#[test]
fn tfstate_fence_refuses_out_of_namespace_names() {
    // The honest attack: a hostile state aiming the destroy at
    // another run's instance.
    let state = parse_state(&good_tfstate("abc").replace("lrd-abc-vm", "lrd-other-vm"));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("lrd-other-vm"), "{refusal}");
    assert!(refusal.contains("name"), "{refusal}");

    // A hostile service-account account_id (anchored so only the
    // account_id goes foreign — the FQDN name/email legs stay
    // in-namespace).
    let state = parse_state(&good_tfstate("abc").replace(
        "\"account_id\": \"lrd-abc-sr\"",
        "\"account_id\": \"lrd-victim-sr\"",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("lrd-victim-sr"), "{refusal}");
    assert!(refusal.contains("account_id"), "{refusal}");

    // A hostile IAM member (removing someone else's binding).
    let state = parse_state(
        &good_tfstate("abc").replace("serviceAccount:lrd-abc-vl@", "user:owner@example.com"),
    );
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("owner@example.com"), "{refusal}");

    // A prefix-fitting but unrelated name is still refused (the
    // namespace is the run's `lrd-<run-id>-` prefix, nothing
    // broader).
    let state = parse_state(&good_tfstate("abc").replace("lrd-abc-vm", "lrd-abc2-vm"));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some());
    let state = parse_state(&good_tfstate("abc").replace("lrd-abc-vm", "runner-vm"));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some());
}

#[test]
fn tfstate_fence_handles_the_service_account_fqdn_name() {
    // acp-prove-2's teardown failure (work item #22): the REAL
    // state's google_service_account `name` is the provider's FQDN
    // projects/<project>/serviceAccounts/<email> — it does not
    // START with the run prefix the way every other allowed type's
    // bare `name` does, so the fence refused the real state before
    // the same entry's prefixed account_id/email were ever
    // checked, and the run's environment was orphaned at teardown.
    // The name rule now accepts that one FQDN shape with the email
    // carrying the prefix (the member rule's literal-then-prefix
    // strictness); these legs pin both directions against the real
    // shapes — the good fixture's SA entry is the acp-prove-2
    // state's, verbatim.
    let state = parse_state(&good_tfstate("abc"));
    assert!(
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_none(),
        "the real SA state shape (FQDN name, prefixed email) must pass"
    );

    // A foreign SA's FQDN: same shape, another run's account id —
    // refused, naming it at the name key.
    let state = parse_state(&good_tfstate("abc").replace(
        "serviceAccounts/lrd-abc-sr@",
        "serviceAccounts/lrd-victim-sr@",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("lrd-victim-sr"), "{refusal}");
    assert!(refusal.contains("name="), "{refusal}");

    // The prefix must LEAD the FQDN's local part, not merely
    // appear in it (nothing broader than the run's namespace).
    let state = parse_state(&good_tfstate("abc").replace(
        "serviceAccounts/lrd-abc-sr@",
        "serviceAccounts/x-lrd-abc-sr@",
    ));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some());

    // Malformed shapes do not smuggle a name past the rule: the
    // FQDN must be exactly projects/<project>/serviceAccounts/<email>.
    for malformed in [
        // empty project
        "projects//serviceAccounts/lrd-abc-sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
        // empty local part
        "projects/REPLACE_ME_PROJECT/serviceAccounts/",
        // the literal without the projects/ lead
        "serviceAccounts/lrd-victim-sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com",
    ] {
        let state = parse_state(&good_tfstate("abc").replace(
            "\"name\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-abc-sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com\"",
            &format!("\"name\": \"{malformed}\""),
        ));
        assert!(
            artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some(),
            "the malformed SA name {malformed:?} must be refused"
        );
    }

    // A BARE name still takes the bare rule (the FQDN exception
    // does not loosen it): prefixed passes, foreign is refused.
    let state = parse_state(&good_tfstate("abc").replace(
        "\"name\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-abc-sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com\"",
        "\"name\": \"lrd-abc-sr\"",
    ));
    assert!(
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_none(),
        "a bare prefixed SA name must pass"
    );
    let state = parse_state(&good_tfstate("abc").replace(
        "\"name\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-abc-sr@REPLACE_ME_PROJECT.iam.gserviceaccount.com\"",
        "\"name\": \"victim-sr\"",
    ));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some());
}

#[test]
fn tfstate_fence_refuses_unknown_types_and_addresses() {
    // An unknown resource TYPE (a resource class the trusted module
    // never declares).
    let state = parse_state(
        &good_tfstate("abc").replace("google_compute_instance", "google_compute_vpn_tunnel"),
    );
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("google_compute_vpn_tunnel"), "{refusal}");

    // A known TYPE at an address the trusted module does not
    // declare (with the known list supplied).
    let state = parse_state(&good_tfstate("abc").replace("\"dev\"", "\"not_a_module_resource\""));
    let known = vec!["google_compute_instance.dev".to_string()];
    let refusal = artifact::tfstate_refusal(&state, "abc", Some(&known), Some(&good_scope()))
        .expect("must refuse");
    assert!(refusal.contains("not_a_module_resource"), "{refusal}");
}

#[test]
fn tfstate_fence_refuses_foreign_ids() {
    // THE refresh-redirection attack (the review's SHOULD-FIX 3):
    // a crafted entry with a VALID, in-namespace name and a
    // FOREIGN id. Tofu's refresh follows the id, so the name legs
    // alone would pass this state and the destroy would delete the
    // resource the id names — the id leg must refuse it.
    let state = parse_state(&good_tfstate("abc").replace(
        "projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm",
        "projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-victim-vm",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("lrd-victim-vm"), "{refusal}");
    assert!(refusal.contains("id="), "{refusal}");

    // A foreign SERVICE-ACCOUNT id (the FQDN shape the real state
    // records; the replace is anchored on the id key so the
    // name/email/account_id legs stay in-namespace and ONLY the id
    // leg can catch it).
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-abc-sr@",
        "\"id\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-victim-sa@",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("lrd-victim-sa"), "{refusal}");
    assert!(refusal.contains("id="), "{refusal}");

    // A foreign IAM-MEMBER id (the resource/role/member shape).
    let state = parse_state(&good_tfstate("abc").replace(
        "REPLACE_ME_PROJECT/roles/lrd_vm_launcher/serviceAccount:lrd-abc-vl@",
        "REPLACE_ME_PROJECT/roles/owner/user:owner@example.com",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("owner@example.com"), "{refusal}");

    // A numeric-only id names nothing inside the namespace: the
    // google provider's ids embed the name, so this shape is not a
    // real state of these types — refused.
    let state = parse_state(&good_tfstate("abc").replace(
        "projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm",
        "1234567890123456789",
    ));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_some());
}

#[test]
fn tfstate_fence_binds_parsed_identities_to_the_trusted_project() {
    // a past review 3's HIGH (the finding this leg answers): the id
    // leg's substring rule proved an id sat in the run's NAMESPACE,
    // never in its PROJECT — and GCE names are project-scoped (SA
    // account ids per-project, instance names per-project and
    // per-zone), so a foreign project can hold a resource named
    // exactly like this run's, every name leg passes, and tofu's
    // refresh follows the id straight at it. The SA's FQDN
    // (mirrored from the acp-prove-2 real state) and the instance
    // id (the provider's documented shape) — the shapes the fence
    // parses exactly — must now name the tfvars' own project
    // (and, for the instance, the tfvars' zone), or refuse.

    // THE attack shape from the finding: a service-account entry
    // consistent about the VICTIM project end to end — the FQDN's
    // path project, the email's domain, and the member all name
    // it, while the account id stays in-namespace, so only the
    // project binding can catch it — refused at the name, naming
    // the project.
    let state = parse_state(
        &good_tfstate("abc")
            .replace(
                "projects/REPLACE_ME_PROJECT/serviceAccounts/lrd-abc-sr@REPLACE_ME_PROJECT",
                "projects/victim-project/serviceAccounts/lrd-abc-sr@victim-project",
            )
            .replace("lrd-abc-sr@REPLACE_ME_PROJECT", "lrd-abc-sr@victim-project"),
    );
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("victim-project"), "{refusal}");
    assert!(refusal.contains("name="), "{refusal}");
    assert!(refusal.contains("REPLACE_ME_PROJECT"), "{refusal}");

    // The same shape with the TRUSTED project end to end is the
    // good fixture itself: accepted (the accept tests above).
    // And the id-only variant — name and email stay on the trusted
    // project, ONLY the refresh-followed id points elsewhere — is
    // refused at the id leg.
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/",
        "\"id\": \"projects/victim-project/serviceAccounts/",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("victim-project"), "{refusal}");
    assert!(refusal.contains("id="), "{refusal}");

    // A compute-instance id naming a foreign project: the bare
    // in-namespace name passes the name legs; the id's parsed
    // project does not — refused at the id leg.
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm\"",
        "\"id\": \"projects/victim-project/zones/us-east1-b/instances/lrd-abc-vm\"",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("victim-project"), "{refusal}");
    assert!(refusal.contains("id="), "{refusal}");

    // The same instance id on the TRUSTED project is exactly the
    // good fixture's — accepted (the accept tests above).

    // THE ZONE DECISION, pinned: the instance id's zone is bound
    // too — GCE instance names are zone-scoped, so the same
    // in-namespace name in another zone of the SAME project is a
    // different resource, and the project binding alone would pass
    // it. Not over-tight: every tf-managed instance is created
    // with `zone = var.zone` (the module's dev/appliance/target
    // trio), the tfvars' zone is that same variable, and the
    // launcher's own IAM condition is zone-scoped, so no real
    // state of this module carries an instance id in another zone.
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm\"",
        "\"id\": \"projects/REPLACE_ME_PROJECT/zones/us-east1-c/instances/lrd-abc-vm\"",
    ));
    let refusal =
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).expect("must refuse");
    assert!(refusal.contains("us-east1-c"), "{refusal}");
    assert!(refusal.contains("us-east1-b"), "{refusal}");
    assert!(refusal.contains("zone"), "{refusal}");

    // Malformed project segments do not smuggle a foreign project
    // past the parsers (empty segments parse to None and fall back
    // to the substring rule, which the in-namespace name carries —
    // but such an id names no real GCP resource, so tofu's refresh
    // fails loudly on it; the shape pins the parsers' exactness).
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm\"",
        "\"id\": \"projects//zones//instances/lrd-abc-vm\"",
    ));
    assert!(
        artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_none(),
        "an unparseable id keeps the substring rule (no binding leg fires)"
    );

    // The Option contract, pinned: with NO scope supplied (the
    // generic tree walk — which never checks a tfstate; every real
    // caller of the TfState kind is the scratch validator, which
    // always supplies it), the binding legs are skipped — the
    // victim-project entry above would pass. The scope's source is
    // what makes the binding load-bearing, which the scratch
    // threading tests below pin.
    let state = parse_state(&good_tfstate("abc").replace(
        "\"id\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/",
        "\"id\": \"projects/victim-project/serviceAccounts/",
    ));
    assert!(
        artifact::tfstate_refusal(&state, "abc", None, None).is_none(),
        "no scope means no binding legs — the scratch validator must always supply one"
    );
}

#[test]
fn tfstate_fence_refuses_attribute_stripped_instances() {
    // A VALID id with NO name-bearing attribute at all: every real
    // state of these resource types records a name (or member), so
    // an attribute-stripped entry is not trustworthy even with a
    // plausible id — refused outright (fail-closed on the shape).
    let stripped = r#"{
      "version": 4,
      "resources": [
        {
          "mode": "managed",
          "type": "google_compute_instance",
          "name": "dev",
          "instances": [ { "attributes": {
            "id": "projects/REPLACE_ME_PROJECT/zones/us-east1-b/instances/lrd-abc-vm",
            "status": "RUNNING"
          } } ]
        }
      ]
    }"#;
    let refusal =
        artifact::tfstate_refusal(&parse_state(stripped), "abc", None, Some(&good_scope()))
            .expect("an attribute-stripped instance must be refused");
    assert!(refusal.contains("NO name-bearing attribute"), "{refusal}");

    // The same entry with its name present passes (the id and the
    // name agree) — the refusal above is about the missing shape,
    // not the id.
    let named = stripped.replace(
        "\"status\": \"RUNNING\"",
        "\"name\": \"lrd-abc-vm\",\n            \"status\": \"RUNNING\"",
    );
    assert!(
        artifact::tfstate_refusal(&parse_state(&named), "abc", None, Some(&good_scope())).is_none(),
        "the same entry with its name recorded must pass"
    );

    // An instance with NO attributes object at all: same
    // fail-closed rule.
    let no_attrs = r#"{
      "version": 4,
      "resources": [
        {
          "mode": "managed",
          "type": "google_compute_instance",
          "name": "dev",
          "instances": [ {} ]
        }
      ]
    }"#;
    let refusal =
        artifact::tfstate_refusal(&parse_state(no_attrs), "abc", None, Some(&good_scope()))
            .expect("an attributes-less instance must be refused");
    assert!(refusal.contains("NO attributes object"), "{refusal}");
}

#[test]
fn tfstate_fence_skips_data_sources() {
    // The data-mode entry in the good fixture carries a foreign
    // name; the fence skips it (reads record nothing to destroy).
    let state = parse_state(&good_tfstate("abc"));
    assert!(artifact::tfstate_refusal(&state, "abc", None, Some(&good_scope())).is_none());
}

#[test]
fn file_kinds_check_lock_generation_and_tfvars_shapes() {
    let check =
        |kind: &FileKind, bytes: &[u8]| kind.check("fixture", bytes, "abc", None, None).is_ok();
    // Lock bodies: the generation= token is required.
    assert!(check(
        &FileKind::LockBody,
        b"pid=1 started=x generation=deadbeef00112233-00000001\n"
    ));
    assert!(!check(&FileKind::LockBody, b"pid=1 started=x\n"));
    // Generation files: one hex/hyphen token line.
    assert!(check(
        &FileKind::GenerationBody,
        b"deadbeef00112233-00000001\n"
    ));
    assert!(!check(&FileKind::GenerationBody, b""));
    assert!(!check(&FileKind::GenerationBody, b"two tokens\n"));
    assert!(!check(&FileKind::GenerationBody, b"not hex!\n"));
    // Tfvars: the project/zone pair is required.
    assert!(check(
        &FileKind::Tfvars,
        br#"{"project": "REPLACE_ME_PROJECT", "zone": "us-east1-b"}"#
    ));
    assert!(!check(
        &FileKind::Tfvars,
        br#"{"project": "REPLACE_ME_PROJECT"}"#
    ));
    assert!(!check(&FileKind::Tfvars, b"not json"));
    // The TfState kind runs the fence.
    assert!(check(&FileKind::TfState, good_tfstate("abc").as_bytes()));
    let hostile = good_tfstate("abc").replace("lrd-abc-vm", "lrd-other-vm");
    assert!(!check(&FileKind::TfState, hostile.as_bytes()));
}

// --- the tf source parse and its pins ---

#[test]
fn resource_line_parses_declarations_only() {
    assert_eq!(
        artifact::parse_resource_line(r#"resource "google_compute_network" "this" {"#),
        Some("google_compute_network.this".to_string())
    );
    assert_eq!(
        artifact::parse_resource_line("  resource \"google_compute_instance\" \"dev\" {"),
        Some("google_compute_instance.dev".to_string())
    );
    // The brace on the following line.
    assert_eq!(
        artifact::parse_resource_line(r#"resource "a_b" "c_d""#),
        Some("a_b.c_d".to_string())
    );
    // Not declarations.
    assert_eq!(
        artifact::parse_resource_line(r#"data "google_x" "y" {"#),
        None
    );
    assert_eq!(artifact::parse_resource_line("resources = 3"), None);
    assert_eq!(
        artifact::parse_resource_line("# resource \"a\" \"b\" {"),
        None
    );
    assert_eq!(
        artifact::parse_resource_line(r#"resource "a" "b" "c""#),
        None
    );
    assert_eq!(
        artifact::parse_resource_line("resourceful \"a\" \"b\" {"),
        None
    );
}

#[test]
fn state_resource_types_match_the_real_tf_module() {
    // THE source pin (the TF_INSTANCE_TEMPLATES pattern): every
    // type the real module declares must be in
    // STATE_RESOURCE_TYPES, and every entry must have a real
    // declaration behind it (no stale widenings).
    let addresses = artifact::tf_resource_addresses(&repo_root().join("infra/ssh-poc"))
        .expect("parse the real tf module");
    assert!(
        addresses.len() >= 20,
        "the real module parsed to too few addresses: {addresses:?}"
    );
    let declared_types: Vec<String> = addresses
        .iter()
        .map(|a| a.split('.').next().unwrap_or("").to_string())
        .collect();
    for rtype in &declared_types {
        assert!(
            STATE_RESOURCE_TYPES.contains(&rtype.as_str()),
            "the tf module declares {rtype} but STATE_RESOURCE_TYPES does not carry it — \
             a real state would be refused; extend the table in a reviewed change"
        );
    }
    for rtype in STATE_RESOURCE_TYPES {
        assert!(
            declared_types.iter().any(|d| d == rtype),
            "STATE_RESOURCE_TYPES carries {rtype} which the tf module never declares — \
             a stale entry that only widens the fence"
        );
    }
    // Spot anchors for the parse itself.
    for anchor in [
        "google_compute_instance.dev",
        "google_compute_instance.target",
        "google_compute_instance.appliance",
        "google_service_account.vm_launcher",
    ] {
        assert!(
            addresses.iter().any(|a| a == anchor),
            "{anchor} missing from the parsed addresses"
        );
    }
}

// --- scratch validation (fixture end-to-end) ---

/// Build a minimal VALID scratch for `run_id` from a synthetic tf
/// module at `tf_dir` (the byte-comparison reference).
fn good_scratch(run_id: &str, tf_dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in std::fs::read_dir(tf_dir).expect("read tf dir") {
        let entry = entry.expect("entry");
        if !entry.metadata().expect("meta").is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(entry.path()).expect("read module file");
        files.push((name, bytes));
    }
    files.push((
        format!("{run_id}.tfvars.json"),
        br#"{"project": "REPLACE_ME_PROJECT", "zone": "us-east1-b"}"#.to_vec(),
    ));
    files.push((
        "terraform.tfstate".to_string(),
        good_tfstate(run_id).into_bytes(),
    ));
    files.push((
        "run.lock".to_string(),
        b"pid=4242 started=2026-12-03T00:00:00Z generation=deadbeef00112233-00000001\n".to_vec(),
    ));
    files.push((
        "generation".to_string(),
        b"deadbeef00112233-00000001\n".to_vec(),
    ));
    files.push((
        ".terraform.lock.hcl".to_string(),
        b"provider locks\n".to_vec(),
    ));
    files
}

/// A synthetic flat tf module (`copy_tf_module`'s shape) declaring
/// the addresses [`good_tfstate`] carries (so the address leg of
/// the fence sees them as the module's own).
fn synthetic_tf_module(tmp: &TempDir) -> PathBuf {
    let dir = tmp.path().join("tf");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(
        dir.join("main.tf"),
        "# synthetic module\n\
         resource \"google_compute_instance\" \"dev\" {}\n\
         resource \"google_service_account\" \"lrd_staging_reader\" {}\n\
         resource \"google_project_iam_member\" \"vm_launcher\" {}\n",
    )
    .expect("main");
    std::fs::write(dir.join("variables.tf"), b"variable \"x\" {}\n").expect("vars");
    dir
}

fn write_scratch(tmp: &TempDir, tag: &str, files: &[(String, Vec<u8>)]) -> PathBuf {
    let scratch = tmp.path().join(tag);
    for (name, bytes) in files {
        put(&scratch, name, bytes);
    }
    scratch
}

#[test]
fn scratch_validation_accepts_good_and_refuses_tampering() {
    let tmp = TempDir::new();
    let tf_dir = synthetic_tf_module(&tmp);

    // The good scratch validates.
    let files = good_scratch("abc", &tf_dir);
    let scratch = write_scratch(&tmp, "good", &files);
    artifact::validate_scratch(&scratch, "abc", &tf_dir).expect("the good scratch validates");

    // A tfstate-less scratch (died before the apply) validates: the
    // tfstate is optional by design.
    let files: Vec<(String, Vec<u8>)> = good_scratch("abc", &tf_dir)
        .into_iter()
        .filter(|(name, _)| name != "terraform.tfstate")
        .collect();
    let scratch = write_scratch(&tmp, "nostate", &files);
    artifact::validate_scratch(&scratch, "abc", &tf_dir).expect("a tfstate-less scratch validates");

    // A planted extra file is refused.
    let mut files = good_scratch("abc", &tf_dir);
    files.push(("planted.sh".to_string(), b"#!/bin/sh\n".to_vec()));
    let scratch = write_scratch(&tmp, "planted", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a planted scratch file must be refused");
    assert!(err.message.contains("planted.sh"), "{err}");

    // A tampered tf module file is refused (byte-comparison).
    let mut files = good_scratch("abc", &tf_dir);
    for (name, bytes) in &mut files {
        if name == "main.tf" {
            bytes.push(b'#');
        }
    }
    let scratch = write_scratch(&tmp, "drift", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a tampered module file must be refused");
    assert!(err.message.contains("main.tf"), "{err}");
    assert!(err.message.contains("tampering"), "{err}");

    // A hostile tfstate (out-of-namespace instance) is refused.
    let mut files = good_scratch("abc", &tf_dir);
    for (name, bytes) in &mut files {
        if name == "terraform.tfstate" {
            *bytes = good_tfstate("abc")
                .replace("lrd-abc-vm", "lrd-victim-vm")
                .into_bytes();
        }
    }
    let scratch = write_scratch(&tmp, "hostile-state", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a hostile tfstate must be refused");
    assert!(err.message.contains("lrd-victim-vm"), "{err}");

    // THE scope-threading proof (a past review's HIGH): the fence's
    // trusted project/zone comes from the scratch's OWN tfvars,
    // never from the state. A tfstate whose SA id points at a
    // foreign project — every name leg in-namespace, exactly the
    // finding's shape — is refused, naming the victim project.
    let mut files = good_scratch("abc", &tf_dir);
    for (name, bytes) in &mut files {
        if name == "terraform.tfstate" {
            *bytes = good_tfstate("abc")
                .replace(
                    "\"id\": \"projects/REPLACE_ME_PROJECT/serviceAccounts/",
                    "\"id\": \"projects/victim-project/serviceAccounts/",
                )
                .into_bytes();
        }
    }
    let scratch = write_scratch(&tmp, "foreign-project", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a foreign-project tfstate must be refused");
    assert!(err.message.contains("victim-project"), "{err}");
    assert!(err.message.contains("id="), "{err}");

    // And the converse: a tfvars carrying a DIFFERENT project (a
    // hostile scratch trying to re-aim the binding) refuses the
    // otherwise-good state — the state cannot pick its own scope.
    let mut files = good_scratch("abc", &tf_dir);
    for (name, bytes) in &mut files {
        if name.ends_with(".tfvars.json") {
            *bytes = br#"{"project": "other-project", "zone": "us-east1-b"}"#.to_vec();
        }
    }
    let scratch = write_scratch(&tmp, "hostile-tfvars", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a tfvars from another project must not scope the fence");
    assert!(err.message.contains("other-project"), "{err}");
    assert!(err.message.contains("REPLACE_ME_PROJECT"), "{err}");

    // A missing tfvars is refused (the required gate).
    let files: Vec<(String, Vec<u8>)> = good_scratch("abc", &tf_dir)
        .into_iter()
        .filter(|(name, _)| !name.ends_with(".tfvars.json"))
        .collect();
    let scratch = write_scratch(&tmp, "notfvars", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("a tfvars-less scratch must be refused");
    assert!(err.message.contains("tfvars"), "{err}");

    // A scratch carrying a resource the trusted module does not
    // declare (the address leg).
    let mut files = good_scratch("abc", &tf_dir);
    for (name, bytes) in &mut files {
        if name == "terraform.tfstate" {
            *bytes = good_tfstate("abc")
                .replace("\"dev\"", "\"rogue_resource\"")
                .into_bytes();
        }
    }
    let scratch = write_scratch(&tmp, "rogue-address", &files);
    let err = artifact::validate_scratch(&scratch, "abc", &tf_dir)
        .expect_err("an undeclared resource address must be refused");
    assert!(err.message.contains("rogue_resource"), "{err}");
}

// --- the fetch client's pure halves ---

#[test]
fn job_entries_parse_and_the_newest_same_name_job_wins() {
    let value = serde_json::json!([
        {"id": 7, "name": "agent-session", "status": "failed"},
        {"id": 9, "name": "agent-session", "status": "success"},
        {"id": 8, "name": "agent-provision", "status": "success"},
        {"id": 42, "name": "broken"},
        "junk"
    ]);
    let entries = artifact::parse_job_entries(&value);
    // The retried session job (id 9, the newer) wins over id 7 —
    // its artifacts are the live ones.
    let picked = artifact::pick_job_id(&entries, "agent-session").expect("picked");
    assert_eq!(picked.id, 9);
    assert_eq!(picked.status, "success");
    assert!(artifact::pick_job_id(&entries, "no-such-job").is_none());
    assert!(
        artifact::parse_job_entries(&serde_json::json!({})).is_empty(),
        "empty"
    );
}

#[test]
fn tree_parsing_takes_files_only() {
    let value = serde_json::json!([
        {"name": "report.json", "path": "checked/report.json", "type": "file", "size": 12},
        {"name": "checked", "path": "checked/", "type": "directory", "mode": "040755"},
        {"name": "status", "path": "abc-session-status", "type": "file"}
    ]);
    let files = artifact::parse_tree(&value);
    assert_eq!(
        files,
        vec![
            ListedFile {
                path: "checked/report.json".to_string(),
                size: Some(12)
            },
            ListedFile {
                path: "abc-session-status".to_string(),
                size: None
            }
        ]
    );
    assert!(
        artifact::parse_tree(&serde_json::json!({})).is_empty(),
        "empty"
    );
}

// --- argument parsing ---

#[test]
fn artifact_args_parse_the_three_subcommands() {
    let args: Vec<String> = [
        "fetch",
        "--run-id",
        "abc",
        "--consumer",
        "apply",
        "--propose-mr",
        "--pipeline-id",
        "123",
        "--job-id",
        "456",
        "--api-root",
        "https://gitlab.example.com/api/v4",
        "--project-id",
        "42",
        "--quarantine",
        "/tmp/q",
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect();
    let ArtifactCommand::Fetch(parsed) = artifact::parse_args(&args).expect("parse") else {
        panic!("fetch");
    };
    assert_eq!(parsed.run_id, "abc");
    assert_eq!(parsed.consumer, Consumer::Apply { propose_mr: true });
    assert_eq!(parsed.pipeline_id, 123);
    assert_eq!(parsed.job_id, Some(456));
    assert_eq!(parsed.job_name, "dispatch"); // the default
    assert_eq!(parsed.api_root, "https://gitlab.example.com/api/v4");
    assert_eq!(parsed.project_id, "42");
    assert_eq!(parsed.quarantine, PathBuf::from("/tmp/q"));

    // The default job name is overridable.
    let args: Vec<String> = [
        "fetch",
        "--run-id",
        "abc",
        "--consumer",
        "teardown",
        "--pipeline-id",
        "1",
        "--api-root",
        "u",
        "--project-id",
        "1",
        "--quarantine",
        "q",
        "--job-name",
        "agent-session-v2",
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect();
    let ArtifactCommand::Fetch(parsed) = artifact::parse_args(&args).expect("parse") else {
        panic!("fetch");
    };
    assert_eq!(parsed.job_name, "agent-session-v2");
    assert_eq!(parsed.consumer, Consumer::Teardown);

    // validate + validate-scratch.
    let args: Vec<String> = [
        "validate",
        "--run-id",
        "abc",
        "--consumer",
        "teardown",
        "--root",
        "r",
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect();
    let ArtifactCommand::Validate(parsed) = artifact::parse_args(&args).expect("parse") else {
        panic!("validate");
    };
    assert_eq!(parsed.root, PathBuf::from("r"));

    let args: Vec<String> = [
        "validate-scratch",
        "--run-id",
        "abc",
        "--scratch",
        "s",
        "--tf-dir",
        "t",
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect();
    let ArtifactCommand::ValidateScratch(parsed) = artifact::parse_args(&args).expect("parse")
    else {
        panic!("validate-scratch");
    };
    assert_eq!(parsed.scratch, PathBuf::from("s"));
    assert_eq!(parsed.tf_dir, PathBuf::from("t"));
}

#[test]
fn artifact_args_refuse_bad_shapes() {
    let parse = |args: &[&str]| {
        artifact::parse_args(
            &args
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<String>>(),
        )
    };
    // Help shapes.
    assert!(matches!(
        parse(&["--help"]),
        Err(artifact::ArtifactParseError::HelpRequested)
    ));
    assert!(matches!(
        parse(&["fetch", "-h"]),
        Err(artifact::ArtifactParseError::HelpRequested)
    ));
    // Unknown subcommand / flag / consumer.
    assert!(matches!(
        parse(&["nope"]),
        Err(artifact::ArtifactParseError::UnknownArgument(_))
    ));
    assert!(matches!(
        parse(&["fetch", "--run-id", "abc", "--wat", "x"]),
        Err(artifact::ArtifactParseError::UnknownArgument(_))
    ));
    assert!(matches!(
        parse(&["fetch", "--run-id", "abc", "--consumer", "publisher"]),
        Err(artifact::ArtifactParseError::UnknownConsumer(_))
    ));
    // A bad run id (the charset rule).
    assert!(matches!(
        parse(&["fetch", "--run-id", "NOT-VALID", "--consumer", "teardown"]),
        Err(artifact::ArtifactParseError::InvalidRunId(_))
    ));
    // teardown + --propose-mr is a shape confusion.
    assert!(matches!(
        parse(&[
            "fetch",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--propose-mr"
        ]),
        Err(artifact::ArtifactParseError::UnknownArgument(_))
    ));
    // Missing required flags.
    assert!(matches!(
        parse(&["fetch", "--run-id", "abc"]),
        Err(artifact::ArtifactParseError::Missing(_))
    ));
    // A non-numeric pipeline id.
    assert!(matches!(
        parse(&[
            "fetch",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--pipeline-id",
            "x"
        ]),
        Err(artifact::ArtifactParseError::InvalidNumber(_, _))
    ));
    // Duplicates.
    assert!(matches!(
        parse(&[
            "validate",
            "--run-id",
            "abc",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--root",
            "r"
        ]),
        Err(artifact::ArtifactParseError::Duplicate(_))
    ));
}

// --- the real binary, offline (the rust-lint end-to-end shape) ---

#[test]
fn the_real_binary_validates_and_refuses_offline() {
    // The offline legs of the real binary: `artifact validate`
    // accepts a good quarantine and refuses a planted one, and
    // `artifact validate-scratch` accepts a good scratch. (The
    // fetch leg needs the live API — real-run verified.) The legs
    // run with the dispatched pipeline's ambient LRD_PROVISION and
    // NO LRD_TRUSTED_ENV — rust-lint's exact posture under a
    // dispatched run, the acp-prove-1 regression's shape: the
    // offline validators are guard-free by design (no credential,
    // no network, no environment read), so the pipeline's own
    // variables pass. The guard the artifact subcommand does keep
    // — the credentialed fetch leg — is pinned by
    // the_entry_guard_is_scoped_to_the_credentialed_fetch_leg
    // below.
    let bin = env!("CARGO_BIN_EXE_lrd");
    let tmp = TempDir::new();

    let good = tmp.path().join("good");
    put(&good, "abc-session-status", b"failed\n");
    let status = Command::new(bin)
        .env("LRD_PROVISION", "true")
        .args([
            "artifact",
            "validate",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--root",
            good.to_str().expect("utf-8"),
        ])
        .status()
        .expect("run lrd artifact validate");
    assert!(status.success(), "the good quarantine must validate");

    let planted = tmp.path().join("planted");
    put(&planted, "abc-session-status", b"failed\n");
    put(&planted, "evil.sh", b"#!/bin/sh\n");
    let output = Command::new(bin)
        .env("LRD_PROVISION", "true")
        .args([
            "artifact",
            "validate",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--root",
            planted.to_str().expect("utf-8"),
        ])
        .output()
        .expect("run lrd artifact validate");
    assert!(
        !output.status.success(),
        "the planted quarantine must be refused"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("evil.sh"), "{stderr}");

    // The good scratch through the real binary.
    let tf_dir = synthetic_tf_module(&tmp);
    let scratch = write_scratch(&tmp, "good-scratch", &good_scratch("abc", &tf_dir));
    let status = Command::new(bin)
        .env("LRD_PROVISION", "true")
        .args([
            "artifact",
            "validate-scratch",
            "--run-id",
            "abc",
            "--scratch",
            scratch.to_str().expect("utf-8"),
            "--tf-dir",
            tf_dir.to_str().expect("utf-8"),
        ])
        .status()
        .expect("run lrd artifact validate-scratch");
    assert!(status.success(), "the good scratch must validate");
}

/// The scrubbed base command for the guard-scope legs: the real
/// binary with no `LRD_TRUSTED_ENV`, no GitLab token (so a fetch that
/// gets PAST the guard dies at token resolution — offline and
/// deterministic, never at the network), and no ambient reserved
/// variables (so the variable a leg plants is the only one the
/// guard can name), on every host.
fn scrubbed_lrd() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lrd"));
    command.env_remove("LRD_TRUSTED_ENV");
    command.env_remove("GITLAB_COM_TOKEN");
    command.env_remove("CI_JOB_TOKEN");
    for key in std::env::vars().map(|(k, _)| k) {
        if lrd::trust::is_reserved_name(&key) {
            command.env_remove(&key);
        }
    }
    command
}

#[test]
fn the_entry_guard_is_scoped_to_the_credentialed_fetch_leg() {
    // The trust-scoped entry guard (work item #21's acp-prove-1
    // diagnosis): the artifact subcommand's reserved-variable guard
    // belongs to the CREDENTIALED leg only. Every dispatched run
    // exports LRD_PROVISION=true pipeline-wide — visible to
    // rust-lint (a .rust-job job, no LRD_TRUSTED_ENV) where the
    // offline validation legs run — so the merge's blanket guard
    // failed every dispatched pipeline at lint before any agent
    // phase. Three pins: the offline validator accepts reserved
    // variables it never reads (the scoping is by subcommand, not
    // by variable name), the fetch refuses them in a non-trusted
    // environment (the guard's purpose — the fetch resolves a
    // GitLab token and speaks the API under it), and the trusted
    // opt-in still passes the guard into the fetch body, audited
    // by name (unchanged).
    let tmp = TempDir::new();
    let good = tmp.path().join("good");
    put(&good, "abc-session-status", b"failed\n");

    // A credential-SHAPED reserved variable in the environment does
    // not stop the offline validator: it reads no environment at
    // all, so there is nothing to guard.
    let status = scrubbed_lrd()
        .env("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/ambient.json")
        .args([
            "artifact",
            "validate",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--root",
            good.to_str().expect("utf-8"),
        ])
        .status()
        .expect("run lrd artifact validate");
    assert!(
        status.success(),
        "the offline validator must not run the credentialed leg's guard"
    );

    // The fetch leg keeps the full guard: the dispatched pipeline's
    // ambient LRD_PROVISION is refused in a non-trusted
    // environment, naming the variable and the boundary.
    let output = scrubbed_lrd()
        .env("LRD_PROVISION", "true")
        .args([
            "artifact",
            "fetch",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--pipeline-id",
            "1",
            "--api-root",
            "https://gitlab.example.invalid/api/v4",
            "--project-id",
            "123",
            "--quarantine",
            tmp.path().join("never-created").to_str().expect("utf-8"),
        ])
        .output()
        .expect("run lrd artifact fetch");
    assert!(
        !output.status.success(),
        "the fetch leg must refuse reserved variables without LRD_TRUSTED_ENV"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("trust boundary"), "{stderr}");
    assert!(stderr.contains("LRD_PROVISION"), "{stderr}");

    // The trusted opt-in is unchanged: the guard passes, audits the
    // merge by name, and the fetch proceeds into its own body —
    // dying at token resolution here (both token variables are
    // scrubbed), which proves it got past the guard without any
    // network.
    let output = scrubbed_lrd()
        .env("LRD_TRUSTED_ENV", "1")
        .env("LRD_PROVISION", "true")
        .args([
            "artifact",
            "fetch",
            "--run-id",
            "abc",
            "--consumer",
            "teardown",
            "--pipeline-id",
            "1",
            "--api-root",
            "https://gitlab.example.invalid/api/v4",
            "--project-id",
            "123",
            "--quarantine",
            tmp.path().join("never-created").to_str().expect("utf-8"),
        ])
        .output()
        .expect("run lrd artifact fetch");
    assert!(
        !output.status.success(),
        "the tokenless fetch must still fail (it never reached the network)"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no GitLab token"),
        "the trusted fetch must get past the guard, to token resolution: {stderr}"
    );
    assert!(
        stderr.contains("trusted-opt-in") && stderr.contains("LRD_PROVISION"),
        "the trusted merge must be audited by name: {stderr}"
    );
    assert!(
        !stderr.contains("this command must own"),
        "the trusted fetch must not be refused by the guard: {stderr}"
    );
}

// --- the FileSpec surface used by the yaml's sizes ---

#[test]
fn file_spec_constructors_set_required() {
    let required = FileSpec::required("a", 1, FileKind::Text);
    assert!(required.required);
    let optional = FileSpec::optional("a", 1, FileKind::Text);
    assert!(!optional.required);
    assert_ne!(required, optional);
}
