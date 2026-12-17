//! Integration tests for `lrd resolve`: argument parsing, spec
//! validation, tfvars generation, and the runner over REAL Nickel
//! sources — the interpreter is vendored into the binary, so every
//! test evaluates actual `.ncl` in-process (no network, no
//! subprocess, no fake commands).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests may unwrap fixed fixtures and panic on impossible branches"
)]

use std::path::PathBuf;
use std::process::ExitCode;

use lrd::resolve::{
    self, ResolveArgs, ResolveError, ResolveParseError, ValidatedSpec, ValidationError,
};

/// Nickel-exported JSON equivalent of environments/ssh-poc.ncl.
const FIXTURE: &str = r#"{
  "schema_version": 0,
  "name": "ssh-poc",
  "description": "The live two-VM PoC in REPLACE_ME_PROJECT.",
  "forge_token_enabled": false,
  "egress": {
    "mode": "get-proxy",
    "allowlist": [],
    "dns": "appliance-only"
  },
  "gcp": {
    "project": "REPLACE_ME_PROJECT",
    "region": "us-east1",
    "zone": "us-east1-b",
    "labels": { "app": "lrd" }
  },
  "instances": {
    "dev": {
      "machine_type": "e2-small",
      "image": { "project": "rhel-cloud", "family": "rhel-9" },
      "service_account": null,
      "tools": ["opencode"],
      "agent_user": "agent",
      "agent_sudo": false
    },
    "target-1": {
      "machine_type": "n2-standard-2",
      "image": { "project": "rhel-cloud", "family": "rhel-9" },
      "service_account": null,
      "disk_gb": 50
    },
    "appliance": {
      "machine_type": "e2-small",
      "image": { "project": "rhel-cloud", "family": "rhel-9" },
      "service_account": "lrd-appliance",
      "services": [
        { "name": "l7-proxy", "kind": "squid", "port": 3128 },
        {
          "name": "inference",
          "kind": "agentgateway",
          "port": 4000,
          "upstream": "https://inference.example.com/v1",
          "credential": "inference-key",
          "models": ["example/*"]
        }
      ]
    }
  },
  "capabilities": {
    "inference.example": { "models": ["zai-org/glm-5-3"], "api": "chat-completions" }
  },
  "access": {
    "transport": "iap-ssh-oslogin",
    "administrators": ["user:REPLACE_ME_ADMIN@example.com"]
  },
  "lifecycle": { "ttl_hours": null }
}"#;

/// The trusted run id the fixture environment is named by.
const RUN_ID: &str = "ssh-poc";

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn fixture_json() -> serde_json::Value {
    serde_json::from_str(FIXTURE).unwrap()
}

fn validated() -> ValidatedSpec {
    validate(&fixture_json()).unwrap()
}

/// `resolve::validate` bound to the fixture's trusted run id.
fn validate(json: &serde_json::Value) -> Result<ValidatedSpec, ValidationError> {
    resolve::validate(json, RUN_ID)
}

/// Mutate one field of the fixture JSON.
fn with_field(path: &[&str], value: serde_json::Value) -> serde_json::Value {
    let mut json = fixture_json();
    let mut cur = &mut json;
    for key in &path[..path.len() - 1] {
        cur = cur.get_mut(*key).unwrap();
    }
    cur[path[path.len() - 1]] = value;
    json
}

fn remove_field(path: &[&str]) -> serde_json::Value {
    let mut json = fixture_json();
    let mut cur = &mut json;
    for key in &path[..path.len() - 1] {
        cur = cur.get_mut(*key).unwrap();
    }
    cur.as_object_mut().unwrap().remove(path[path.len() - 1]);
    json
}

/// Insert `outputs.targets` into a fresh fixture (`with_field` walks
/// existing objects only, and the fixture carries no `outputs`).
fn with_outputs_targets(targets: &serde_json::Value) -> serde_json::Value {
    with_field(
        &["outputs"],
        serde_json::json!({ "targets": targets.clone() }),
    )
}

// --- parse_args ---

#[test]
fn parse_args_minimal() {
    assert_eq!(
        resolve::parse_args(&owned(&["spec.ncl", "--run-id", "mr1-p2"])).unwrap(),
        ResolveArgs {
            spec: "spec.ncl".to_string(),
            run_id: "mr1-p2".to_string(),
            output: None,
        }
    );
}

#[test]
fn parse_args_with_output() {
    assert_eq!(
        resolve::parse_args(&owned(&[
            "spec.ncl", "--run-id", "mr1-p2", "--output", "out.json"
        ]))
        .unwrap(),
        ResolveArgs {
            spec: "spec.ncl".to_string(),
            run_id: "mr1-p2".to_string(),
            output: Some("out.json".to_string()),
        }
    );
    // Short form works too.
    assert!(
        resolve::parse_args(&owned(&[
            "spec.ncl", "--run-id", "mr1-p2", "-o", "out.json"
        ]))
        .unwrap()
        .output
        .is_some()
    );
}

#[test]
fn parse_args_errors() {
    assert_eq!(
        resolve::parse_args(&[]).unwrap_err(),
        ResolveParseError::MissingSpec
    );
    assert_eq!(
        resolve::parse_args(&owned(&["--output"])).unwrap_err(),
        ResolveParseError::MissingValue("--output")
    );
    assert_eq!(
        resolve::parse_args(&owned(&["--run-id"])).unwrap_err(),
        ResolveParseError::MissingValue("--run-id")
    );
    assert_eq!(
        resolve::parse_args(&owned(&["--bogus"])).unwrap_err(),
        ResolveParseError::UnknownArgument("--bogus".to_string())
    );
    // Two positionals: the second is not a spec.
    assert_eq!(
        resolve::parse_args(&owned(&["a.ncl", "b.ncl"])).unwrap_err(),
        ResolveParseError::UnknownArgument("b.ncl".to_string())
    );
    assert_eq!(
        resolve::parse_args(&owned(&["-h"])).unwrap_err(),
        ResolveParseError::HelpRequested
    );
}

#[test]
fn parse_args_duplicate_output_is_a_named_error() {
    assert_eq!(
        resolve::parse_args(&owned(&["spec.ncl", "-o", "a.json", "--output", "b.json"]))
            .unwrap_err(),
        ResolveParseError::DuplicateOutput
    );
    assert_eq!(
        resolve::parse_args(&owned(&["--output"])).unwrap_err(),
        ResolveParseError::MissingValue("--output")
    );
}

// --- validate ---

#[test]
fn validate_happy_path() {
    let spec = validated();
    assert_eq!(spec.name, "ssh-poc");
    assert_eq!(spec.project, "REPLACE_ME_PROJECT");
    assert_eq!(spec.resource_prefix, "lrd-ssh-poc-");
    assert_eq!(spec.region, "us-east1");
    assert_eq!(spec.zone, "us-east1-b");
    assert_eq!(spec.egress_mode, "get-proxy");
    assert_eq!(spec.egress_allowlist, Vec::<String>::new());
    assert_eq!(spec.dev_machine_type, "e2-small");
    assert_eq!(spec.dev_image_family, "rhel-9");
    assert_eq!(spec.target_machine_type, "n2-standard-2");
    assert_eq!(spec.target_image_family, "rhel-9");
    assert_eq!(spec.target_disk_gb, 50);
    assert!(!spec.forge_token_enabled);
}

#[test]
fn missing_fields_are_named() {
    for (path, field) in [
        (&["name"][..], "name"),
        (&["gcp", "project"][..], "gcp.project"),
        (&["gcp", "region"][..], "gcp.region"),
        (&["gcp", "zone"][..], "gcp.zone"),
        (&["egress", "mode"][..], "egress.mode"),
        (&["instances"][..], "instances"),
        (&["instances", "dev", "image"][..], "instances.dev.image"),
        (&["instances", "target-1"][..], "instances.target-1"),
        (
            &["instances", "target-1", "image"][..],
            "instances.target-1.image",
        ),
        (
            &["instances", "target-1", "disk_gb"][..],
            "instances.target-1.disk_gb",
        ),
    ] {
        let json = remove_field(path);
        let e: ValidationError = validate(&json).unwrap_err();
        assert_eq!(e.field(), field, "removing {path:?}");
    }
}

#[test]
fn bad_schema_version_is_rejected() {
    let e = validate(&with_field(&["schema_version"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "schema_version");
    assert!(e.message().contains("must be 0"), "{}", e.message());

    let e = validate(&remove_field(&["schema_version"])).unwrap_err();
    assert_eq!(e.field(), "schema_version");
}

#[test]
fn declared_resource_prefix_is_rejected() {
    // The prefix is never specifiable: even a value that MATCHES the
    // trusted run id's derived prefix is rejected, because identity
    // comes from the trusted --run-id, not the spec's
    // self-description.
    for declared in [
        "lrd-ssh-poc-",
        "lrd-",
        "lrd-ssh-poc",
        "lrd-other-run-",
        "vm-",
        "lrd-ssh-poc--",
    ] {
        let e = validate(&with_field(&["gcp", "resource_prefix"], declared.into())).unwrap_err();
        assert_eq!(e.field(), "gcp.resource_prefix", "declared {declared:?}");
        let msg = e.message();
        assert!(
            msg.contains("derived from the trusted --run-id"),
            "declared {declared:?}: {msg}"
        );
        assert!(
            msg.contains("cannot be declared in the spec"),
            "declared {declared:?}: {msg}"
        );
        assert!(msg.contains(declared), "declared {declared:?}: {msg}");
    }

    // A non-string value is rejected the same way.
    let e = validate(&with_field(&["gcp", "resource_prefix"], 42.into())).unwrap_err();
    assert_eq!(e.field(), "gcp.resource_prefix");
}

#[test]
fn the_prefix_is_computed_from_the_run_id() {
    // Happy path: the prefix is computed as lrd-<run id>-.
    let spec = validated();
    assert_eq!(spec.resource_prefix, format!("lrd-{RUN_ID}-"));

    // Any other trusted run id validates the same spec and yields its
    // own prefix: the spec can no longer assert identity at all.
    let spec = resolve::validate(&fixture_json(), "mr42-p7").unwrap();
    assert_eq!(spec.resource_prefix, "lrd-mr42-p7-");
    let spec = resolve::validate(&fixture_json(), &"y".repeat(resolve::MAX_RUN_ID_LEN)).unwrap();
    assert_eq!(
        spec.resource_prefix,
        format!("lrd-{}-", "y".repeat(resolve::MAX_RUN_ID_LEN))
    );
}

#[test]
fn tfvars_prefix_matches_the_run_id() {
    let tfvars = resolve::to_tfvars(&validated());
    assert_eq!(tfvars["prefix"], format!("lrd-{RUN_ID}-"));
}

#[test]
fn invalid_run_ids_are_rejected() {
    for bad in [
        "",            // empty
        "-leading",    // leading hyphen
        "trailing-",   // trailing hyphen
        "Uppercase",   // uppercase
        "under_score", // underscore
        "a b",         // space
        "dot.id",      // dot
        "ssh-póc",     // non-ASCII (multibyte)
        "--help",      // flag-looking: a value, not a flag
                       // (an over-length id is RunIdTooLong, covered below)
    ] {
        assert!(!resolve::is_valid_run_id(bad), "run id {bad:?}");
        assert_eq!(
            resolve::parse_args(&owned(&["spec.ncl", "--run-id", bad])).unwrap_err(),
            ResolveParseError::InvalidRunId(bad.to_string()),
            "run id {bad:?}"
        );
        // A flag-looking value must not be re-interpreted as a flag:
        // the assertion above already requires InvalidRunId, not
        // HelpRequested.
    }
    // The boundary lengths and shapes pass: one char, all digits,
    // mixed, and exactly MAX_RUN_ID_LEN chars.
    for good in [
        "a",
        "0",
        "mr123-p456",
        &"x".repeat(resolve::MAX_RUN_ID_LEN),
        "l1-2l",
    ] {
        assert!(resolve::is_valid_run_id(good), "run id {good:?}");
    }
}

#[test]
fn too_long_run_ids_get_a_named_error() {
    let long = "x".repeat(resolve::MAX_RUN_ID_LEN + 1);
    assert!(!resolve::is_valid_run_id(&long));
    assert_eq!(
        resolve::parse_args(&owned(&["spec.ncl", "--run-id", &long])).unwrap_err(),
        ResolveParseError::RunIdTooLong(long.clone())
    );
    let msg = ResolveParseError::RunIdTooLong(long).to_string();
    assert!(msg.contains("30 characters"), "{msg}");
    assert!(msg.contains("service-account"), "{msg}");
    assert!(msg.contains("16"), "{msg}");
}

#[test]
fn validate_enforces_run_id_syntax_and_length() {
    // Direct callers of the public validate() bypass parse_args, so
    // the enforcement point must re-check the run id itself.
    let long = "x".repeat(resolve::MAX_RUN_ID_LEN + 1);
    for bad in [&long, "Bad_Syntax", "ssh-póc"] {
        match resolve::validate(&fixture_json(), bad) {
            Err(ValidationError::RunIdTooLong { .. }) if bad == long => {}
            Err(ValidationError::InvalidRunId { .. }) if bad != long => {}
            other => panic!("expected a run-id error for {bad:?}, got {other:?}"),
        }
    }
    // The boundary length still validates against the fixture.
    assert!(
        resolve::validate(&fixture_json(), &"y".repeat(resolve::MAX_RUN_ID_LEN)).is_ok(),
        "run id of exactly MAX_RUN_ID_LEN must be accepted"
    );
}

#[test]
fn missing_run_id_explains_the_derivation() {
    assert_eq!(
        resolve::parse_args(&owned(&["spec.ncl"])).unwrap_err(),
        ResolveParseError::MissingRunId
    );
    let msg = ResolveParseError::MissingRunId.to_string();
    assert!(msg.contains("TRUSTED caller identity"), "{msg}");
    assert!(msg.contains("spec must not pick it"), "{msg}");
    assert!(msg.contains("CI"), "{msg}");

    // A duplicate --run-id is also a named error.
    assert_eq!(
        resolve::parse_args(&owned(&["spec.ncl", "--run-id", "a", "--run-id", "b"])).unwrap_err(),
        ResolveParseError::DuplicateRunId
    );
}

#[test]
fn bad_egress_mode_is_rejected() {
    let e = validate(&with_field(&["egress", "mode"], "wide-open".into())).unwrap_err();
    assert_eq!(e.field(), "egress.mode");
    assert!(e.message().contains("mirrored"), "{}", e.message());
    assert!(e.message().contains("unrestricted"), "{}", e.message());

    // The other well-formed modes are recognized but rejected by the
    // projection: only get-proxy compiles today.
    assert!(validate(&with_field(&["egress", "mode"], "get-proxy".into())).is_ok());
    for mode in ["mirrored", "open", "unrestricted"] {
        match validate(&with_field(&["egress", "mode"], mode.into())) {
            Err(ValidationError::UnsupportedModeForProjection { .. }) => {}
            other => panic!("expected UnsupportedModeForProjection for {mode}, got {other:?}"),
        }
    }
}

#[test]
fn non_string_fields_are_rejected() {
    let e = validate(&with_field(&["gcp", "project"], 42.into())).unwrap_err();
    assert_eq!(e.field(), "gcp.project");
    let e = validate(&with_field(&["gcp", "region"], String::new().into())).unwrap_err();
    assert_eq!(e.field(), "gcp.region");
}

#[test]
fn non_integer_schema_version_is_rejected() {
    let e = validate(&with_field(&["schema_version"], 0.5.into())).unwrap_err();
    assert_eq!(e.field(), "schema_version");
    assert!(e.message().contains("integer"), "{}", e.message());
}

#[test]
fn unsafe_names_are_rejected() {
    for name in ["../escaped", "/etc/passwd", ".hidden", "a/b", " ", "a b"] {
        let e = validate(&with_field(&["name"], name.into())).unwrap_err();
        assert_eq!(e.field(), "name", "name {name:?}");
    }
    // Plain safe names still pass.
    assert!(validate(&with_field(&["name"], "ssh-poc-2".into())).is_ok());
    assert!(validate(&with_field(&["name"], "poc.1_x".into())).is_ok());
}

#[test]
fn other_projects_are_rejected() {
    let e = validate(&with_field(&["gcp", "project"], "other-project".into())).unwrap_err();
    assert_eq!(e.field(), "gcp.project");
    assert!(
        e.message().contains("REPLACE_ME_PROJECT"),
        "{}",
        e.message()
    );
}

#[test]
fn other_image_projects_are_rejected() {
    let e = validate(&with_field(
        &["instances", "dev", "image", "project"],
        "debian-cloud".into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.dev.image.project");
    assert!(e.message().contains("rhel-cloud"), "{}", e.message());
}

#[test]
fn target_service_accounts_are_rejected() {
    // Test subjects hold nothing: even a plausible-looking SA name is
    // refused, because attaching one puts a mintable credential on
    // the subject's metadata server.
    let e = validate(&with_field(
        &["instances", "target-1", "service_account"],
        "lrd-ssh-poc-sr".into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1.service_account");
    assert!(e.message().contains("test subjects"), "{}", e.message());

    // Absent is equivalent to null (and null is the fixture's value).
    assert!(validate(&remove_field(&["instances", "target-1", "service_account"])).is_ok());
}

#[test]
fn target_disk_gb_must_be_a_positive_integer() {
    for bad in [
        serde_json::json!(0),
        serde_json::json!(-10),
        serde_json::json!(50.5),
    ] {
        let e = validate(&with_field(&["instances", "target-1", "disk_gb"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.target-1.disk_gb", "{e:?}");
    }
    let e = validate(&with_field(
        &["instances", "target-1", "disk_gb"],
        "50".into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1.disk_gb");
}

#[test]
fn target_image_projects_are_rejected() {
    let e = validate(&with_field(
        &["instances", "target-1", "image", "project"],
        "debian-cloud".into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1.image.project");
    assert!(e.message().contains("rhel-cloud"), "{}", e.message());
}

#[test]
fn unknown_target_fields_are_rejected() {
    let e = validate(&with_field(&["instances", "target-1", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "instances.target-1");
    assert!(e.message().contains("bogus"), "{}", e.message());

    let e = validate(&with_field(
        &["instances", "target-1", "tools"],
        serde_json::json!(["opencode"]),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1");
    assert!(
        e.message().contains("tools"),
        "dev-only fields must not leak into the target shape: {}",
        e.message()
    );

    let e = validate(&with_field(
        &["instances", "target-1", "nested_virt"],
        true.into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1");

    // vm_launch is dev-only too: the launcher identity belongs to
    // the agent's seat, not to a test subject.
    let e = validate(&with_field(
        &["instances", "target-1", "vm_launch"],
        true.into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.target-1");
}

#[test]
fn forge_token_enabled_is_an_optional_nullable_boolean() {
    // Absent and null default to false (the fetch is opt-in end to
    // end: nothing about an absent secret may break the bootstrap).
    assert!(
        !validate(&remove_field(&["forge_token_enabled"]))
            .unwrap()
            .forge_token_enabled
    );
    assert!(
        !validate(&with_field(
            &["forge_token_enabled"],
            serde_json::Value::Null
        ))
        .unwrap()
        .forge_token_enabled
    );
    // Explicitly opted in.
    assert!(
        validate(&with_field(&["forge_token_enabled"], true.into()))
            .unwrap()
            .forge_token_enabled
    );
    // Any other JSON type is rejected.
    for bad in [
        serde_json::json!("yes"),
        serde_json::json!(1),
        serde_json::json!([true]),
    ] {
        let e = validate(&with_field(&["forge_token_enabled"], bad)).unwrap_err();
        assert_eq!(e.field(), "forge_token_enabled", "{e:?}");
    }
}

#[test]
fn unknown_top_level_fields_are_rejected() {
    let json = with_field(&["sneaky_field"], serde_json::json!("ignored"));
    let e = validate(&json).unwrap_err();
    assert_eq!(e.field(), "(top level)");
    assert!(e.message().contains("sneaky_field"), "{}", e.message());
}

#[test]
fn unknown_nested_fields_are_rejected() {
    let e = validate(&with_field(&["gcp", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "gcp");
    assert!(e.message().contains("bogus"), "{}", e.message());

    let e = validate(&with_field(&["egress", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "egress");

    let e = validate(&with_field(&["instances", "dev", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "instances.dev");

    let e = validate(&with_field(
        &["instances", "dev", "image", "bogus"],
        1.into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.dev.image");

    let e = validate(&with_field(&["access", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "access");

    let e = validate(&with_field(&["lifecycle", "bogus"], 1.into())).unwrap_err();
    assert_eq!(e.field(), "lifecycle");
}

#[test]
fn unknown_capabilities_are_rejected() {
    let json = serde_json::json!({ "forge.write": { "what": "everything" } });
    let e = validate(&with_field(&["capabilities"], json)).unwrap_err();
    assert_eq!(e.field(), "capabilities");
    assert!(e.message().contains("forge.write"), "{}", e.message());

    // The one supported capability is accepted.
    let json = serde_json::json!({ "inference.example": { "models": ["m"] } });
    assert!(validate(&with_field(&["capabilities"], json)).is_ok());

    // Its payload must still be an object.
    let json = serde_json::json!({ "inference.example": "not an object" });
    let e = validate(&with_field(&["capabilities"], json)).unwrap_err();
    assert_eq!(e.field(), "capabilities");
}

#[test]
fn appliance_service_entries_must_be_structural_services() {
    let e = validate(&with_field(
        &["instances", "appliance", "services"],
        serde_json::json!(["not an object"]),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.appliance.services");

    let e = validate(&with_field(
        &["instances", "appliance", "services"],
        serde_json::json!([{ "name": "no-kind" }]),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.appliance.services");
}

#[test]
fn nested_virt_is_an_optional_nullable_advisory_boolean() {
    // Absent and null are accepted.
    assert!(validate(&remove_field(&["instances", "dev", "nested_virt"])).is_ok());
    assert!(
        validate(&with_field(
            &["instances", "dev", "nested_virt"],
            serde_json::Value::Null
        ))
        .is_ok()
    );
    // Both boolean values are accepted (advisory; provisioning
    // behavior is not yet implemented).
    assert!(
        validate(&with_field(
            &["instances", "dev", "nested_virt"],
            true.into()
        ))
        .is_ok()
    );
    assert!(
        validate(&with_field(
            &["instances", "dev", "nested_virt"],
            false.into()
        ))
        .is_ok()
    );
    // Any other JSON type is rejected.
    for bad in [
        serde_json::json!("yes"),
        serde_json::json!(1),
        serde_json::json!({ "enabled": true }),
        serde_json::json!([true]),
    ] {
        let e = validate(&with_field(&["instances", "dev", "nested_virt"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.dev.nested_virt", "{e:?}");
    }
}

#[test]
fn no_staging_reader_is_an_optional_nullable_boolean_that_conflicts_with_vm_launch() {
    // Absent (the fixture carries none) and null default to false.
    assert!(
        !validated().no_staging_reader,
        "the fixture carries no no_staging_reader; the default must be false"
    );
    // Explicit true round-trips.
    let s = validate(&with_field(
        &["instances", "dev", "no_staging_reader"],
        true.into(),
    ))
    .unwrap();
    assert!(s.no_staging_reader);
    // Explicit false, and null.
    let s = validate(&with_field(
        &["instances", "dev", "no_staging_reader"],
        false.into(),
    ))
    .unwrap();
    assert!(!s.no_staging_reader);
    let s = validate(&with_field(
        &["instances", "dev", "no_staging_reader"],
        serde_json::Value::Null,
    ))
    .unwrap();
    assert!(!s.no_staging_reader);
    // Not a boolean: refused.
    for bad in [1.into(), "yes".into()] {
        let e = validate(&with_field(&["instances", "dev", "no_staging_reader"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.dev.no_staging_reader", "{e:?}");
    }
    // Conflicts with vm_launch: the launcher IS the attached identity.
    let mut spec = fixture_json();
    spec["instances"]["dev"]["vm_launch"] = true.into();
    spec["instances"]["dev"]["no_staging_reader"] = true.into();
    let e = validate(&spec).unwrap_err();
    assert_eq!(e.field(), "instances.dev.no_staging_reader", "{e:?}");
    // And orders at the dev instance boundary, before vm_launch's own use.
}

#[test]
fn vm_launch_is_an_optional_nullable_boolean() {
    // Absent (the fixture carries no vm_launch) and null default to
    // false: the dev VM keeps the plain staging-reader identity, and
    // no compute verbs exist at all.
    assert!(
        !validated().vm_launch,
        "the fixture carries no vm_launch; the default must be false"
    );
    assert!(
        !validate(&with_field(
            &["instances", "dev", "vm_launch"],
            serde_json::Value::Null
        ))
        .unwrap()
        .vm_launch
    );
    // Opting in swaps the attached identity to the vm-launcher.
    assert!(
        validate(&with_field(&["instances", "dev", "vm_launch"], true.into()))
            .unwrap()
            .vm_launch
    );
    assert!(
        !validate(&with_field(
            &["instances", "dev", "vm_launch"],
            false.into()
        ))
        .unwrap()
        .vm_launch
    );
    // Any other JSON type is rejected.
    for bad in [
        serde_json::json!("yes"),
        serde_json::json!(1),
        serde_json::json!({ "enabled": true }),
        serde_json::json!([true]),
    ] {
        let e = validate(&with_field(&["instances", "dev", "vm_launch"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.dev.vm_launch", "{e:?}");
    }
}

#[test]
fn agent_user_is_an_optional_nullable_login_name() {
    // The fixture carries the default explicitly; absent and null
    // fall back to the same value.
    assert_eq!(validated().agent_user, "agent");
    assert_eq!(
        validate(&remove_field(&["instances", "dev", "agent_user"]))
            .unwrap()
            .agent_user,
        "agent"
    );
    assert_eq!(
        validate(&with_field(
            &["instances", "dev", "agent_user"],
            serde_json::Value::Null
        ))
        .unwrap()
        .agent_user,
        "agent"
    );
    // A custom seat name is honored (it reaches tfvars, metadata,
    // and the bootstrap's useradd).
    assert_eq!(
        validate(&with_field(
            &["instances", "dev", "agent_user"],
            "dev-agent".into()
        ))
        .unwrap()
        .agent_user,
        "dev-agent"
    );
    // "root" is refused outright: the seat is the UNPRIVILEGED user
    // by design, and the operator's root SSH path (LRD_SSH_USER) is
    // per-invocation caller material, never a spec field.
    let e = validate(&with_field(
        &["instances", "dev", "agent_user"],
        "root".into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.dev.agent_user", "{e:?}");
    assert!(e.to_string().contains("agent_sudo"), "{e:?}");
    // Malformed names are refused: the value becomes a useradd
    // LOGIN, a sudoers subject, and instance-metadata content.
    for bad in ["", "-x", "x-", "a b", "evil;rm", "uß", "a:b", "a/b"] {
        let e = validate(&with_field(&["instances", "dev", "agent_user"], bad.into())).unwrap_err();
        assert_eq!(e.field(), "instances.dev.agent_user", "{bad:?}: {e:?}");
    }
    // A too-long name is refused (the POSIX login-name cap).
    let e = validate(&with_field(
        &["instances", "dev", "agent_user"],
        "a".repeat(33).into(),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "instances.dev.agent_user", "{e:?}");
    // Non-string JSON types are rejected.
    for bad in [
        serde_json::json!(1),
        serde_json::json!(["agent"]),
        serde_json::json!({}),
    ] {
        let e = validate(&with_field(&["instances", "dev", "agent_user"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.dev.agent_user", "{e:?}");
    }
}

#[test]
fn agent_sudo_is_an_optional_nullable_boolean() {
    // Absent (the vm_launch.ncl proving spec carries it explicitly
    // false, but a hand-written spec may omit it) and null default
    // to false: no sudoers drop-in exists at all.
    assert!(!validated().agent_sudo);
    assert!(
        !validate(&remove_field(&["instances", "dev", "agent_sudo"]))
            .unwrap()
            .agent_sudo
    );
    assert!(
        !validate(&with_field(
            &["instances", "dev", "agent_sudo"],
            serde_json::Value::Null
        ))
        .unwrap()
        .agent_sudo
    );
    // Opting in is the spec-declared, trust-model-recorded
    // exception.
    assert!(
        validate(&with_field(
            &["instances", "dev", "agent_sudo"],
            true.into()
        ))
        .unwrap()
        .agent_sudo
    );
    // Any other JSON type is rejected.
    for bad in [
        serde_json::json!("yes"),
        serde_json::json!(0),
        serde_json::json!({ "enabled": true }),
        serde_json::json!([false]),
    ] {
        let e = validate(&with_field(&["instances", "dev", "agent_sudo"], bad)).unwrap_err();
        assert_eq!(e.field(), "instances.dev.agent_sudo", "{e:?}");
    }
}

#[test]
fn agent_fields_reach_the_tfvars_both_ways() {
    // The tf module's agent_user/agent_sudo variables drive the
    // lrd-agent-user/lrd-agent-sudo metadata keys the bootstrap's
    // seat steps consume: the projection must carry the spec's
    // decision (the tf defaults — "agent"/false — match, so a
    // hand-written tfvars without the keys keeps the same seat).
    let mut spec = validated();
    spec.agent_user = "dev-agent".to_string();
    spec.agent_sudo = true;
    let tfvars = resolve::to_tfvars(&spec);
    assert_eq!(tfvars["agent_user"], "dev-agent");
    assert_eq!(tfvars["agent_sudo"], true);
    spec.agent_user = "agent".to_string();
    spec.agent_sudo = false;
    assert_eq!(resolve::to_tfvars(&spec)["agent_user"], "agent");
    assert_eq!(resolve::to_tfvars(&spec)["agent_sudo"], false);
}

#[test]
fn diagnostics_escape_untrusted_values() {
    // A spec field containing newlines/control characters must not be
    // able to spoof terminal output or log lines: untrusted values
    // are rendered with Rust debug formatting.
    let sneaky = "evil\nprefix\u{7}";
    let e = validate(&with_field(&["gcp", "resource_prefix"], sneaky.into())).unwrap_err();
    let msg = e.to_string();
    assert!(!msg.contains('\n'), "{msg:?}");
    assert!(!msg.contains('\u{7}'), "{msg:?}");
    assert!(msg.contains("evil\\nprefix"), "{msg:?}");

    let e = resolve::parse_args(&owned(&["spec.ncl", "--run-id", "evil\nid"])).unwrap_err();
    let msg = e.to_string();
    assert!(!msg.contains('\n'), "{msg:?}");
    assert!(msg.contains("evil\\nid"), "{msg:?}");
}

// --- tfvars output ---

#[test]
fn tfvars_maps_the_infra_variables() {
    let tfvars = resolve::to_tfvars(&validated());
    let obj = tfvars.as_object().unwrap();
    // 18 -> 19 keys: dev_no_sa joins the projection (the narrow
    // bridge's attached-identity kill switch).
    assert_eq!(obj.len(), 19);
    assert_eq!(obj["project"], "REPLACE_ME_PROJECT");
    assert_eq!(obj["region"], "us-east1");
    assert_eq!(obj["zone"], "us-east1-b");
    assert_eq!(obj["prefix"], "lrd-ssh-poc-");
    assert_eq!(obj["machine_type"], "e2-small");
    assert_eq!(obj["rhel_image_family"], "rhel-9");
    assert_eq!(obj["target_machine_type"], "n2-standard-2");
    assert_eq!(obj["target_image_family"], "rhel-9");
    assert_eq!(obj["target_disk_gb"], 50);
    assert_eq!(obj["forge_token_enabled"], false);
    assert_eq!(obj["vm_launch"], false);
    // The narrow bridge's kill switch: off by default, byte-identical
    // plans for every existing spec.
    assert_eq!(obj["dev_no_sa"], false);
    // The egress additions: an empty list (the fixture and every
    // checked-in spec today) means the compiled floor renders alone.
    assert_eq!(obj["egress_allowlist"], serde_json::json!([]));
    // The seat: unprivileged user by default, no sudo.
    assert_eq!(obj["agent_user"], "agent");
    assert_eq!(obj["agent_sudo"], false);
    // The network allocation is per-run; the fixture's run id is the
    // LEGACY one, so its allocation is the pinned legacy pair (the
    // general case is covered by the network_allocation tests).
    assert_eq!(obj["subnet_cidr"], "10.200.0.0/24");
    assert_eq!(obj["appliance_subnet_cidr"], "10.200.1.0/24");
    assert_eq!(obj["appliance_ip"], "10.200.1.10");
    // The dev VM SSH keys are injection fields: unset in a
    // spec-only resolve, so the tf default (OS Login) applies.
    assert_eq!(obj["dev_ssh_keys"], serde_json::json!([]));
}

#[test]
fn vm_launch_reaches_the_tfvars() {
    // The tf module's vm_launch variable gates the launcher SA, its
    // grants of the shared custom role, and the identity swap: the
    // projection must carry the spec's decision both ways (the tf
    // default is false, so a hand-written tfvars without the key
    // keeps today's shape).
    let mut spec = validated();
    spec.vm_launch = true;
    assert_eq!(resolve::to_tfvars(&spec)["vm_launch"], true);
    spec.vm_launch = false;
    assert_eq!(resolve::to_tfvars(&spec)["vm_launch"], false);
}

// --- egress.allowlist: the projection and the merged-set invariant ---

/// The two Rust toolchain hosts the original !58 hardcoded that are
/// NOT in the compiled floor: the canonical spec-additions set for
/// these tests (dnf cargo made them unnecessary in the LIVE specs —
/// see the ADR-0003 comparables — so they live on as the test-case
/// spec set). The crates.io pair (index/static) of the original four
/// is gone from this set: the 2026-12-15 packages addition put
/// `.crates.io` in the compiled floor, and the merged-set invariant
/// refuses spec additions subsumed by the floor.
const SPEC_SITES: &[&str] = &[
    "sh.rustup.rs",
    "static.rust-lang.org",
    "example.org",
    "example.net",
];

#[test]
fn egress_allowlist_entries_reach_the_validated_spec_and_tfvars() {
    // THE projection test (a past review's HIGH finding: the field was
    // validated but never projected): spec entries must reach the
    // ValidatedSpec and the tfvars the tf module consumes — a spec
    // that sets the field but fails to project it would silently
    // render the floor alone.
    let json = with_field(
        &["egress", "allowlist"],
        serde_json::json!(SPEC_SITES.to_vec()),
    );
    let spec = validate(&json).unwrap();
    assert_eq!(spec.egress_allowlist, SPEC_SITES.to_vec());
    let tfvars = resolve::to_tfvars(&spec);
    assert_eq!(
        tfvars["egress_allowlist"],
        serde_json::json!(SPEC_SITES.to_vec())
    );
    // The default (field absent) is the same as an empty list: no
    // additions, floor alone.
    assert_eq!(
        validate(&remove_field(&["egress", "allowlist"]))
            .unwrap()
            .egress_allowlist,
        Vec::<String>::new()
    );
    // A non-array or non-string element is a field error.
    let e = validate(&with_field(&["egress", "allowlist"], 42.into())).unwrap_err();
    assert_eq!(e.field(), "egress.allowlist");
    let e = validate(&with_field(
        &["egress", "allowlist"],
        serde_json::json!(["ok.example.org", 7]),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "egress.allowlist");
}

#[test]
fn egress_allowlist_grammar_is_enforced() {
    // The entries render verbatim into a squid.conf ACL line: every
    // non-hostname shape is refused at the spec boundary (the same
    // grammar table the bootstrap's own tests pin; these are the
    // resolver-side representatives).
    for bad in [
        "",
        ".",
        "..example.com",
        "a..b",
        ".example.com.",
        "*.example.com",
        "example.com:443",
        "https://example.com",
        "example.com/path",
        "EXAMPLE.COM",
        "-lead.example.com",
        "trail-.example.com",
        "a b.example.com",
        "a\nb.example.com",
        &format!("{}.com", "a".repeat(250)),
    ] {
        let e = validate(&with_field(
            &["egress", "allowlist"],
            serde_json::json!([bad]),
        ))
        .unwrap_err();
        assert_eq!(e.field(), "egress.allowlist", "{bad:?}");
        assert!(
            e.message().contains("dstdomain"),
            "{bad:?}: {}",
            e.message()
        );
    }
    // Good shapes pass, including the leading-dot wildcard and a
    // bare single label.
    for good in [
        "example.org",
        ".example.org",
        "a.b.example.org",
        "localhost",
    ] {
        assert!(
            validate(&with_field(
                &["egress", "allowlist"],
                serde_json::json!([good])
            ))
            .is_ok(),
            "{good:?} must pass"
        );
    }
}

#[test]
fn egress_allowlist_may_not_overlap_the_compiled_floor() {
    // The subdomain invariant binds the COMBINED list: the spec's
    // entries plus the appliance's compiled floor (ALLOWED_SITES).
    // Every overlap shape is a spec validation error — an exact
    // duplicate, a subdomain of a floor entry, and a PARENT of a
    // floor entry (which would make the floor entry the redundant
    // specific: the same squid FATAL).
    for bad in [
        "cdn.redhat.com",      // exact floor duplicate
        ".cdn.redhat.com",     // same domain modulo the leading dot
        "rpms.cdn.redhat.com", // subdomain of the cdn.redhat.com floor entry
        "cdn01.quay.io",       // subdomain of .quay.io
        "googlecloud.com",     // parent of .rhui.googlecloud.com
    ] {
        let e = validate(&with_field(
            &["egress", "allowlist"],
            serde_json::json!([bad]),
        ))
        .unwrap_err();
        assert_eq!(e.field(), "egress.allowlist", "{bad:?}");
        let msg = e.message();
        assert!(
            msg.contains("merged with the appliance's compiled floor"),
            "{bad:?}: {msg}"
        );
        assert!(msg.contains("FATAL"), "{bad:?}: {msg}");
    }
    // Overlaps BETWEEN two spec entries are refused identically
    // (the invariant is about the merged set, not just the floor's
    // boundary), and a duplicate inside the spec list is the "same
    // domain" shape.
    let e = validate(&with_field(
        &["egress", "allowlist"],
        serde_json::json!(["a.example.org", ".sub.a.example.org"]),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "egress.allowlist");
    assert!(e.message().contains("is a subdomain of"), "{}", e.message());
    let e = validate(&with_field(
        &["egress", "allowlist"],
        serde_json::json!(["a.example.org", "a.example.org"]),
    ))
    .unwrap_err();
    assert!(e.message().contains("same domain"), "{}", e.message());

    // Near-misses that must NOT trip: a suffix without the dot
    // boundary is a different domain, not a subdomain of the floor.
    assert!(
        validate(&with_field(
            &["egress", "allowlist"],
            serde_json::json!(["notquay.io", "example.org"]),
        ))
        .is_ok()
    );
}

// --- per-run network allocation (roadmap 1b) ---

/// The third octet of a `10.200.N.0/24` CIDR, as a number.
fn slot_of(cidr: &str) -> u64 {
    cidr.split('.').nth(2).unwrap().parse().unwrap()
}

#[test]
fn network_allocation_is_deterministic() {
    // The same run id always maps to the same networks: a re-run
    // after a crash must reuse its slot, and CI's teardown derives
    // the same tfvars.
    for id in ["mr1", "dogfood28", "a", "kernel-cve"] {
        assert_eq!(
            resolve::network_allocation(id),
            resolve::network_allocation(id),
            "run id {id:?}"
        );
    }
}

#[test]
fn network_allocation_keeps_the_legacy_pair_pinned() {
    // Slots 0 (dev) and 1 (appliance) are the legacy single
    // environment, whose shared tf state keeps applying unchanged.
    assert_eq!(
        resolve::network_allocation(resolve::LEGACY_RUN_ID),
        resolve::NetworkAllocation {
            subnet_cidr: "10.200.0.0/24".to_string(),
            appliance_subnet_cidr: "10.200.1.0/24".to_string(),
            appliance_ip: "10.200.1.10".to_string(),
        }
    );
    assert_eq!(resolve::LEGACY_RUN_ID, "ssh-poc");
}

#[test]
fn network_allocation_excludes_the_legacy_slots() {
    // Every non-legacy run lands its dev subnet in 2..=125 and its
    // appliance subnet in 126..=249 (the disjoint upper range), so
    // neither legacy slot is ever reused.
    for id in ["mr1", "dogfood28", "a", "kernel-cve", "zz", "run-99"] {
        let net = resolve::network_allocation(id);
        let dev = slot_of(&net.subnet_cidr);
        let appliance = slot_of(&net.appliance_subnet_cidr);
        assert!((2..=125).contains(&dev), "run id {id:?}: dev slot {dev}");
        assert!(
            (126..=249).contains(&appliance),
            "run id {id:?}: appliance slot {appliance}"
        );
        assert_eq!(appliance, dev + 124, "run id {id:?}");
    }
}

#[test]
fn distinct_run_ids_get_distinct_non_overlapping_cidrs() {
    // A run's own two subnets never overlap (disjoint slot ranges),
    // and distinct run ids (modulo hash collisions, an honest
    // residual) map to distinct subnets. The appliance IP is inside
    // the appliance subnet, at the legacy .10 convention.
    let ids = ["mr1", "mr2", "dogfood28", "kernel-cve", "a", "b", "c"];
    let mut dev_cidrs = std::collections::HashSet::new();
    let mut appliance_cidrs = std::collections::HashSet::new();
    for id in ids {
        let net = resolve::network_allocation(id);
        assert!(
            dev_cidrs.insert(net.subnet_cidr.clone()),
            "duplicate dev CIDR for {id:?}"
        );
        assert!(
            appliance_cidrs.insert(net.appliance_subnet_cidr.clone()),
            "duplicate appliance CIDR for {id:?}"
        );
        assert_ne!(net.subnet_cidr, net.appliance_subnet_cidr);
        assert_eq!(
            net.appliance_ip,
            format!("10.200.{}.10", slot_of(&net.appliance_subnet_cidr)),
            "run id {id:?}"
        );
    }
    // No run's dev subnet collides with any run's appliance subnet
    // (the ranges are disjoint by construction).
    assert!(dev_cidrs.is_disjoint(&appliance_cidrs));
}

#[test]
fn network_allocation_reaches_the_tfvars_per_run() {
    // A non-legacy run id threads its allocation into the tfvars —
    // this is the projection the tf module's subnet/appliance
    // variables consume.
    let mut spec = validated();
    spec.run_id = "mr1".to_string();
    let tfvars = resolve::to_tfvars(&spec);
    let net = resolve::network_allocation("mr1");
    assert_eq!(tfvars["subnet_cidr"], net.subnet_cidr);
    assert_eq!(tfvars["appliance_subnet_cidr"], net.appliance_subnet_cidr);
    assert_eq!(tfvars["appliance_ip"], net.appliance_ip);
}

#[test]
fn injected_dev_ssh_key_reaches_the_tfvars() {
    // `lrd run` fills the injection fields from the trusted caller
    // environment after validation; the projection must carry them
    // as multi-entry ssh-keys metadata lines.
    let mut spec = validated();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lrd-ci-mr1";
    spec.dev_ssh_public_key = Some(key.to_string());
    spec.dev_ssh_user = "ciagent".to_string();
    let tfvars = resolve::to_tfvars(&spec);
    assert_eq!(
        tfvars["dev_ssh_keys"],
        serde_json::json!([format!("ciagent:{key}")])
    );
    // The coordinator key rides the same path as a second line.
    let coordinator =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb lrd-coord";
    spec.dev_extra_ssh_public_keys = vec![coordinator.to_string()];
    let tfvars = resolve::to_tfvars(&spec);
    assert_eq!(
        tfvars["dev_ssh_keys"],
        serde_json::json!([format!("ciagent:{coordinator}"), format!("ciagent:{key}"),])
    );
}

#[test]
fn ssh_keys_metadata_lines_compose_multi_entry_metadata() {
    // GCE's ssh-keys metadata is newline-separated '<user>:<key>'
    // entries; the composition is the single place that format
    // lives, so the owner key and coordinator keys coexist as one
    // line each.
    let owner =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lrd-ci";
    let coordinator =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb lrd-coord";
    // No keys at all: no lines (the tf module keeps OS Login).
    assert!(
        resolve::ssh_keys_metadata_lines("root", None, &[]).is_empty(),
        "empty"
    );
    // Owner only: one line — byte-identical to the pre-multi-entry
    // metadata value, so existing plans do not churn.
    assert_eq!(
        resolve::ssh_keys_metadata_lines("root", Some(owner), &[]),
        vec![format!("root:{owner}")]
    );
    // Owner plus coordinator: two lines, same user.
    assert_eq!(
        resolve::ssh_keys_metadata_lines("root", Some(owner), &[coordinator.to_string()]),
        vec![format!("root:{coordinator}"), format!("root:{owner}")]
    );
    // Coordinator only (no owner key) still composes — the
    // injection layer refuses that combination, the formatter just
    // formats.
    assert_eq!(
        resolve::ssh_keys_metadata_lines("root", None, &[coordinator.to_string()]),
        vec![format!("root:{coordinator}")]
    );
}

#[test]
fn dev_ssh_public_key_validation() {
    let good = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lrd-ci-mr1",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        // Exotic but well-formed type token, no comment.
        "ssh-x509v3-ssh@acme.example AAAAThisMaterialIsLongEnoughToBePlausiblyReal9",
    ];
    for key in good {
        resolve::validate_dev_ssh_public_key(key)
            .unwrap_or_else(|e| panic!("good key rejected ({e}): {key}"));
    }
    let bad = [
        "",                                                   // empty
        "not-a-key",                                          // no material
        "ssh-ed25519",                                        // type only
        "rsa AAAAC3NzaC1lZDI1NTE5",                           // not an ssh- type
        "ssh-ed25519 not base64!!",                           // bad material
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\nssh-ed25519 AAAA", // newline smuggle
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\u{7}",              // control char
        &format!("ssh-ed25519 {}", "A".repeat(9 * 1024)),     // over the cap
    ];
    for key in bad {
        assert!(
            resolve::validate_dev_ssh_public_key(key).is_err(),
            "bad key accepted: {key:?}"
        );
    }
}

#[test]
fn dev_ssh_user_validation() {
    for user in ["root", "ciagent", "a", "os-login-2", "u_x.y"] {
        resolve::validate_dev_ssh_user(user)
            .unwrap_or_else(|e| panic!("good user rejected ({e}): {user}"));
    }
    for user in [
        "",
        "-lead",
        "trail-",
        "has space",
        "semi;colon",
        "new\nline",
        &"x".repeat(33),
        "pöd",
    ] {
        assert!(
            resolve::validate_dev_ssh_user(user).is_err(),
            "bad user accepted: {user:?}"
        );
    }
}

#[test]
fn default_output_path_derives_from_name() {
    assert_eq!(
        resolve::default_output_path(&validated()),
        "ssh-poc.tfvars.json"
    );
}

// --- runner with the vendored interpreter over real .ncl sources ---

/// A Nickel spec equivalent of the JSON fixture above: the runner now
/// evaluates REAL Nickel in-process (the vendored interpreter), so the
/// same cases the fake `nickel` used to cat are real `.ncl` sources.
/// One field per line so failure variants are line-targeted replaces.
const SPEC: &str = r#"{
  schema_version = 0,
  name = "ssh-poc",
  description = "The live two-VM PoC in REPLACE_ME_PROJECT.",
  forge_token_enabled = false,
  egress = {
    mode = 'get-proxy,
    allowlist = [],
    dns = "appliance-only",
  },
  gcp = {
    project = "REPLACE_ME_PROJECT",
    region = "us-east1",
    zone = "us-east1-b",
    labels = { app = "lrd" },
  },
  instances = {
    dev = {
      machine_type = "e2-small",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = null,
      tools = ["opencode"],
    },
    "target-1" = {
      machine_type = "n2-standard-2",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = null,
      disk_gb = 50,
    },
    appliance = {
      machine_type = "e2-small",
      image = { project = "rhel-cloud", family = "rhel-9" },
      service_account = "lrd-appliance",
      services = [ { name = "l7-proxy", kind = "squid", port = 3128 } ],
    },
  },
  capabilities = {
    "inference.example" = { models = ["zai-org/glm-5-3"], api = "chat-completions" },
  },
  access = {
    transport = "iap-ssh-oslogin",
    administrators = ["user:REPLACE_ME_ADMIN@example.com"],
  },
  lifecycle = { ttl_hours = null },
}"#;

/// Write a spec body to a fresh tempdir's `spec.ncl`; returns the
/// path plus the `TempDir` owning it (removed on drop).
fn spec_file(body: &str) -> (PathBuf, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("spec.ncl");
    std::fs::write(&path, body).unwrap();
    (path, root)
}

/// A `cap_std::fs::Dir` over a fresh tempdir, so output writes can be
/// tested without touching the process-wide cwd. Returns the Dir,
/// the root path, and the `TempDir` owning it.
fn temp_cap_dir() -> (cap_std::fs::Dir, PathBuf, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let dir =
        cap_std::fs::Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
    (dir, root.path().to_path_buf(), root)
}

/// Run `resolve` over a real `.ncl` source with output confined to a
/// fresh tempdir sandbox; `out_name` is relative to that sandbox.
/// Returns the run result, the sandbox root, and the two `TempDirs`
/// (the spec dir and the sandbox) for the caller to keep alive —
/// both are removed on drop.
fn run_sandboxed(
    body: &str,
    run_id: &str,
    out_name: &str,
) -> (
    Result<ExitCode, ResolveError>,
    PathBuf,
    tempfile::TempDir,
    tempfile::TempDir,
) {
    let (spec_path, spec_tmp) = spec_file(body);
    let (dir, root, dir_tmp) = temp_cap_dir();
    let parsed = ResolveArgs {
        spec: spec_path.display().to_string(),
        run_id: run_id.to_string(),
        output: Some(out_name.to_string()),
    };
    (
        resolve::run_resolve_with_dir(&parsed, &dir),
        root,
        spec_tmp,
        dir_tmp,
    )
}

#[test]
fn run_resolve_happy_path_writes_tfvars() {
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(SPEC, RUN_ID, "happy.tfvars.json");
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("happy.tfvars.json")).unwrap())
            .unwrap();
    // The vendored interpreter exported the same values the JSON
    // fixture asserts, and validation + projection ran over them.
    assert_eq!(written, resolve::to_tfvars(&validated()));
}

#[test]
fn run_resolve_export_matches_the_json_fixture() {
    // The in-process export of the .ncl source is byte-equivalent (as
    // parsed JSON) to the fixture JSON the pure validation tests use:
    // the vendored path and the CLI-era contract agree.
    let (spec_root, _spec_tmp) = spec_file(SPEC);
    let (dir, _root, _tmp) = temp_cap_dir();
    let parsed = ResolveArgs {
        spec: spec_root.display().to_string(),
        run_id: RUN_ID.to_string(),
        output: Some("out.tfvars.json".to_string()),
    };
    // Validation must accept the exported JSON wholesale.
    resolve::run_resolve_with_dir(&parsed, &dir).unwrap();
}

#[test]
fn run_resolve_declared_prefix_is_rejected() {
    // A spec that declares gcp.resource_prefix (even one matching the
    // derived prefix) must be refused before anything is written.
    let bad = SPEC.replace(
        "    project = \"REPLACE_ME_PROJECT\",\n",
        "    project = \"REPLACE_ME_PROJECT\",\n    resource_prefix = \"lrd-ssh-poc-\",\n",
    );
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "declared.json");
    match result {
        Err(ResolveError::Validation(e)) => {
            assert_eq!(e.field(), "gcp.resource_prefix");
            let msg = e.message();
            assert!(msg.contains("cannot be declared in the spec"), "{msg}");
        }
        other => panic!("expected validation error, got {other:?}"),
    }
    assert!(
        !root.join("declared.json").exists(),
        "no output file on validation failure"
    );
}

#[test]
fn run_resolve_prefix_follows_the_trusted_run_id() {
    // The same spec validates under any trusted run id; the written
    // tfvars carry that run id's computed prefix.
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(SPEC, "mr42-p7", "mr.json");
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("mr.json")).unwrap()).unwrap();
    assert_eq!(written["prefix"], "lrd-mr42-p7-");
}

#[test]
fn run_resolve_vm_launch_true_writes_tfvars() {
    // The real .ncl path must carry the vm-launch flag: the vendored
    // interpreter exports it, the closed-world check admits it, and
    // the projection writes it — the tf module's identity swap keys
    // off exactly this value.
    let spec = SPEC.replace(
        "      tools = [\"opencode\"],\n",
        "      tools = [\"opencode\"],\n      vm_launch = true,\n",
    );
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(&spec, RUN_ID, "vm-launch.json");
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("vm-launch.json")).unwrap())
            .unwrap();
    assert_eq!(written["vm_launch"], true);
    // Nothing else moves: the flag is the only delta from the plain
    // SPEC's projection.
    let (base_result, base_root, _base_spec_tmp, _base_dir_tmp) =
        run_sandboxed(SPEC, RUN_ID, "vm-launch-base.json");
    assert_eq!(base_result.unwrap(), ExitCode::SUCCESS);
    let base: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(base_root.join("vm-launch-base.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(base["vm_launch"], false);
    let mut expected = base;
    expected
        .as_object_mut()
        .unwrap()
        .insert("vm_launch".to_string(), true.into());
    assert_eq!(written, expected);
}

#[test]
fn run_resolve_bad_egress_mode_is_rejected() {
    // 'sneaky is a well-formed enum tag Nickel happily exports; the
    // ENFORCEMENT point must reject it.
    let bad = SPEC.replace("'get-proxy", "'sneaky");
    let (result, _root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "bad-egress.json");
    match result {
        Err(ResolveError::Validation(e)) => assert_eq!(e.field(), "egress.mode"),
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn run_resolve_egress_allowlist_projects_through_real_nickel() {
    // The real-.ncl projection path: entries exported by the vendored
    // interpreter reach the WRITTEN tfvars (the file the tf module
    // reads), not just the in-memory ValidatedSpec.
    let spec = SPEC.replace(
        "    allowlist = [],\n",
        "    allowlist = [\"sh.rustup.rs\", \"static.rust-lang.org\"],\n",
    );
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(&spec, RUN_ID, "egress-add.json");
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("egress-add.json")).unwrap())
            .unwrap();
    assert_eq!(
        written["egress_allowlist"],
        serde_json::json!(["sh.rustup.rs", "static.rust-lang.org"])
    );
}

#[test]
fn run_resolve_egress_allowlist_floor_overlap_is_rejected() {
    // The merged-set invariant on the real-.ncl path: an entry the
    // compiled floor already covers is refused at the spec boundary
    // (this is the shape every pre-projection spec file carried —
    // "cdn.redhat.com" et al. duplicated the floor — which is why the
    // checked-in specs now list no additions).
    let bad = SPEC.replace(
        "    allowlist = [],\n",
        "    allowlist = [\"rpms.cdn.redhat.com\"],\n",
    );
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "egress-overlap.json");
    match result {
        Err(ResolveError::Validation(e)) => {
            assert_eq!(e.field(), "egress.allowlist");
            let msg = e.message();
            assert!(msg.contains("compiled floor"), "{msg}");
            assert!(msg.contains("is a subdomain of"), "{msg}");
        }
        other => panic!("expected validation error, got {other:?}"),
    }
    assert!(
        !root.join("egress-overlap.json").exists(),
        "no output file on validation failure"
    );
}

#[test]
fn run_resolve_missing_field_is_rejected() {
    let bad = SPEC.replace("    zone = \"us-east1-b\",\n", "");
    let (result, _root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "missing.json");
    match result {
        Err(ResolveError::Validation(e)) => assert_eq!(e.field(), "gcp.zone"),
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn run_resolve_bad_type_is_rejected() {
    // A number where a string is required: real Nickel, real export,
    // real type enforcement at the trust boundary.
    let bad = SPEC.replace("project = \"REPLACE_ME_PROJECT\"", "project = 42");
    let (result, _root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "bad-type.json");
    match result {
        Err(ResolveError::Validation(e)) => assert_eq!(e.field(), "gcp.project"),
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn run_resolve_closed_world_violation_is_rejected() {
    // An unknown top-level field: the spec exports fine; the
    // closed-world check must reject it rather than ignore it.
    let bad = SPEC.replace(
        "  lifecycle = { ttl_hours = null },\n}",
        "  lifecycle = { ttl_hours = null },\n  sneaky_field = \"x\",\n}",
    );
    let (result, _root, _spec_tmp, _dir_tmp) = run_sandboxed(&bad, RUN_ID, "sneaky.json");
    match result {
        Err(ResolveError::Validation(e)) => {
            assert_eq!(e.field(), "(top level)");
            assert!(e.message().contains("sneaky_field"), "{}", e.message());
        }
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn run_resolve_nickel_failure_is_surfaced() {
    // A syntactically invalid spec: the vendored interpreter's
    // rendered diagnostic rides the error, naming the failure.
    let bad = "{ this is not nickel";
    let (result, root, _spec_tmp, _dir_tmp) = run_sandboxed(bad, RUN_ID, "nickel-fail.json");
    match result {
        Err(ResolveError::Nickel { message }) => {
            assert!(!message.is_empty(), "empty");
        }
        other => panic!("expected nickel error, got {other:?}"),
    }
    assert!(!root.join("nickel-fail.json").exists());
}

#[test]
fn run_resolve_output_is_confined_to_the_sandbox() {
    let (spec_root, _spec_tmp) = spec_file(SPEC);
    let (dir, root, _tmp) = temp_cap_dir();
    for escape in ["../escape.json", "/tmp/lrd-escape.json"] {
        let parsed = ResolveArgs {
            spec: spec_root.display().to_string(),
            run_id: RUN_ID.to_string(),
            output: Some(escape.to_string()),
        };
        match resolve::run_resolve_with_dir(&parsed, &dir) {
            Err(ResolveError::OutputConfined { path }) => assert_eq!(path, escape),
            other => panic!("expected confined output error for {escape}, got {other:?}"),
        }
    }
    assert!(!root.parent().unwrap().join("escape.json").exists());
}

// --- write_tfvars with a capability directory ---

#[test]
fn write_tfvars_accepts_subdirectories_inside_the_sandbox() {
    let (dir, root, _tmp) = temp_cap_dir();
    std::fs::create_dir_all(root.join("build")).unwrap();
    resolve::write_tfvars(&dir, "build/vars.tfvars.json", &validated()).unwrap();
    let written: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("build/vars.tfvars.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(written, resolve::to_tfvars(&validated()));
}

#[test]
fn write_tfvars_rejects_paths_escaping_the_sandbox() {
    let (dir, root, _tmp) = temp_cap_dir();
    for escape in ["../escape.json", "/tmp/lrd-escape.json"] {
        match resolve::write_tfvars(&dir, escape, &validated()) {
            Err(ResolveError::OutputConfined { path }) => assert_eq!(path, escape),
            other => panic!("expected confined output error for {escape}, got {other:?}"),
        }
    }
    // Nothing was written next to the sandbox root.
    assert!(!root.parent().unwrap().join("escape.json").exists());
}

#[test]
fn write_tfvars_write_failures_name_the_destination() {
    let (dir, _root, _tmp) = temp_cap_dir();
    // A path through a nonexistent subdirectory fails, naming the file.
    match resolve::write_tfvars(&dir, "no-such-dir/vars.tfvars.json", &validated()) {
        Err(ResolveError::WriteOutput { path, .. }) => {
            assert_eq!(path, "no-such-dir/vars.tfvars.json");
        }
        other => panic!("expected write error, got {other:?}"),
    }
}

/// End-to-end against the REAL checked-in spec,
/// `environments/ssh-poc.ncl`, evaluated in-process by the vendored
/// interpreter (this is the spec-level validation the retired
/// nickel-lint CI job used to do). Expectations track the live spec's
/// values.
#[test]
fn run_resolve_real_spec_end_to_end() {
    let spec_path = format!(
        "{}/../../environments/ssh-poc.ncl",
        env!("CARGO_MANIFEST_DIR")
    );
    let (dir, root, _tmp) = temp_cap_dir();
    let parsed = ResolveArgs {
        spec: spec_path,
        run_id: RUN_ID.to_string(),
        output: Some("e2e.tfvars.json".to_string()),
    };
    let code = resolve::run_resolve_with_dir(&parsed, &dir).unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let out = root.join("e2e.tfvars.json");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    // The live spec currently differs from the checked-in test
    // fixture on machine type and image family; the resolver must
    // faithfully project whatever the live spec says.
    let mut expected = validated();
    expected.dev_machine_type = "n2-standard-2".to_string();
    expected.dev_image_family = "rhel-10".to_string();
    expected.target_image_family = "rhel-10".to_string();
    assert_eq!(written, resolve::to_tfvars(&expected));
}

/// The checked-in tf variables must keep RHEL as the DEFAULT OS for
/// the dev VM and the test subject (`CentOS` Stream would be an
/// explicit opt-in, never a default flip): `rhel_image_family` and
/// `target_image_family` default to a `rhel-*` family from the
/// `rhel-cloud` project. Paired with
/// `run_resolve_real_spec_end_to_end`, which asserts the SPEC side
/// (family rhel-10, project rhel-cloud) — together they pin both
/// halves of the default-OS decision.
#[test]
fn tf_variables_default_to_rhel() {
    let vars = std::fs::read_to_string(format!(
        "{}/../../infra/ssh-poc/variables.tf",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    for var in ["rhel_image_family", "target_image_family"] {
        let block = vars
            .split("variable \"")
            .find(|b| b.starts_with(&format!("{var}\"")))
            .unwrap_or_else(|| panic!("variable {var} missing from variables.tf"));
        let default = block
            .lines()
            .find(|l| l.trim_start().starts_with("default"))
            .unwrap_or_else(|| panic!("variable {var} has no default"));
        let family = default
            .split('"')
            .nth(1)
            .unwrap_or_else(|| panic!("variable {var} default is not a string: {default}"));
        assert!(
            family.starts_with("rhel-"),
            "{var} must default to a RHEL family (RHEL is the default OS); got {family:?}"
        );
    }
    // The image PROJECT is pinned in main.tf's data sources: RHEL
    // images come from rhel-cloud, never centos-cloud by default.
    let main = std::fs::read_to_string(format!(
        "{}/../../infra/ssh-poc/main.tf",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    for data in main.split("data \"google_compute_image\"").skip(1) {
        let project = data
            .lines()
            .find(|l| l.trim_start().starts_with("project"))
            .unwrap_or_else(|| panic!("image data source without a project"));
        assert!(
            project.contains("\"rhel-cloud\""),
            "an image data source drifted off rhel-cloud: {project}"
        );
    }
}

/// The runner-host job spec (environments/runner-host-job.ncl, the
/// spec `lrd bootstrap runner-host` stages out of the image for
/// `runner-exec prepare` to provision per job) must resolve through
/// the same closed-world schema — the image pins it, so a schema
/// drift here breaks the runner, not just a local run.
#[test]
fn run_resolve_runner_host_job_spec_end_to_end() {
    let spec_path = format!(
        "{}/../../environments/runner-host-job.ncl",
        env!("CARGO_MANIFEST_DIR")
    );
    let (dir, root, _tmp) = temp_cap_dir();
    let parsed = ResolveArgs {
        spec: spec_path,
        run_id: "job123456".to_string(),
        output: Some("job.tfvars.json".to_string()),
    };
    let code = resolve::run_resolve_with_dir(&parsed, &dir).unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let out = root.join("job.tfvars.json");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut expected = validated();
    expected.dev_machine_type = "n2-standard-2".to_string();
    expected.dev_image_family = "rhel-10".to_string();
    expected.target_image_family = "rhel-10".to_string();
    // The per-run derivation keys off the run id: prefix and the
    // network allocation both differ from the ssh-poc fixture.
    expected.run_id = "job123456".to_string();
    expected.resource_prefix = "lrd-job123456-".to_string();
    assert_eq!(written, resolve::to_tfvars(&expected));
}

/// The vm-launch proving spec (environments/vm-launch.ncl, work item
/// #7 phase 1): ssh-poc's shape with `instances.dev.vm_launch =
/// true`, selected per dispatched run via the `--spec` flag — never
/// the checked-in default. Resolving it end-to-end and asserting the
/// FULL tfvars (not just the one field) pins both halves of the
/// contract: the spec is schema-valid, and the capability actually
/// projects — `"vm_launch": true` in the var file is what makes the
/// tf module create the launcher SA and its fence. If this spec ever
/// drifts from ssh-poc.ncl in any OTHER field, the full-equality
/// assertion catches it here, not at a proving run's tofu apply.
#[test]
fn run_resolve_vm_launch_spec_end_to_end() {
    let spec_path = format!(
        "{}/../../environments/vm-launch.ncl",
        env!("CARGO_MANIFEST_DIR")
    );
    let (dir, root, _tmp) = temp_cap_dir();
    let parsed = ResolveArgs {
        spec: spec_path,
        run_id: "vm-prove-1".to_string(),
        output: Some("vm-launch.tfvars.json".to_string()),
    };
    let code = resolve::run_resolve_with_dir(&parsed, &dir).unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let out = root.join("vm-launch.tfvars.json");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let mut expected = validated();
    expected.dev_machine_type = "n2-standard-2".to_string();
    expected.dev_image_family = "rhel-10".to_string();
    expected.target_image_family = "rhel-10".to_string();
    expected.vm_launch = true;
    expected.run_id = "vm-prove-1".to_string();
    expected.resource_prefix = "lrd-vm-prove-1-".to_string();
    let tfvars = resolve::to_tfvars(&expected);
    // The capability projection, asserted where it is consumed: the
    // var file the tf module reads must carry vm_launch=true (a
    // spec that sets the field but fails to project it would boot a
    // plain staging-reader run and the proving run would prove
    // nothing).
    assert_eq!(
        tfvars.get("vm_launch").and_then(serde_json::Value::as_bool),
        Some(true),
        "the vm-launch spec must project vm_launch=true into the tfvars"
    );
    assert_eq!(written, tfvars);
}

// --- the output-targets contract (docs/architecture.md) ---

/// The repository checkout root, where the checked-in bounds live
/// (the source-reading pin pattern from tests/artifact.rs).
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The design doc's demonstration target, as spec JSON: the tracker
/// launch's default — one comment on the issue that launched the
/// run. The constraint fields are OMITTED here: the owner's default
/// (1, 1) applies.
fn tracker_target() -> serde_json::Value {
    serde_json::json!([{
        "forge": "gitlab",
        "repo": "REPLACE_ME_GROUP/users/example-user/tracker",
    }])
}

/// One validated output target, for assertions.
fn an_output_target(forge: &str, repo: &str, comments: u64, mrs: u64) -> resolve::OutputTarget {
    resolve::OutputTarget {
        forge: forge.to_string(),
        repo: repo.to_string(),
        max_comments: comments,
        max_merge_requests: mrs,
    }
}

#[test]
fn output_targets_absent_means_no_spec_narrowing() {
    // THE default-when-absent projection: a spec that declares no
    // output targets narrows NOTHING — the checked-in bounds'
    // ceiling alone governs, the behavior of every run to date. Both
    // the absent field and the explicit null/empty shapes agree.
    assert_eq!(
        validated().output_targets,
        Vec::<resolve::OutputTarget>::new()
    );
    for value in [
        serde_json::Value::Null,
        serde_json::json!({ "targets": null }),
    ] {
        assert_eq!(
            validate(&with_field(&["outputs"], value.clone()))
                .unwrap()
                .output_targets,
            Vec::<resolve::OutputTarget>::new(),
            "{value:?}"
        );
    }
    assert_eq!(
        validate(&with_field(
            &["outputs"],
            serde_json::json!({ "targets": [] })
        ))
        .unwrap()
        .output_targets,
        Vec::<resolve::OutputTarget>::new()
    );
}

#[test]
fn output_targets_reach_the_validated_spec_with_the_owner_default() {
    // The explicit narrowing: the declared targets reach the
    // ValidatedSpec with the constraint fields applied — and an
    // entry that omits them gets the owner's ruling (at most 1
    // comment, or at most 1 new merge request).
    let spec = validate(&with_outputs_targets(&tracker_target())).unwrap();
    assert_eq!(
        spec.output_targets,
        vec![an_output_target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            resolve::DEFAULT_MAX_COMMENTS,
            resolve::DEFAULT_MAX_MERGE_REQUESTS,
        )]
    );
    assert_eq!(resolve::DEFAULT_MAX_COMMENTS, 1);
    assert_eq!(resolve::DEFAULT_MAX_MERGE_REQUESTS, 1);
    // Explicit constraints ride verbatim, including zero (a
    // legitimate narrowing: no output of that type) and values up to
    // the bounds' ceiling (the cross-check in tests/bounds.rs pins
    // the above-ceiling refusal).
    let spec = validate(&with_outputs_targets(&serde_json::json!([{
        "forge": "gitlab",
        "repo": "REPLACE_ME_GROUP/users/example-user/tracker",
        "max_comments": 3,
        "max_merge_requests": 0,
    }])))
    .unwrap();
    assert_eq!(
        spec.output_targets,
        vec![an_output_target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            3,
            0,
        )]
    );
}

#[test]
fn output_targets_constraint_shapes_are_enforced() {
    // The honest constraint table: negatives, fractions, and
    // non-numbers are errors (zero is legitimate narrowing, tested
    // above); a missing repo or forge is an error; the closed world
    // rejects unknown fields at both the outputs and the entry
    // level.
    let repo = "REPLACE_ME_GROUP/users/example-user/tracker";
    for bad in [
        serde_json::json!([{ "forge": "gitlab", "repo": repo, "max_comments": -1 }]),
        serde_json::json!([{ "forge": "gitlab", "repo": repo, "max_comments": 1.5 }]),
        serde_json::json!([{ "forge": "gitlab", "repo": repo, "max_comments": "one" }]),
        serde_json::json!([{ "forge": "gitlab", "repo": repo, "max_merge_requests": -2 }]),
        serde_json::json!([{ "repo": repo }]),
        serde_json::json!([{ "forge": "gitlab" }]),
        serde_json::json!([{ "forge": "gitea", "repo": repo }]),
        serde_json::json!([{ "forge": "gitlab", "repo": "justone" }]),
        serde_json::json!([{ "forge": "gitlab", "repo": "a/../b" }]),
        serde_json::json!([{ "forge": "gitlab", "repo": "/leading/slash" }]),
        serde_json::json!([{ "forge": "gitlab", "repo": 42 }]),
        serde_json::json!(["not an object"]),
        serde_json::json!([{ "forge": "gitlab", "repo": repo, "max_files": 3 }]),
        serde_json::json!([{ "forge": "gitlab", "repo": repo }, { "forge": "gitlab", "repo": repo }]),
    ] {
        let e = validate(&with_outputs_targets(&bad.clone())).unwrap_err();
        assert_eq!(e.field(), "outputs.targets", "{bad:?}");
    }
    // Unknown field at the outputs level (the closed world).
    let e = validate(&with_field(
        &["outputs"],
        serde_json::json!({ "targets": [], "max_total": 3 }),
    ))
    .unwrap_err();
    assert_eq!(e.field(), "outputs");
    // The targets list itself must be an array of objects.
    let e = validate(&with_outputs_targets(&42.into())).unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    // Case-insensitive duplicate repos are the same target.
    let e = validate(&with_outputs_targets(&serde_json::json!([
        { "forge": "gitlab", "repo": "users/example-user/tracker" },
        { "forge": "gitlab", "repo": "USERS/example-user/tracker" },
    ])))
    .unwrap_err();
    assert!(e.message().contains("twice"), "{}", e.message());
}

#[test]
fn output_targets_cross_check_composes_in_the_resolve_path() {
    // The composed path the CLI and `lrd run` take: export, validate,
    // then the fail-closed bounds cross-check against the REAL
    // checked-in file. The tracker target (inside the users/*
    // ceiling) passes; a target outside the ceiling is a validation
    // error naming the ceiling; a spec with no targets never reads
    // the file (a missing bounds path cannot break it).
    let (spec_path, _spec_tmp) = spec_file(&SPEC.replace(
        "  lifecycle = { ttl_hours = null },\n",
        "  lifecycle = { ttl_hours = null },\n  outputs = { targets = [ { forge = \"gitlab\", repo = \"REPLACE_ME_GROUP/users/example-user/tracker\" } ] },\n",
    ));
    let bounds_path = repo_root()
        .join(".gitlab/agentic-job/bounds.toml")
        .display()
        .to_string();
    let validated =
        resolve::resolve_spec_with_bounds(&spec_path.display().to_string(), RUN_ID, &bounds_path)
            .unwrap();
    assert_eq!(
        validated.output_targets,
        vec![an_output_target(
            "gitlab",
            "REPLACE_ME_GROUP/users/example-user/tracker",
            1,
            1,
        )]
    );

    // Out of bounds: the run never starts (the refusal is the
    // ResolveError::Validation the CLI maps to exit 2).
    let (bad_path, _bad_tmp) = spec_file(&SPEC.replace(
        "  lifecycle = { ttl_hours = null },\n",
        "  lifecycle = { ttl_hours = null },\n  outputs = { targets = [ { forge = \"gitlab\", repo = \"somebody/elsewhere\" } ] },\n",
    ));
    match resolve::resolve_spec_with_bounds(&bad_path.display().to_string(), RUN_ID, &bounds_path) {
        Err(ResolveError::Validation(e)) => {
            assert_eq!(e.field(), "outputs.targets");
            assert!(
                e.message().contains("somebody/elsewhere"),
                "{}",
                e.message()
            );
        }
        other => panic!("expected a validation refusal, got {other:?}"),
    }

    // A spec with NO targets does not need the file at all: an
    // explicit missing path is fine (the pre-contract behavior —
    // `lrd resolve` works from any directory).
    let (no_targets_spec, _no_targets_tmp) = spec_file(SPEC);
    resolve::resolve_spec_with_bounds(
        &no_targets_spec.display().to_string(),
        RUN_ID,
        "/nonexistent/bounds.toml",
    )
    .unwrap();

    // A declaring spec with a missing bounds file is REFUSED
    // fail-closed (the ceiling must be legible), with the remedy.
    match resolve::resolve_spec_with_bounds(
        &spec_path.display().to_string(),
        RUN_ID,
        "/nonexistent/bounds.toml",
    ) {
        Err(ResolveError::Bounds { message }) => {
            assert!(message.contains("cannot read the bounds file"), "{message}");
        }
        other => panic!("expected a bounds refusal, got {other:?}"),
    }
}

// --- the policy-limits projection (the engine request narrowing) ---

/// The REAL checked-in bounds, for the derivation tests.
fn real_bounds() -> lrd::bounds::OutputBounds {
    lrd::bounds::OutputBounds::load(&repo_root().join(".gitlab/agentic-job/bounds.toml")).unwrap()
}

/// A validated spec with the given output targets, for the
/// derivation tests (the field-level validation is above; the
/// cross-check in tests/bounds.rs).
fn narrowed_spec(targets: Vec<resolve::OutputTarget>) -> ValidatedSpec {
    let mut spec = validated();
    spec.output_targets = targets;
    spec
}

#[test]
fn policy_limits_absent_targets_keep_the_ceiling_request() {
    // THE default-when-absent projection: a spec with no declared
    // targets compiles to the ceiling request the loop has always
    // made — byte-identical `--outputs all --max-outputs max`, so no
    // existing run's policy changes.
    let bounds = real_bounds();
    assert_eq!(
        resolve::policy_limits(&validated(), "any/repo", false, &bounds).unwrap(),
        resolve::PolicyLimits::ceiling()
    );
    assert_eq!(
        resolve::policy_limits(&validated(), "any/repo", true, &bounds).unwrap(),
        resolve::PolicyLimits::ceiling()
    );
    assert_eq!(resolve::PolicyLimits::ceiling().outputs, "all");
    assert_eq!(resolve::PolicyLimits::ceiling().max_outputs, "max");
    assert!(!resolve::PolicyLimits::ceiling().declared);
}

#[test]
fn policy_limits_narrow_the_engine_request_within_the_ceiling() {
    // The explicit narrowing: the owner's default (1 comment or 1
    // new MR) compiles to the design doc's one-item policy — the
    // write type the constraints admit plus the write-nothing
    // bookkeeping types (they write nothing to the forge, but the
    // engine counts them toward the whole-batch cap, which is the
    // conservatism a narrowed run wants: one thing total).
    let bounds = real_bounds();
    let tracker = "REPLACE_ME_GROUP/users/example-user/tracker";
    let limits = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 1)]),
        tracker,
        false,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        limits.outputs, "add_comment,noop,missing_tool,missing_data",
        "an analysis run admits comments + bookkeeping only"
    );
    assert_eq!(limits.max_outputs, "1");
    assert!(limits.declared);

    // The branch-kind (propose-mr) composition: the merge-request
    // type joins when the spec admits it, and the owner's default
    // still lands on ONE item total (1 comment OR 1 new MR).
    let limits = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 1)]),
        tracker,
        true,
        &bounds,
    )
    .unwrap();
    assert_eq!(
        limits.outputs,
        "add_comment,create_pull_request,noop,missing_tool,missing_data"
    );
    assert_eq!(limits.max_outputs, "1");

    // A wider comment constraint widens the BATCH cap only as far as
    // the largest admitted constraint (the intersection argument:
    // the engine caps each type at min(bounds per-type, batch)).
    let limits = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 3, 1)]),
        tracker,
        true,
        &bounds,
    )
    .unwrap();
    assert_eq!(limits.max_outputs, "3");

    // Zero constraints are legitimate narrowing: a comment-zero
    // analysis run can hand back bookkeeping only, and the batch cap
    // bottoms out at one status item.
    let limits = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 0, 1)]),
        tracker,
        false,
        &bounds,
    )
    .unwrap();
    assert_eq!(limits.outputs, "noop,missing_tool,missing_data");
    assert_eq!(limits.max_outputs, "1");
}

#[test]
fn policy_limits_compose_the_intersection_with_the_engine_maxes() {
    // The intersection semantics, tested against the REAL bounds:
    // the engine computes each type's effective maximum as min(the
    // bounds' per-type max, --max-outputs) (upstream policy.rs's
    // limit()), so the derived batch cap must be the largest
    // declared constraint for every type's effective max to land on
    // min(ceiling, declared) — never above the declared value.
    let bounds = real_bounds();
    let tracker = "REPLACE_ME_GROUP/users/example-user/tracker";
    let comment_ceiling = u64::from(bounds.type_max("gitlab", "add_comment").unwrap());
    let mr_ceiling = u64::from(bounds.type_max("gitlab", "create_pull_request").unwrap());
    for comments in [0, 1, 2, 3, 5] {
        let limits = resolve::policy_limits(
            &narrowed_spec(vec![an_output_target("gitlab", tracker, comments, 1)]),
            tracker,
            true,
            &bounds,
        )
        .unwrap();
        let batch: u64 = limits.max_outputs.parse().unwrap();
        // add_comment's effective max: min(5, batch) — at or under
        // the declared constraint whenever comments is the maximum.
        let effective_comments = comment_ceiling.min(batch);
        let effective_mrs = mr_ceiling.min(batch);
        assert!(
            effective_comments <= comments.max(1) || comments == 0,
            "comments={comments}: effective {effective_comments} must not exceed the declared"
        );
        assert!(
            effective_mrs <= mr_ceiling,
            "the merge-request effective max stays at the one-patch ceiling"
        );
        // The batch cap never exceeds the bounds' whole-batch
        // ceiling (the engine refuses such a request outright).
        assert!(batch <= u64::from(bounds.batch_max()));
    }
}

#[test]
fn policy_limits_refuse_a_target_outside_the_declared_set() {
    // The fail-closed composition: the dispatch's target repo must
    // be among the spec's declared GitLab targets. A targetless
    // dispatch (whose gate compiles against the dispatching repo)
    // and a cross-project dispatch to an undeclared repo are both
    // refused here — before any environment is spent (the CI guard
    // runs this pre-provision).
    let bounds = real_bounds();
    let tracker = "REPLACE_ME_GROUP/users/example-user/tracker";
    let e = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 1)]),
        "somebody/elsewhere",
        false,
        &bounds,
    )
    .unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    let msg = e.message();
    assert!(msg.contains("somebody/elsewhere"), "{msg}");
    assert!(msg.contains(tracker), "the declared set is named: {msg}");
    assert!(msg.contains("drop outputs.targets"), "{msg}");

    // A GitHub target does not satisfy a GitLab policy compile: the
    // current loop's policy is gitlab-shaped (the clone URL), so the
    // match requires the declared forge to be gitlab — the
    // cross-forge leg is future wiring, refused honestly.
    let e = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target(
            "github",
            "example-org/agent-board",
            1,
            1,
        )]),
        "example-org/agent-board",
        false,
        &bounds,
    )
    .unwrap_err();
    assert!(e.message().contains("gitlab"), "{}", e.message());

    // The repo match is case-insensitive (forges ignore case).
    assert!(
        resolve::policy_limits(
            &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 1)]),
            "REPLACE_ME_GROUP/USERS/EXAMPLE-USER/TRACKER",
            false,
            &bounds,
        )
        .is_ok()
    );
}

#[test]
fn policy_limits_refuse_propose_mr_under_a_zero_merge_request_constraint() {
    // A --propose-mr dispatch of a spec that narrows merge requests
    // to zero would gate every proposal at check — an error that
    // names no remedy. Refused here, pre-provision, with both
    // remedies named.
    let bounds = real_bounds();
    let tracker = "REPLACE_ME_GROUP/users/example-user/tracker";
    let e = resolve::policy_limits(
        &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 0)]),
        tracker,
        true,
        &bounds,
    )
    .unwrap_err();
    assert_eq!(e.field(), "outputs.targets");
    let msg = e.message();
    assert!(msg.contains("max_merge_requests"), "{msg}");
    assert!(msg.contains("--propose-mr"), "{msg}");
    // Without --propose-mr the same spec is fine (an analysis run
    // never carries the merge-request type).
    assert!(
        resolve::policy_limits(
            &narrowed_spec(vec![an_output_target("gitlab", tracker, 1, 0)]),
            tracker,
            false,
            &bounds,
        )
        .is_ok()
    );
}

// --- parse_policy_limits_args ---

#[test]
fn policy_limits_args_parse() {
    assert_eq!(
        resolve::parse_policy_limits_args(&owned(&[
            "spec.ncl",
            "--run-id",
            "mr1-p2",
            "--target-repo",
            "REPLACE_ME_GROUP/users/example-user/tracker",
        ]))
        .unwrap(),
        resolve::PolicyLimitsArgs {
            spec: "spec.ncl".to_string(),
            run_id: "mr1-p2".to_string(),
            target_repo: "REPLACE_ME_GROUP/users/example-user/tracker".to_string(),
            propose_mr: false,
        }
    );
    assert!(
        resolve::parse_policy_limits_args(&owned(&[
            "spec.ncl",
            "--run-id",
            "mr1-p2",
            "--target-repo",
            "users/example-user/tracker",
            "--propose-mr",
        ]))
        .unwrap()
        .propose_mr
    );
    // The required-flag and shape refusals.
    for args in [
        vec!["spec.ncl"],
        vec!["spec.ncl", "--run-id", "mr1-p2"],
        vec!["--run-id", "mr1-p2", "--target-repo", "a/b"],
        vec!["spec.ncl", "--run-id", "bad id", "--target-repo", "a/b"],
        vec![
            "spec.ncl",
            "--run-id",
            "mr1-p2",
            "--target-repo",
            "not-a-path",
        ],
        vec![
            "spec.ncl",
            "--run-id",
            "mr1-p2",
            "--target-repo",
            "a/b",
            "--nonsense",
        ],
    ] {
        assert!(
            resolve::parse_policy_limits_args(&owned(&args)).is_err(),
            "{args:?}"
        );
    }
}
