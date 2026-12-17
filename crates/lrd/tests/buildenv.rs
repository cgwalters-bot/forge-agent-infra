//! Build-env catalog integration tests over the CHECKED-IN catalog
//! (environments/build-envs.toml): what ships must parse, resolve,
//! and key deterministically — the closed-world contract the
//! dispatch and the CI build job both lean on.

#![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]
#![allow(clippy::panic, reason = "tests may panic in message-bearing asserts")]

use std::path::PathBuf;

use lrd::buildenv::{self, content_key, parse_catalog};

fn catalog_text() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(buildenv::CATALOG_PATH);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[test]
fn checked_in_catalog_parses_and_resolves_every_profile() {
    let catalog = parse_catalog(&catalog_text()).unwrap();
    let names = catalog.profile_names();
    assert!(
        names.contains(&"c-basic".to_string()),
        "c-basic missing: {names:?}"
    );
    assert!(
        names.contains(&"c-example".to_string()),
        "c-example missing: {names:?}"
    );
    for name in &names {
        let resolved = catalog
            .resolve(name)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!resolved.packages.is_empty(), "empty");
        assert!(resolved.image_tag.starts_with("sha256-"));
    }
}

#[test]
fn c_example_inherits_the_c_basic_packages() {
    let catalog = parse_catalog(&catalog_text()).unwrap();
    let basic = catalog.resolve("c-basic").unwrap();
    let example = catalog.resolve("c-example").unwrap();
    for package in &basic.packages {
        assert!(
            example.packages.contains(package),
            "c-example lost inherited package {package}"
        );
    }
    // A strictly wider profile must never share the cache tag —
    // a shared tag would alias two different toolchains.
    assert_ne!(basic.image_tag, example.image_tag);
}

#[test]
fn every_profile_renders_a_shell_safe_tools_variable() {
    // The VM-native dispatch path forwards each profile's flattened
    // list as the AGENT_TOOLS variable; the transport contract
    // (comma-separated, charset-restricted, no shell hazards) must
    // hold for everything that ships.
    let catalog = parse_catalog(&catalog_text()).unwrap();
    for name in catalog.profile_names() {
        let resolved = catalog.resolve(&name).unwrap();
        let tools = buildenv::tools_variable(&resolved.packages);
        assert!(
            buildenv::is_valid_tools_variable(&tools),
            "{name}: tools variable {tools:?} is not shell-safe"
        );
        // And it is exactly the resolved list, reordered.
        let mut packages = resolved.packages.clone();
        packages.sort();
        assert_eq!(tools, packages.join(","));
    }
}

#[test]
fn catalog_edit_is_a_new_key_never_a_mutation() {
    // The same package list with one addition keys differently —
    // the property that makes a profile edit safe for in-flight
    // digest-pinned pulls (content-addressed, immutable layers).
    let catalog = parse_catalog(&catalog_text()).unwrap();
    let mut widened = catalog.resolve("c-basic").unwrap().packages;
    widened.push("ninja-build".to_string());
    assert_ne!(
        content_key(&catalog.resolve("c-basic").unwrap().packages),
        content_key(&widened)
    );
}

#[test]
fn unknown_profile_is_refused() {
    let catalog = parse_catalog(&catalog_text()).unwrap();
    assert_eq!(
        catalog.resolve("c-not-in-catalog"),
        Err(buildenv::BuildEnvError::UnknownProfile(
            "c-not-in-catalog".to_string()
        ))
    );
}
