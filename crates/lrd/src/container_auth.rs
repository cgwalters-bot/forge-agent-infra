//! `lrd container-auth`: per-user container pull credentials
//! (`containers/auth.json`) materialized onto the dev VM before the
//! build-env layer and the agent run, so `podman pull
//! registry.redhat.io/...` works — the RHEL registry that requires
//! authentication.
//!
//! This is a NEW CREDENTIAL CLASS, deliberately declared (the
//! capability-components model): the forge credential invariant ("no
//! forge credential ever reaches the guest") is untouched. A registry
//! pull credential is like the external read-only tokens — a
//! scoped credential for a service outside the publication boundary
//! — except it must live ON the guest as a file (podman reads
//! `~/.config/containers/auth.json`; there is no env-only delivery
//! like the homegit token's `GIT_CONFIG_*` trick). Honest residual,
//! stated here and in the docs: anything running as the authfile's
//! owner on the dev VM (the agent, by design) can READ the credential
//! value and can pull anything it permits. Mitigations: scope the
//! credential to registry.redhat.io pull-only (a registry service
//! account, never a Red Hat SSO account password), prefer short-lived
//! refresh tokens where the registry offers them, and rotate on any
//! suspicion. The file is written 0600 into a 0700 `~/.config`
//! hierarchy, private to root — the CI seat — like every other
//! per-user config the bootstrap writes.
//!
//! Credential flow (mirrors the homegit token up to the guest
//! boundary): the auth JSON rides a MASKED CI/pipeline variable
//! (`AGENT_CONTAINER_AUTH_JSON` per dispatch, or the project-level
//! `CONTAINER_AUTH_JSON`), is read from the ENVIRONMENT by `lrd
//! container-auth write-script --auth-env VAR` (never argv), is
//! validated HERE in tested Rust (shape: a JSON object whose `auths`
//! is a non-empty object of registry → credential entries), and is
//! embedded base64-wrapped (never raw, so no shell-quoting surface
//! and no plaintext in the generated script) into the VM-side write
//! script. The script is piped over the base64-over-iap-ssh stdin
//! channel — the same proven path as the repo/build-env/homegit
//! materializers — never in argv, never in a log, never in tf state.
//!
//! ENCODING CONTRACT (round 5, pipeline 3145639551): this module
//! expects the value in the named env var to be RAW JSON. The
//! per-dispatch `AGENT_CONTAINER_AUTH_JSON` is exactly that
//! (scripts/agent-dispatch.sh cats the --container-auth file,
//! validates it as JSON caller-side, and forwards it verbatim), but
//! the project-level `CONTAINER_AUTH_JSON` is stored BASE64-ENCODED
//! — GitLab masked variables only accept the Base64 alphabet — so
//! the CI job decodes the fallback BEFORE exporting it over this
//! variable, and invokes `lrd container-auth validate` pre-provision
//! so a wrongly-encoded or mangled value dies in seconds, not after
//! a ~15-minute provision.
//!
//! On the VM the file lands at `/root/.config/containers/auth.json`
//! BEFORE the repo materializer and build-env layer application: the
//! materializers' `sudo podman login us-east1-docker.pkg.dev` MERGES
//! its staging entry into the same authfile (read-modify-write of the
//! whole file), so the registry.redhat.io entry survives alongside
//! it.
//!
//! Testing contract (bootstrap module docs): no subprocesses, no
//! network. The unit-testable surface is the validation and
//! script-generation functions below; the VM-side execution is
//! verified by real environment runs.

use base64::Engine as _;

/// Where the authfile lands on the dev VM: root's per-user config
/// (the CI seat drives the VM as root via `lrd iap-ssh`, and the
/// materializers run podman under `sudo`, i.e. as root — so root's
/// authfile is the one podman actually reads).
pub const AUTH_FILE_PATH: &str = "/root/.config/containers/auth.json";

/// The RHEL registry that requires authentication — the reason this
/// module exists (the squid allowlist carries `registry.redhat.io`,
/// so the appliance proxy admits the pull itself; only the
/// credential was missing).
pub const RHEL_REGISTRY: &str = "registry.redhat.io";

/// Validate the auth JSON shape: a JSON object whose `auths` is a
/// non-empty object mapping registry hostnames to credential
/// entries. Fail-closed BEFORE any script is produced, so a
/// truncated or mistaken variable (a task text, a URL) dies on the
/// trusted side instead of writing garbage on the VM.
///
/// # Errors
///
/// A human-readable reason naming what was wrong with the payload.
pub fn validate_auth_json(payload: &str) -> Result<(), String> {
    validate_and_registries(payload).map(|_| ())
}

/// [`validate_auth_json`]'s check, plus the registry hostnames the
/// payload carries: the NON-SECRET confirmation `container-auth
/// validate` prints (the dispatch script prints the same list; the
/// credential value itself never appears anywhere).
///
/// # Errors
///
/// A human-readable reason naming what was wrong with the payload.
pub fn validate_and_registries(payload: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(payload).map_err(|e| format!("not valid JSON: {e}"))?;
    let Some(auths) = value.get("auths") else {
        return Err("missing the \"auths\" object (podman auth.json shape: {\"auths\": {\"registry.redhat.io\": {...}}})".to_string());
    };
    let serde_json::Value::Object(auths) = auths else {
        return Err("\"auths\" must be an object, not an array or scalar".to_string());
    };
    if auths.is_empty() {
        return Err("\"auths\" is empty — an authfile with no entries pulls nothing".to_string());
    }
    let mut registries = Vec::with_capacity(auths.len());
    for (registry, entry) in auths {
        // The registry key is what podman matches against image
        // references; a host with whitespace or a scheme cannot match
        // anything and is almost certainly a mangled variable.
        if registry.trim() != *registry
            || registry.is_empty()
            || registry.contains("://")
            || registry.contains(char::is_whitespace)
        {
            return Err(format!(
                "registry key {registry:?} is not a bare hostname (no scheme, no whitespace)"
            ));
        }
        if !entry.is_object() {
            return Err(format!(
                "entry for {registry:?} must be an object (\"auth\" and/or \"username\"/\"password\")"
            ));
        }
        registries.push(registry.clone());
    }
    registries.sort();
    Ok(registries)
}

/// The VM-side write script for the given (already-validated) auth
/// JSON. The payload rides base64-encoded — never as raw JSON in the
/// script — so there is no shell-quoting surface and no plaintext
/// credential in the generated text beyond the (reversible) encoding.
///
/// # Errors
///
/// [`validate_auth_json`]'s reasons (re-checked here so the function
/// is safe to call directly).
pub fn write_script(payload: &str) -> Result<String, String> {
    validate_auth_json(payload)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload);
    Ok(format!(
        concat!(
            "set -euo pipefail\n",
            "# lrd container-auth: per-user registry pull credentials onto the\n",
            "# dev VM. Generated by `lrd container-auth write-script`; the shape\n",
            "# check (auths object, bare hostnames) already ran on the trusted\n",
            "# side, so this script is mechanical. The credential arrives\n",
            "# base64-wrapped and never touches argv or a log.\n",
            "AUTH_JSON_B64='{encoded}'\n",
            "sudo mkdir -p -m 0700 /root/.config/containers\n",
            "printf '%s' \"$AUTH_JSON_B64\" | base64 -d",
            " | sudo tee {path} >/dev/null\n",
            "sudo chmod 0600 {path}\n",
            "# podman reads this file for registry.redhat.io pulls; the later\n",
            "# `sudo podman login us-east1-docker.pkg.dev` MERGES into it\n",
            "# (read-modify-write), preserving these entries.\n",
            "echo \"container-auth: wrote {path}\"\n",
        ),
        encoded = encoded,
        path = AUTH_FILE_PATH,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]

    use super::*;

    const VALID: &str = r#"{"auths": {"registry.redhat.io": {"auth": "dXNlcjpwYXNz"}}}"#;

    #[test]
    fn validate_accepts_the_podman_authfile_shape() {
        assert!(validate_auth_json(VALID).is_ok());
        // Multiple registries, username/password form: also fine.
        assert!(validate_auth_json(
            r#"{"auths": {"registry.redhat.io": {"auth": "eA=="}, "quay.io": {"username": "u", "password": "p"}}}"#
        )
        .is_ok());
    }

    #[test]
    fn validate_refuses_non_json() {
        let e = validate_auth_json("AGENT_TASK: fix the thing").unwrap_err();
        assert!(e.contains("not valid JSON"), "{e}");
    }

    #[test]
    fn validate_refuses_a_base64_encoded_payload() {
        // Round 5's failure: the project-level CONTAINER_AUTH_JSON is
        // stored base64-encoded (GitLab masked variables only accept
        // the Base64 alphabet), and the CI job once exported it raw —
        // serde_json's "expected value at line 1 column 1" is the
        // parse error for a base64 string (eyJ…). The decode belongs
        // to the CI job's fallback site; this pins that the Rust
        // side refuses the encoded shape rather than mis-parsing it.
        let encoded = base64::engine::general_purpose::STANDARD.encode(VALID);
        let e = validate_auth_json(&encoded).unwrap_err();
        assert!(e.contains("not valid JSON"), "{e}");
    }

    #[test]
    fn validate_accepts_a_payload_with_trailing_whitespace() {
        // A decoded project variable may carry the authfile's own
        // trailing newline (the file was encoded with `base64
        // auth.json`); the base64 round-trip preserves it, and the
        // whole path must accept the value either way.
        assert!(validate_auth_json(&format!("{VALID}\n")).is_ok());
    }

    #[test]
    fn validate_and_registries_lists_the_bare_hostnames_sorted() {
        let registries = validate_and_registries(
            r#"{"auths": {"quay.io": {"username": "u", "password": "p"}, "registry.redhat.io": {"auth": "dXNlcjpwYXNz"}}}"#,
        )
        .unwrap();
        assert_eq!(registries, ["quay.io", "registry.redhat.io"]);
        // The same refusals as validate_auth_json (it delegates).
        assert!(validate_and_registries("eyJub3QganNvbiI=").is_err());
        assert!(validate_and_registries(r#"{"auths": {}}"#).is_err());
    }

    #[test]
    fn validate_refuses_missing_or_malformed_auths() {
        assert!(validate_auth_json("{}").unwrap_err().contains("auths"));
        assert!(
            validate_auth_json(r#"{"auths": []}"#)
                .unwrap_err()
                .contains("auths")
        );
        assert!(
            validate_auth_json(r#"{"auths": {}}"#)
                .unwrap_err()
                .contains("empty")
        );
        // A registry key with a scheme or whitespace cannot match any
        // image reference — refuse it before it reaches the VM.
        assert!(
            validate_auth_json(r#"{"auths": {"https://registry.redhat.io": {}}}"#)
                .unwrap_err()
                .contains("bare hostname")
        );
        assert!(
            validate_auth_json(r#"{"auths": {"registry redhat": {}}}"#)
                .unwrap_err()
                .contains("bare hostname")
        );
        // Entries must be objects.
        assert!(
            validate_auth_json(r#"{"auths": {"registry.redhat.io": "dXNlcg=="}}"#)
                .unwrap_err()
                .contains("must be an object")
        );
    }

    #[test]
    fn write_script_embeds_base64_never_plaintext() {
        let script = write_script(VALID).unwrap();
        // The credential is base64 in the script, never raw JSON.
        assert!(!script.contains("registry.redhat.io\": {"));
        assert!(!script.contains("dXNlcjpwYXNz\""));
        // ...but the decoded payload round-trips out of the line it
        // rode in on (the VM does exactly this with base64 -d).
        let line = script
            .lines()
            .find(|l| l.starts_with("AUTH_JSON_B64="))
            .unwrap();
        let b64 = line
            .trim_start_matches("AUTH_JSON_B64='")
            .trim_end_matches('\'');
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
            VALID.as_bytes()
        );
    }

    #[test]
    fn write_script_targets_roots_config_with_private_permissions() {
        let script = write_script(VALID).unwrap();
        assert!(script.contains("sudo tee /root/.config/containers/auth.json"));
        assert!(script.contains("chmod 0600 /root/.config/containers/auth.json"));
        assert!(script.contains("mkdir -p -m 0700 /root/.config/containers"));
    }

    #[test]
    fn write_script_refuses_bad_payload_before_producing_anything() {
        assert!(write_script("not json").is_err());
        assert!(write_script(r#"{"auths": {}}"#).is_err());
    }

    #[test]
    fn the_rhel_registry_is_squid_allowlisted() {
        // The pull itself needs the appliance proxy to admit
        // registry.redhat.io EXPLICITLY: the registry lives on the
        // .io TLD, so no redhat.com entry could cover it — the
        // landed --container-auth flow installed the credential but
        // the pull would still have been refused until this entry
        // existed. If the allowlist ever drops it, this fails.
        let allow = crate::bootstrap::appliance::squid_conf(None, &[]);
        let acl = allow
            .lines()
            .find(|l| l.starts_with("acl allowed_sites"))
            .unwrap();
        assert!(
            acl.split_whitespace().any(|t| t == "registry.redhat.io"),
            "the squid allowlist no longer admits registry.redhat.io (registry pulls would fail): {acl}"
        );
    }
}
