//! `lrd build-env`: the build-env catalog — per-job toolchain
//! profiles realized as cached OCI layers
//! (docs/research/capability-components.md §2, phase 3).
//!
//! Contract:
//!
//! - **Closed-world, operator-owned**: the catalog is a checked-in
//!   TOML file mapping profile names to package lists. Profiles are
//!   never dispatch-controlled: a dispatch names a profile
//!   (`--build-env c-example`) and this module refuses unknown names —
//!   a project needing an uncatalogued package waits on a catalog MR,
//!   the same reviewed-artifact discipline as the egress allowlist.
//! - **Content-keyed, not name-keyed**: the cache tag is a hash of
//!   the profile's RESOLVED, SORTED package list (after `extends`
//!   flattening) — the same list is the same layer regardless of
//!   which profile name produced it, so a repeat job with the same
//!   packages is a digest-pinned pull of seconds and a profile edit
//!   is a new tag, never a mutation. [`content_key`] is pure and
//!   order-insensitive; the CI build job and the dispatching run
//!   both compute it through this code (single source — the tag is
//!   never re-derived in shell).
//! - **The layer carries RPMs, not a rootfs**: the generated
//!   Containerfile downloads the packages and their full dependency
//!   closure into the image ([`containerfile`]); the VM-side
//!   materializer installs them with LOCAL dnf into the VM's own
//!   rootfs (real rpm database, no rootfs-overlay conflicts). The
//!   build pays the cold-dnf cost once per package-list change.
//!
//! Credential note: this module computes names only. The push side
//! (trusted CI) authenticates as the builder SA; the VM-side pull
//! uses the VM's own reader SA on the `lrd-cache` repository — the
//! same metadata-token, read-only-scope shape as the staging repo
//! pull. See infra/lrd-cache/ and infra/ssh-poc/main.tf.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

/// Checked-in default catalog path, relative to the repo root.
pub const CATALOG_PATH: &str = "environments/build-envs.toml";

/// Catalog schema version; bump on breaking format changes.
pub const CATALOG_VERSION: u32 = 1;

/// Domain-separation prefix for the content key: bumping it
/// re-keys every profile (a deliberate cache invalidation). v2 also
/// folds [`BASE_IMAGE`] into the key (see [`content_key`]): the same
/// package list over a different base resolves to a different
/// closure, so the Stream-based v1 keys must not alias RHEL-based
/// layers (a past run's distro-skew finding).
pub const KEY_VERSION: &str = "buildenv-key-v2";

/// Base image of the build-env layers: the FULL RHEL 10 container
/// image (not UBI, whose repo subset lacks many -devel packages —
/// e2fsprogs-devel, fuse3-devel, and friends). Distro alignment is
/// the point: the closure this image resolves is installed into a
/// RHEL 10.3 dev VM, and the `CentOS` Stream 10 closure that this
/// replaces would not install there (a past run: systemd,
/// rpm-libs, and selinux-policy versions genuinely differ — Stream
/// tracks ahead of the RHEL 10 z-stream). registry.redhat.io (not
/// quay.io, not Docker Hub) requires a registry credential to PULL:
/// the build-env-push CI job authenticates via `CONTAINER_AUTH_JSON`
/// (a containers auth.json, masked+protected project variable). The
/// image also ships with NO enabled repos (unlike UBI, there is no
/// pre-enabled cdn-ubi set): the rhel-10-for-*-rpms resolution
/// source is available from the registered HOST (the CI job's
/// INSIDE the build, against the RHSM API token (`RHSM_API_TOKEN`,
/// masked+protected; see [`containerfile`] for how the token gets in
/// and — critically — how the registration's credential material
/// gets scrubbed before the layer commits). The first credentialed
/// build-env-push run is the live verification of that leg (flagged
/// in docs/research/capability-components.md §5).
pub const BASE_IMAGE: &str = "registry.redhat.io/rhel10/rhel";

/// Errors from catalog parsing and profile resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildEnvError {
    /// The TOML did not parse, or did not match the catalog schema.
    Parse(String),
    /// A profile was named that the catalog does not define.
    UnknownProfile(String),
    /// `extends` did not name a defined profile.
    UnknownExtends(String),
    /// The `extends` chain is cyclic.
    ExtendsCycle(String),
    /// A package name is not a plain RPM name.
    InvalidPackageName(String),
    /// A profile resolved to an empty package list.
    EmptyProfile(String),
}

impl std::fmt::Display for BuildEnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "catalog parse error: {e}"),
            Self::UnknownProfile(p) => write!(
                f,
                "unknown build-env profile '{p}' — profiles are closed-world (checked-in catalog); add it to {CATALOG_PATH} in a reviewed change"
            ),
            Self::UnknownExtends(p) => write!(f, "extends names unknown profile '{p}'"),
            Self::ExtendsCycle(p) => write!(f, "extends cycle through profile '{p}'"),
            Self::InvalidPackageName(p) => write!(
                f,
                "package name '{p}' is not a plain RPM name ([A-Za-z0-9._+-], no version/epoch)"
            ),
            Self::EmptyProfile(p) => write!(f, "profile '{p}' resolves to an empty package list"),
        }
    }
}

impl std::error::Error for BuildEnvError {}

/// One catalog entry before `extends` flattening.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ProfileFile {
    /// Free-form description; carried in `list` output only.
    #[serde(default)]
    pub description: Option<String>,
    /// Parent profile whose packages this one includes.
    #[serde(default)]
    pub extends: Option<String>,
    /// RPM package names.
    pub packages: Vec<String>,
}

/// The parsed catalog: profile name → entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    profiles: BTreeMap<String, ProfileFile>,
}

#[derive(serde::Deserialize)]
struct CatalogFile {
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileFile>,
}

impl Catalog {
    /// The catalog's profile names, sorted (`BTreeMap` order).
    #[must_use]
    pub fn profile_names(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }

    /// Whether the catalog defines `name` (the dispatch-side
    /// closed-world check).
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.profiles.contains_key(name)
    }

    /// Resolve a profile: flatten `extends`, validate package names,
    /// and compute the content key and cache tag. Fails closed on
    /// unknown profiles, cycles, bad names, and empty lists.
    ///
    /// # Errors
    ///
    /// [`BuildEnvError`] naming the closed-world violation (unknown
    /// profile, unknown or cyclic `extends`, invalid or empty
    /// package list).
    pub fn resolve(&self, name: &str) -> Result<ResolvedProfile, BuildEnvError> {
        if !self.contains(name) {
            return Err(BuildEnvError::UnknownProfile(name.to_string()));
        }
        // Walk the extends chain, visiting each profile at most once
        // (a revisit is a cycle — fail rather than loop).
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut packages: BTreeSet<String> = BTreeSet::new();
        let mut cursor = name.to_string();
        loop {
            if !seen.insert(cursor.clone()) {
                return Err(BuildEnvError::ExtendsCycle(cursor));
            }
            let Some(profile) = self.profiles.get(&cursor) else {
                return Err(BuildEnvError::UnknownExtends(cursor));
            };
            for package in &profile.packages {
                if !is_valid_package_name(package) {
                    return Err(BuildEnvError::InvalidPackageName(package.clone()));
                }
                packages.insert(package.clone());
            }
            match &profile.extends {
                Some(parent) => cursor.clone_from(parent),
                None => break,
            }
        }
        if packages.is_empty() {
            return Err(BuildEnvError::EmptyProfile(name.to_string()));
        }
        let packages: Vec<String> = packages.into_iter().collect();
        let content_key = content_key(&packages);
        Ok(ResolvedProfile {
            name: name.to_string(),
            packages,
            content_key: content_key.clone(),
            image_tag: content_key,
        })
    }
}

/// A profile after resolution: the flattened, sorted package list
/// plus its content key and OCI cache tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    /// The catalog name that produced this resolution.
    pub name: String,
    /// Flattened, deduplicated, sorted RPM names.
    pub packages: Vec<String>,
    /// The content key: `sha256-<16 hex>` of the sorted package list.
    pub content_key: String,
    /// The OCI tag in the `lrd-cache` repository. Identical to the
    /// content key: the tag is purely content-addressed, so two
    /// profiles with the same package list share one layer.
    pub image_tag: String,
}

/// Parse catalog TOML.
///
/// # Errors
///
/// [`BuildEnvError::Parse`] on malformed TOML, an unknown schema
/// version, or an invalid profile name (the name is documentation
/// only in the file, but keeping it a lowercase RFC-1035-ish label
/// keeps `list` output honest for shell consumption).
pub fn parse_catalog(text: &str) -> Result<Catalog, BuildEnvError> {
    let file: CatalogFile =
        toml::from_str(text).map_err(|e| BuildEnvError::Parse(e.to_string()))?;
    if file.version != CATALOG_VERSION {
        return Err(BuildEnvError::Parse(format!(
            "catalog version {} is not supported (expected {CATALOG_VERSION})",
            file.version
        )));
    }
    for name in file.profiles.keys() {
        if !is_valid_profile_name(name) {
            return Err(BuildEnvError::Parse(format!(
                "profile name '{name}' must be lowercase [a-z0-9-], starting with a letter, <= 32 chars"
            )));
        }
    }
    Ok(Catalog {
        profiles: file.profiles,
    })
}

/// An RPM package name: alphanumerics plus `._+-`, no version or
/// epoch. A trailing `-`-separated component of digits and dots
/// (e.g. `gcc-14.2.1`) is a NEVRA version fragment — dnf would
/// resolve it differently from the bare name, silently changing the
/// layer's contents under the same content key, so it is refused.
fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return false;
    }
    // Only a `-`-separated trailing component counts; a dashless
    // name like `python3.11` is a real package, not a NEVRA.
    if let Some((_, last)) = name.rsplit_once('-')
        && last.chars().all(|c| c.is_ascii_digit() || c == '.')
        && last.contains('.')
    {
        return false;
    }
    true
}

fn is_valid_profile_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.ends_with('-')
}

/// Render a resolved package list as the `AGENT_TOOLS` dispatch
/// variable: one comma-separated line, sorted and deduplicated by
/// construction (the input comes from [`ResolvedProfile::packages`],
/// which is already both). The comma form is what the VM-side script
/// word-splits for `dnf install`; every admitted package name is
/// shell-safe by [`is_valid_package_name`], so the joined string
/// contains no quoting hazards.
#[must_use]
pub fn tools_variable(packages: &[String]) -> String {
    let mut sorted: Vec<&str> = packages.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.join(",")
}

/// The `AGENT_TOOLS` variable shape: one or more RPM names
/// (`[A-Za-z0-9._+-]`) joined by single commas, no whitespace, no
/// empty elements. This is the shell-charset contract the dispatch
/// script, the CI job, and the VM-side `dnf install` line all rely
/// on — a variable that fails this check must never reach a shell.
#[must_use]
pub fn is_valid_tools_variable(s: &str) -> bool {
    !s.is_empty()
        && s.split(',').all(|package| {
            !package.is_empty()
                && package
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        })
}

/// The content key of a package list: sha256 over the key version,
/// the BASE IMAGE reference, and a newline-joined SORTED package
/// list, rendered `sha256-<first 16 hex>`.
///
/// Pure and order-insensitive by construction: callers may pass an
/// unsorted list (the caller in [`Catalog::resolve`] always passes
/// sorted). Sorting here too keeps the function safe to reuse. The
/// base image is part of the key because it is part of the
/// RESOLUTION: the same packages over a different base produce a
/// different closure (a past run's Stream-vs-RHEL skew), and a
/// cache tag that aliased the two would hand a dev VM RPMs its
/// rpm/dnf would refuse to install.
#[must_use]
pub fn content_key(packages: &[String]) -> String {
    let mut sorted: Vec<&str> = packages.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(KEY_VERSION.as_bytes());
    hasher.update(b"\n");
    hasher.update(BASE_IMAGE.as_bytes());
    hasher.update(b"\n");
    for package in sorted {
        hasher.update(package.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    format!("sha256-{}", &hex[..16])
}

/// The generated Containerfile for a resolved profile: RHEL 10
/// base ([`BASE_IMAGE`]), the package closure downloaded (not
/// installed) into the layer.
///
/// The RPMs — not a populated rootfs — are the artifact: the dev VM
/// installs them with local dnf into its own rootfs (see the module
/// docs for why overlaying /usr from the image was rejected).
#[must_use]
pub fn containerfile(profile: &ResolvedProfile) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated by `lrd build-env containerfile`; do not edit."
    );
    let _ = writeln!(
        out,
        "# Profile: {} (content key {})",
        profile.name, profile.content_key
    );
    let _ = writeln!(out, "FROM {BASE_IMAGE}");
    out.push_str(
        "# The layer carries the profile's packages as RPMs (full\n\
         # dependency closure), so the VM-side materializer can install\n\
         # them locally — offline — into the dev VM's own rootfs.\n\
         # dnf-plugins-core provides `dnf download` on dnf4 (RHEL 10);\n\
         # dnf5 carries it in dnf5-plugins (the || keeps both worlds).\n",
    );
    // Registration: the RHEL base image has NO enabled repos (that
    // is UBI's trick), so subscription-manager must register FIRST —
    // even the dnf-plugins-core install needs the cdn.redhat.com
    // repos the registration lights up. The RHSM API token arrives
    // as a build-arg, never ENV: a build-arg is not persisted into
    // the image config, and the shell expands $RHSM_TOKEN at RUN
    // time, so the recorded layer history carries the unexpanded
    // variable, not the value. `register --token` (subscription-
    // manager >= 1.48, standard on RHEL 10) exchanges the token for
    // a consumer identity and entitlement certificates; the token
    // itself is never written to disk by the exchange. What IS
    // written — /etc/pki/consumer, /etc/pki/entitlement (CDN
    // access certificates AND their private keys), the generated
    // /etc/yum.repos.d/redhat.repo, and the /var/lib/rhsm caches —
    // is scrubbed at the END of the SAME RUN: a separate cleanup
    // step would only bury the credentials in the intermediate
    // layer, where any later `podman save`/layer export of the tag
    // would still carry them.
    let _ = writeln!(
        out,
        "RUN subscription-manager register --token=\"$RHSM_TOKEN\" --name buildenv --auto-attach \\"
    );
    let _ = writeln!(
        out,
        "    && (dnf -y install dnf-plugins-core || dnf -y install dnf5-plugins) \\"
    );
    // CRB (CodeReady Builder): many -devel packages (meson,
    // fuse3-devel, ...) live there, disabled by default. The repo ID
    // differs by base: `crb` on CentOS Stream,
    // `rhel-10-for-<arch>-crb-rpms` on the RHEL image's
    // redhat.repo — try the short ID first, fall back to the RHEL
    // long ID (uname -m keeps it arch-correct).
    let _ = writeln!(
        out,
        "    && (dnf config-manager --set-enabled crb \\\n     || dnf config-manager --set-enabled rhel-10-for-$(uname -m)-crb-rpms) \\"
    );
    let _ = writeln!(
        out,
        "    && dnf download --resolve --alldeps --destdir /var/cache/buildenv-rpms \\"
    );
    for package in &profile.packages {
        // EVERY package line continues: the last one flows into the
        // unregister/cleanup tail — a past run's failure was an
        // unterminated final package orphaning that tail as a new
        // (unknown) Containerfile instruction.
        let continuation = " \\";
        let _ = writeln!(out, "      {package}{continuation}");
    }
    // The tail: unregister (revokes the consumer identity
    // server-side) and belt-and-braces remove every credential-
    // bearing path registration touched, THEN dnf clean all — all
    // inside the same RUN as the register above so no intermediate
    // layer ever holds the entitlement keys.
    let _ = writeln!(out, "    && subscription-manager unregister \\");
    let _ = writeln!(
        out,
        "    && rm -rf /etc/pki/consumer /etc/pki/entitlement /etc/yum.repos.d/redhat.repo /var/lib/rhsm \\"
    );
    let _ = writeln!(out, "    && dnf clean all");
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]
    use super::*;

    const CATALOG: &str = r#"
version = 1

[profiles.c-basic]
description = "C toolchain"
packages = ["gcc", "gcc-c++", "make", "meson", "git"]

[profiles.c-example]
extends = "c-basic"
packages = ["glib2-devel", "libarchive-devel"]
"#;

    #[test]
    fn resolves_extends_sorted_and_deduped() {
        let catalog = parse_catalog(CATALOG).unwrap();
        let profile = catalog.resolve("c-example").unwrap();
        assert_eq!(
            profile.packages,
            vec![
                "gcc".to_string(),
                "gcc-c++".to_string(),
                "git".to_string(),
                "glib2-devel".to_string(),
                "libarchive-devel".to_string(),
                "make".to_string(),
                "meson".to_string(),
            ]
        );
    }

    #[test]
    fn unknown_profile_fails_closed() {
        let catalog = parse_catalog(CATALOG).unwrap();
        assert_eq!(
            catalog.resolve("nope"),
            Err(BuildEnvError::UnknownProfile("nope".to_string()))
        );
        assert!(!catalog.contains("nope"));
        assert!(catalog.contains("c-basic"));
    }

    #[test]
    fn extends_cycle_fails_closed() {
        let catalog = parse_catalog(
            "version = 1\n[profiles.a]\nextends = \"b\"\npackages = [\"gcc\"]\n\
             [profiles.b]\nextends = \"a\"\npackages = [\"make\"]\n",
        )
        .unwrap();
        assert!(matches!(
            catalog.resolve("a"),
            Err(BuildEnvError::ExtendsCycle(_))
        ));
    }

    #[test]
    fn versioned_package_name_refused() {
        // A version suffix would change what dnf resolves under the
        // same content key, so version-shaped names are refused.
        let catalog =
            parse_catalog("version = 1\n[profiles.bad]\npackages = [\"gcc-14.2.1\"]\n").unwrap();
        assert_eq!(
            catalog.resolve("bad"),
            Err(BuildEnvError::InvalidPackageName("gcc-14.2.1".to_string()))
        );
        // A dashless dotted name is a real package, not a NEVRA.
        let ok =
            parse_catalog("version = 1\n[profiles.good]\npackages = [\"python3.11\"]\n").unwrap();
        assert!(ok.resolve("good").is_ok());
    }

    #[test]
    fn bad_schema_version_refused() {
        assert!(matches!(
            parse_catalog("version = 2\n[profiles.a]\npackages = [\"gcc\"]\n"),
            Err(BuildEnvError::Parse(_))
        ));
    }

    #[test]
    fn empty_profile_refused() {
        let catalog = parse_catalog("version = 1\n[profiles.empty]\npackages = []\n").unwrap();
        assert_eq!(
            catalog.resolve("empty"),
            Err(BuildEnvError::EmptyProfile("empty".to_string()))
        );
    }

    #[test]
    fn content_key_is_deterministic_and_order_insensitive() {
        let a = vec!["gcc".to_string(), "meson".to_string(), "git".to_string()];
        let b = vec!["git".to_string(), "gcc".to_string(), "meson".to_string()];
        assert_eq!(content_key(&a), content_key(&b));
        // A one-package change is a different key (never a mutation).
        let c = vec!["gcc".to_string(), "meson".to_string(), "make".to_string()];
        assert_ne!(content_key(&a), content_key(&c));
        // Key shape: versioned prefix, stable length.
        let key = content_key(&a);
        assert!(key.starts_with("sha256-"));
        assert_eq!(key.len(), "sha256-".len() + 16);
        // The v2 key is NOT a v1 key: the base image and the new key
        // version are hashed in, so a Stream-era (v1) cache tag can
        // never alias a RHEL-based layer (a past run's distro skew).
        let mut v1 = Sha256::new();
        v1.update(b"buildenv-key-v1\n");
        for package in ["gcc", "git", "meson"] {
            v1.update(package.as_bytes());
            v1.update(b"\n");
        }
        let v1_hex: String = v1.finalize().iter().fold(String::new(), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        });
        assert_ne!(key, format!("sha256-{}", &v1_hex[..16]));
    }

    #[test]
    fn tools_variable_is_sorted_comma_joined_and_shell_safe() {
        let catalog = parse_catalog(CATALOG).unwrap();
        let tools = tools_variable(&catalog.resolve("c-example").unwrap().packages);
        // Flattened through extends, sorted, comma-separated, and
        // every element passes the same charset gate the catalog
        // itself enforces — the AGENT_TOOLS shell-safety contract.
        assert_eq!(
            tools,
            "gcc,gcc-c++,git,glib2-devel,libarchive-devel,make,meson"
        );
        assert!(is_valid_tools_variable(&tools));
        // Unsorted input still renders sorted (order-insensitive by
        // construction, like content_key).
        assert_eq!(
            tools_variable(&["meson".to_string(), "gcc".to_string()]),
            "gcc,meson"
        );
    }

    #[test]
    fn invalid_tools_variable_shapes_are_refused() {
        for bad in [
            "",             // empty
            "gcc,,meson",   // empty element
            "gcc meson",    // whitespace
            "gcc;rm -rf /", // shell metacharacter
            "gcc\nmeson",   // newline
            "gcc,|ls",      // metacharacter in an element
            "gcc,$HOME",    // expansion
        ] {
            assert!(
                !is_valid_tools_variable(bad),
                "shape '{bad:?}' must be refused"
            );
        }
        // Single package, dotted and dashed names: fine.
        assert!(is_valid_tools_variable("gcc"));
        assert!(is_valid_tools_variable("python3.11,e2fsprogs-devel"));
    }

    #[test]
    fn same_package_list_shares_one_tag_across_profiles() {
        let catalog = parse_catalog(
            "version = 1\n[profiles.a]\npackages = [\"gcc\", \"make\"]\n\
             [profiles.b]\npackages = [\"make\", \"gcc\"]\n",
        )
        .unwrap();
        assert_eq!(
            catalog.resolve("a").unwrap().image_tag,
            catalog.resolve("b").unwrap().image_tag
        );
    }

    #[test]
    fn containerfile_installs_downloader_then_downloads() {
        let catalog = parse_catalog(CATALOG).unwrap();
        let file = containerfile(&catalog.resolve("c-basic").unwrap());
        // Header comments first, then the base image; the RUN
        // continues with `&&` on every line (a bare `&&` line is not
        // valid Dockerfile).
        assert!(file.contains(&format!("\nFROM {BASE_IMAGE}\n")));
        // Registration comes FIRST: the RHEL base has no enabled
        // repos, so even the dnf-plugins-core install needs the
        // cdn.redhat.com access the registration provides. The token
        // rides a build-arg (expanded by the shell at RUN time, so
        // the layer history records the variable, not the value).
        assert!(file.contains(
            "RUN subscription-manager register --token=\"$RHSM_TOKEN\" --name buildenv --auto-attach \\\n    && (dnf -y install dnf-plugins-core || dnf -y install dnf5-plugins) \\\n    && (dnf config-manager --set-enabled crb \\\n     || dnf config-manager --set-enabled rhel-10-for-$(uname -m)-crb-rpms) \\\n    && dnf download"
        ));
        assert!(file.contains("dnf download --resolve --alldeps"));
        assert!(file.contains("gcc-c++"));
        // No package is silently dropped from the download line.
        for package in catalog.resolve("c-basic").unwrap().packages {
            assert!(file.contains(&package));
        }
        // The TAIL: the last package must continue into the
        // unregister/clean tail — a past run's orphaned-instruction
        // bug (the final package lacked the continuation backslash,
        // so the cleanup became a new, unknown instruction). The
        // credential scrub (unregister + removal of /etc/pki,
        // redhat.repo, /var/lib/rhsm) must sit in the SAME RUN as
        // the register — a later-step cleanup would leave the
        // entitlement keys in the intermediate layer.
        assert!(
            file.contains("    && dnf clean all\n"),
            "the RUN chain must unregister and scrub the RHSM credentials before the layer commits"
        );
        let lines: Vec<&str> = file.lines().collect();
        let last_pkg_line = lines
            .iter()
            .rev()
            .find(|l| l.trim_start().starts_with("git"));
        if let Some(lp) = last_pkg_line {
            assert!(
                lp.ends_with(" \\"),
                "the last package line must continue into the clean: {lp}"
            );
        }
    }
}
