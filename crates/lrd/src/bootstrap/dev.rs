//! `lrd bootstrap dev`: idempotent host configuration for the dev VM,
//! ported from the shell-era `infra/ssh-poc/dev-init.sh` (the tested,
//! worked source of truth at the time of the port; the script is now
//! the minimal container-launch shim).
//!
//! What the shim still owns, per the design doc's "The container is
//! the bootstrap" contract: waiting for the appliance proxy to answer (up to 15
//! minutes; a fast dev VM races a slow appliance) and launching the
//! privileged bootstrap container. Everything else is here.
//!
//! The SEAT (work item #16, slice 1): the bootstrap runs as root
//! because GCE startup scripts are root — that is the platform — and
//! its job includes creating the UNPRIVILEGED user the dispatched
//! agent session runs as (`--agent-user`, default "agent"): kvm
//! group for unprivileged /dev/kvm (the nested-virt loop), subuid/
//! subgid ranges for rootless podman, a ~/src workspace and per-user
//! `OpenCode` config it owns, and — only when `--agent-sudo` opts in —
//! a passwordless-sudoers drop-in validated with `visudo -c`. The
//! privilege drop itself happens session-side (`runuser -l` in the
//! CI job), not here: the bootstrap is provisioning, the session is
//! the seat.
//!
//! All file writes go under the host root (`--host-root`, default
//! `/host` when running in the privileged container). The tooling
//! install runs against the HOST via `chroot` (the module docs'
//! host-execution boundary); the `OpenCode` v2 installer shells out in
//! the container via `std::process` (curl piped to bash), both
//! resolved via the ambient `PATH`. Per the module docs' testing
//! contract, the run path carries no injection points: the
//! unit-testable surface is the pure argv/config functions.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{
    BootstrapArgs, BootstrapError, chattr_argv, remove_readiness_marker, run_command,
    write_file_if_changed, write_readiness_marker,
};

/// The appliance's squid proxy, addressed by the dnsmasq-answered
/// internal name (never a raw IP: the name is the policy).
pub const PROXY_URL: &str = "http://lrd-appliance:3128";

/// Install-time `no_proxy`: same hostname forms as the profile.d
/// snippet minus `.internal` (faithful to the script's install-time
/// export, which predates the `.internal` addition).
const INSTALL_NO_PROXY: &str = "localhost,127.0.0.1,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev";

/// Proxy environment for child processes that must reach the network
/// through the constrained path (dnf, the `OpenCode` installer).
const INSTALL_PROXY_ENVS: [(&str, &str); 4] = [
    ("http_proxy", PROXY_URL),
    ("https_proxy", PROXY_URL),
    ("no_proxy", INSTALL_NO_PROXY),
    ("NO_PROXY", INSTALL_NO_PROXY),
];

/// The `OpenCode` v2 installer URL. The v2 installer downloads binaries
/// from opencode.ai itself (no GitHub hop), so the single allowlisted
/// domain suffices.
pub const OPENCODE_INSTALL_URL: &str = "https://opencode.ai/v2/install";

/// Pinned opencode version for the bootstrap install. "latest" is a
/// moving target whose custom-provider/model-resolution semantics may
/// differ from what our provider config was verified against (run-30
/// failed with "Model unavailable" on an unpinned install while the
/// same config+invocation worked end-to-end on 2.3.0) — CI installs
/// must never be a moving target.
pub const OPENCODE_PINNED_VERSION: &str = "2.3.0";

/// Where the v2 installer puts the binary for the invoking user; the
/// bootstrap runs as root, so the system-wide copy comes from root's
/// home.
pub(crate) const OPENCODE_INSTALL_BIN: &str = ".opencode/bin/opencode";

/// Root's home: where the container-local `OpenCode` installer
/// deposits its binary before the Rust copy onto the host below.
const ROOT_HOME: &str = "/root";

// Step names: the vocabulary shared by error messages and the
// readiness marker's `steps` array.
const STEP_UNLOCK_RESOLV: &str = "unlock resolv.conf";
const STEP_WRITE_RESOLV: &str = "write resolv.conf";
const STEP_LOCK_RESOLV: &str = "lock resolv.conf";
const STEP_WRITE_PROXY_PROFILE: &str = "write proxy profile";
const STEP_CREATE_SEAT_USER: &str = "create seat user";
const STEP_SEAT_SUBIDS: &str = "seat subid ranges";
const STEP_SEAT_WORKSPACE: &str = "seat workspace";
const STEP_WRITE_SEAT_OPENCODE_CONFIG: &str = "write seat opencode config";
const STEP_CREATE_OUTPUTS: &str = "create /outputs";
const STEP_WRITE_DNF_PROXY: &str = "write dnf proxy";
const STEP_INSTALL_TOOLING: &str = "install tooling";
const STEP_AGENT_SUDO: &str = "seat sudo";
const STEP_WRITE_REGISTRIES: &str = "write registries.conf";
const STEP_DOWNLOAD_OPENCODE: &str = "download opencode installer";
const STEP_RUN_OPENCODE_INSTALLER: &str = "run opencode installer";
const STEP_INSTALL_OPENCODE_BINARY: &str = "install opencode binary";
const STEP_WRITE_OPENCODE_CONFIG: &str = "write opencode config";
const STEP_WRITE_ROOT_OPENCODE_CONFIG: &str = "write root opencode config";

/// The default seat user (work item #16, seat slice 1): the
/// unprivileged account the dispatched agent session runs as.
/// Kept literally in sync with `resolve::DEFAULT_AGENT_USER` — the
/// resolver's spec-level default and the bootstrap's flag-level
/// default must agree (the tf module carries a third copy in its
/// own variable default; a test pins all three to "agent").
pub const DEFAULT_SEAT_USER: &str = "agent";

/// The `kvm` group (gid 36, shipped in systemd's
/// /usr/lib/sysusers.d/basic.conf on RHEL 10 — verified in a ubi10
/// container): membership gives the seat unprivileged `/dev/kvm`
/// access, which is how the nested-virt fast loop (bcvk/QEMU
/// ephemeral boots) runs as a non-root user.
const KVM_GROUP: &str = "kvm";

/// The first allocatable subuid/subgid and the block size, mirroring
/// RHEL 10's `/etc/login.defs` (shadow-utils 4.15: `SUB_UID_MIN`/
/// `SUB_GID_MIN` 524288, `SUB_UID_COUNT`/`SUB_GID_COUNT` 65536 —
/// verified in a ubi10 container). `useradd` auto-allocates the
/// first free block for every REGULAR user it creates (RHEL 10's
/// useradd has no explicit-range flag; `usermod --add-subuids/
/// --add-subgids` is the post-hoc mechanism), so these constants
/// only drive the repair path below.
const SUBID_MIN: u64 = 524_288;
const SUBID_COUNT: u64 = 65_536;
/// The login.defs `SUB_UID_MAX`/`SUB_GID_MAX`: the scan bound for a
/// free block.
const SUBID_MAX: u64 = 600_100_000;

/// The regular-user uid floor: an existing seat-name holder BELOW it
/// is an RPM/system-owned account, which the bootstrap refuses to
/// adopt (granting `kvm` to a system account is exactly the kind of
/// quiet mutation the closed-world rules elsewhere exist to stop).
const SYSTEM_UID_MAX: u32 = 1000;

/// The system-wide proxy environment for shells
/// (`/etc/profile.d/lrd-proxy.sh`), byte-for-byte as the script wrote
/// it. NOTE: no CIDR notation — curl does not honor it in `no_proxy`,
/// so internal destinations are explicit hostname forms.
#[must_use]
pub fn profile_proxy_script() -> String {
    format!(
        "export http_proxy={PROXY_URL}\n\
         export https_proxy={PROXY_URL}\n\
         export HTTP_PROXY={PROXY_URL}\n\
         export HTTPS_PROXY={PROXY_URL}\n\
         # NOTE: no CIDR notation here — curl does not honor it in no_proxy, so\n\
         # the internal destinations are listed as explicit hostname forms\n\
         # (lrd-appliance et al.) instead of 10.200.0.0/16.\n\
         export no_proxy=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev\n\
         export NO_PROXY=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev\n"
    )
}

/// The dev VM's `/etc/resolv.conf`: the appliance (dnsmasq) is the
/// only resolver. The containment-stack reasoning (the out-of-band DNS
/// server policy, the no-NAT egress block) lives in the module docs of
/// the retired script; dnsmasq alone does NOT stop guest root from
/// querying 169.254.169.254 directly — this write is bootstrap
/// convenience, not enforcement.
#[must_use]
pub fn resolv_conf(appliance_ip: &str) -> String {
    format!(
        "# lrd: the appliance (dnsmasq) is the only resolver; external\n\
         # recursion is refused by design.\n\
         nameserver {appliance_ip}\n"
    )
}

/// `/etc/containers/registries.conf`: unqualified image references
/// resolve to the staging registry. NOTE (faithful to the script):
/// `unqualified-search-registries` is NAME-RESOLUTION config, not an
/// allowlist.
#[must_use]
pub fn registries_conf() -> &'static str {
    concat!(
        "# lrd: the only sanctioned image registry is Google Artifact Registry\n",
        "# (the lrd-staging repository is addressed by full image references,\n",
        "# e.g. .../lrd-staging/forge-agent-infra:<tag>, since\n",
        "# unqualified-search-registries takes hostnames only).\n",
        "# NOTE: unqualified-search-registries is NAME-RESOLUTION config, not\n",
        "# an allowlist: fully-qualified references (and any other\n",
        "# registries.conf entries) are NOT confined by it.\n",
        "unqualified-search-registries = [\"us-east1-docker.pkg.dev\"]\n",
        "\n",
        "# Later (design pending): redirect canonical prefixes (docker.io,\n",
        "# registry.access.redhat.com) to a staging-repo mirror so arbitrary\n",
        "# FROM lines keep working without direct registry egress:\n",
        "#   [[registry]]\n",
        "#   prefix = \"docker.io\"\n",
        "#   location = \"us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/mirror/docker.io\"\n",
        "#   mirror-by-digest-only = true\n",
    )
}

/// Rewrite `/etc/dnf/dnf.conf` so exactly one authoritative `proxy=`
/// line exists: every existing line starting with `proxy=` is dropped
/// (a stale proxy from a previous bootstrap, e.g. an old appliance IP,
/// must not survive) and the current one is appended. Idempotent.
///
/// The line-oriented guarded replace is faithful to the script's
/// `sed -i '/^proxy=/d'` + append; dnf has no other `proxy=` keys that
/// this could clobber (proxy_ methods are spelled differently).
#[must_use]
pub fn set_dnf_proxy(current: &str, proxy: &str) -> String {
    let mut out = String::new();
    for line in current.lines() {
        if !line.starts_with("proxy=") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("proxy=");
    out.push_str(proxy);
    out.push('\n');
    out
}

/// The system-wide `OpenCode` provider config
/// (`/usr/local/share/lrd/opencode.json`): inference through the
/// appliance's agentgateway.
///
/// Model-id scheme (verified end to end in
/// research/dogfood-inference-setup.md): the model KEY is the name
/// the SERVER knows — opencode passes the key (not
/// `<provider>/<key>`) to the provider API, exactly like a
/// `deepseek` provider keys models by their server-side names and
/// invokes them as `deepseek/<name>`. The appliance's agentgateway
/// matches incoming names `example/*` (infra/ssh-poc/agentgateway.yaml),
/// so the key is `example/glm` — the same gateway-facing name the
/// readiness probe curls — and the invocation composes to
/// `<provider>/<key>` = `example/example/glm`. A bare-`glm` key was
/// never verified against the gateway and would send `glm`, which
/// matches no route. `"share": "disabled"` is convenience, not
/// enforcement (the user owns this file).
///
/// `"websearch": false` — the tools-fence half of the seat's
/// honesty (issue #37): opencode's BUILT-IN websearch tool is
/// registered unconditionally (verified in the pinned 2.3.0 source,
/// packages/core/src/tool/plugin/websearch.ts) and no search
/// provider exists behind this fence — the appliance proxy is
/// destination-allowlisted and carries no search route. The tool's
/// first use therefore raises a provider-selection FORM that
/// non-interactive `opencode run` cannot answer, and cancelling a
/// non-question form FAILS THE RUN (noninteractive.ts: "Cancelled a
/// request for input this run cannot answer") — the exact
/// exit-after-the-deliverable failure of Round 10 (pipeline
/// 3156028195) and bwrap-ghsa-1 (pipeline 3166507940), both green
/// at the gate and red at the process. `websearch: false` is
/// opencode 2.3.0's schema-sanctioned disable
/// (ConfigWebSearch.Selection = false | Info): the service's
/// `default()` fails with `WebSearch.Disabled`, a clean NON-FATAL tool
/// error the model recovers from. The residual is narrower than
/// registration suggests: 2.3.0 registers the tool unconditionally
/// BUT its session hooks delete it from the model-facing tool list
/// whenever `default()` fails `Disabled` — registered-but-filtered,
/// so the model should never even see it (verified in the same
/// pinned source; the registry entry remains visible to
/// tool-enumerating hooks, which is not model exposure).
#[must_use]
pub fn opencode_config_json() -> &'static str {
    // V2 provider format (opencode.ai schema). The seat is
    // credential-free: no env, no apiKey — the appliance-held INFERENCE_KEY is
    // the only key, injected on the appliance side, never on the seat.
    // Model keys are the incoming model names the appliance routes on;
    // a `modelID` here would shadow the route and strand every call.
    // The seat speaks Completions to the appliance; the gateway
    // translates upstream to Responses for the Sol models (!148).
    concat!(
        "{\n",
        "  \"providers\": {\n",
        "    \"example\": {\n",
        "      \"name\": \"Example\",\n",
        "      \"package\": \"@opencode/ai/providers/openai-compatible\",\n",
        "      \"settings\": {\n",
        "        \"baseURL\": \"http://lrd-appliance:4000/v1\"\n",
        "      },\n",
        "      \"models\": {\n",
        "        \"example/glm\": {\n",
        "          \"name\": \"GLM 5.3\"\n",
        "        },\n",
        "        \"example/sol\": {\n",
        "          \"name\": \"Sol 6.2\",\n",
        "          \"package\": \"@opencode/ai/providers/openai/responses\"\n",
        "        }\n",
        "      }\n",
        "    }\n",
        "  },\n",
        "  \"share\": \"disabled\",\n",
        "  \"websearch\": false\n",
        "}\n",
    )
}

/// The profile.d hook that seeds the per-user `OpenCode` config from the
/// system copy on first login (OS Login users are created at first
/// SSH, after the bootstrap runs).
#[must_use]
pub fn opencode_config_hook() -> &'static str {
    concat!(
        "# Seed the per-user OpenCode config from the system copy if absent.\n",
        "if [ -n \"${HOME:-}\" ] && [ -d \"$HOME\" ]; then\n",
        "  mkdir -p \"$HOME/.config/opencode\" 2>/dev/null || true\n",
        "  if [ ! -f \"$HOME/.config/opencode/opencode.json\" ]; then\n",
        "    cat /usr/local/share/lrd/opencode.json > \"$HOME/.config/opencode/opencode.json\" 2>/dev/null || true\n",
        "  fi\n",
        "fi\n",
    )
}

/// The per-user `OpenCode` config written DIRECTLY for root at
/// bootstrap time: CI drives the VM through `lrd iap-ssh --command`,
/// which lands in a NON-interactive, NON-login shell — RHEL's
/// `/etc/bashrc` early-returns and no profile.d hook runs — so the
/// seeding hook above cannot cover the CI seat (dogfood run 29
/// failed exactly there: `opencode run` answered "Model not found"
/// because root had no `~/.config/opencode/opencode.json`). The
/// bootstrap runs before any SSH session exists, so it is the right
/// place. Root is the CI login user; human OS Login users keep the
/// profile.d hook. Written 0600 into 0700 `~/.config` dirs, private
/// to root like any per-user config.
#[must_use]
pub fn root_opencode_config_path(host_root: &Path) -> std::path::PathBuf {
    host_root.join("root/.config/opencode/opencode.json")
}

/// The `dnf` argv for the tooling install, chroot-prefixed so it
/// installs into the HOST (see the module docs' host-execution
/// boundary): git and podman (input-container pulls) — all THROUGH
/// the constrained path, proving software arrives only via the
/// allowlisted proxy.
///
/// Deliberately NOT the Rust toolchain: cargo/rustfmt/clippy were
/// removed from the platform bootstrap on purpose (e4a3bf1 — the
/// dev VM is an editing seat, not a build machine; the toolchain is
/// ~500 MB and 5-8 minutes of every cold start). A dispatched agent
/// that needs to BUILD this repo installs it at run time with
/// `dnf install cargo clippy rustfmt` — RHEL 10's `AppStream` carries
/// the full toolchain ahead of this repo's `rust-version` MSRV
/// (rustc/cargo/clippy/rustfmt 1.97.1 as of RHEL 10.3), riding the
/// already-allowlisted RHUI mirror with no new egress hosts (the
/// answer to "why rustup?": nothing needs it on RHEL 10; the
/// rust-toolchain.toml pin binds only rustup itself, which the dev
/// VM does not carry). The eventual cached shape for repeated
/// builds is a rust build-env profile
/// (environments/build-envs.toml), which needs no egress at all.
#[must_use]
pub fn dnf_install_argv(host_root: &Path) -> Vec<String> {
    super::chroot_argv(host_root, &["dnf", "-y", "install", "git", "podman"])
}

/// A local user's entry in the host's `/etc/passwd`: (uid, home).
/// The pure, no-subprocess existence check the seat steps branch
/// on — the seat is a LOCAL account `useradd` created, so reading
/// the file (not `getent`) is the correct lookup; `None` means the
/// user does not exist yet.
#[must_use]
pub fn seat_user_passwd_entry(host_root: &Path, user: &str) -> Option<(u32, String)> {
    let passwd = std::fs::read_to_string(host_root.join("etc/passwd")).ok()?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[0] == user {
            let uid = fields[2].parse().ok()?;
            return Some((uid, fields[5].to_string()));
        }
    }
    None
}

/// The seat user's home in BOTH forms the bootstrap needs — the one
/// place the host↔container path mapping is stated.
///
/// THE RULE (sol architecture-review pass 2, blocker 1): the
/// bootstrap container mounts the host root at `--host-root`
/// (default `/host`), so the seat's home has TWO names in this
/// process — `/home/agent` to chroot-executed HOST commands
/// (`useradd`, `chown`, `visudo`: the chroot's root IS the host
/// root, so their arguments are host-absolute), and
/// `<host-root>/home/agent` to this process's own `std::fs`
/// operations (the module's established split: config WRITES are
/// container-side against the mount, host-mutating COMMANDS ride
/// the chroot). Mixing the forms fails on a fresh VM: the container
/// has no `/home/agent` of its own, so a container-side `mkdir` of
/// the host-relative path either fails outright (non-recursive,
/// missing parent) or silently lands in the container's throwaway
/// rootfs (recursive) — and the follow-up host-side chown then
/// finds nothing. Every seat step below derives its paths from
/// these two fields instead of re-splicing prefixes per callsite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatPaths {
    /// The seat's home as the HOST names it (field 6 of its
    /// `/etc/passwd` entry): the operand form for chroot-executed
    /// commands.
    pub home_host: PathBuf,
    /// The same home as the BOOTSTRAP CONTAINER names it (the host
    /// root mounted at `--host-root`): the operand form for direct
    /// filesystem operations in this process.
    pub home_fs: PathBuf,
}

impl SeatPaths {
    /// The workspace `~/src` as the container names it (the
    /// container-side mkdir target).
    #[must_use]
    pub fn src_fs(&self) -> PathBuf {
        self.home_fs.join("src")
    }

    /// The workspace `~/src` as the host names it (the chroot-side
    /// chown operand).
    #[must_use]
    pub fn src_host(&self) -> PathBuf {
        self.home_host.join("src")
    }

    /// The seat's per-user `OpenCode` config file as the container
    /// names it (the write target).
    #[must_use]
    pub fn opencode_config_fs(&self) -> PathBuf {
        self.home_fs.join(".config/opencode/opencode.json")
    }

    /// The config's parent directory as the host names it (the
    /// chroot-side recursive chown operand).
    #[must_use]
    pub fn opencode_config_dir_host(&self) -> PathBuf {
        self.home_host.join(".config/opencode")
    }
}

/// Resolve the seat user's passwd entry into both path forms. The
/// home comes from the HOST's `/etc/passwd` (read through the
/// mount), and an absolute host path maps onto the mount by
/// dropping its leading `/` — a passwd home is absolute by
/// definition, but a degenerate relative one joins as-is rather
/// than being rejected (the chroot form stays whatever passwd said
/// either way). `None` when the user has no entry yet.
#[must_use]
pub fn seat_paths(host_root: &Path, user: &str) -> Option<SeatPaths> {
    let (_, home) = seat_user_passwd_entry(host_root, user)?;
    let home_host = PathBuf::from(home);
    let home_fs = host_root.join(home_host.strip_prefix("/").unwrap_or(&home_host));
    Some(SeatPaths { home_host, home_fs })
}

/// Refuse a symlink (or non-directory) anywhere in the directory
/// chain from the bootstrap's host mount down to and including
/// `dir` (a container-side path). Every component that EXISTS must
/// be a real directory; missing components pass (the caller then
/// creates them as real directories). WHY: the seat user owns its
/// home, so a hostile or careless seat must never be able to
/// redirect where the root bootstrap writes or chowns through a
/// planted link — `chown -h` (see [`seat_chown_argv`]) already
/// refuses to dereference, and this check keeps the WRITE side
/// from landing inside a link-target too (the final config FILE's
/// own symlink status is separately refused by
/// `write_private_atomic`, which is what makes the two guards
/// complementary: it covers the leaf, this covers the chain).
///
/// # Errors
///
/// [`std::io::Error`] naming the offending component for a symlink
/// or non-directory, or the underlying stat failure.
pub fn ensure_no_planted_symlink(host_root: &Path, dir: &Path) -> Result<(), std::io::Error> {
    // ancestors() yields `dir` itself first, then each parent; the
    // walk stops at the mount so the container's own / and /host
    // are never inspected (they are the boundary, not seat content).
    for path in dir.ancestors().take_while(|a| *a != host_root) {
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.is_dir() => {}
            Ok(md) => {
                let what = if md.file_type().is_symlink() {
                    "a symlink"
                } else {
                    "not a directory"
                };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} is {what}: the seat user owns its home, and a planted link \
                         must not redirect the root bootstrap's writes or chowns",
                        path.display()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The `useradd` argv for the seat (chroot-prefixed so the HOST's
/// shadow-utils runs): `-m` creates the home from /etc/skel, `-G
/// kvm` grants unprivileged `/dev/kvm`. shadow-utils 4.15 (RHEL 10)
/// auto-allocates the subuid/subgid ranges from login.defs for
/// every regular user — verified in a ubi10 container
/// (`agent:524288:65536` lands in both /etc/subuid and /etc/subgid)
/// — which is why there is no explicit-range flag here.
#[must_use]
pub fn seat_useradd_argv(host_root: &Path, user: &str) -> Vec<String> {
    let mut argv = super::chroot_argv(host_root, &[]);
    argv.extend(["useradd", "-m", "-G", KVM_GROUP, user].map(String::from));
    argv
}

/// The `usermod` argv for an EXISTING seat user: `-aG kvm` appends
/// the group without replacing the others and is idempotent
/// (re-adding a member is a no-op — verified in a ubi10 container),
/// which is what makes the whole seat step safe to re-run every
/// boot.
#[must_use]
pub fn seat_usermod_groups_argv(host_root: &Path, user: &str) -> Vec<String> {
    let mut argv = super::chroot_argv(host_root, &[]);
    argv.extend(["usermod", "-aG", KVM_GROUP, user].map(String::from));
    argv
}

/// The claimed subid intervals in an `/etc/subuid` (or `/etc/subgid`)
/// body, as half-open `[start, end)` ranges. Every user's claims
/// count: a free block must avoid them all, not just the seat's.
/// Malformed lines are skipped, not fatal — including entries whose
/// `start + count` would overflow `u64` (a hand-edited or corrupted
/// file must not panic the bootstrap; `checked_add` skips them like
/// any other unparseable line).
#[must_use]
pub fn subid_intervals(contents: &str) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() == 3
            && let (Ok(start), Ok(count)) = (fields[1].parse::<u64>(), fields[2].parse::<u64>())
            && let Some(end) = start.checked_add(count)
        {
            out.push((start, end));
        }
    }
    out
}

/// Whether `user` already has an entry in a subid file.
#[must_use]
fn subid_file_has_user(contents: &str, user: &str) -> bool {
    contents
        .lines()
        .any(|line| line.split(':').next() == Some(user))
}

/// The lowest free [`SUBID_COUNT`]-sized block at or above
/// [`SUBID_MIN`] that overlaps no claimed interval — the same
/// first-fit shape shadow-utils' own allocator uses, re-implemented
/// pure so the repair path is unit-testable. `None` when the
/// login.defs window is exhausted (thousands of users; absurd in
/// practice, loud rather than wrong).
#[must_use]
pub fn first_free_subid_block(claims: &[(u64, u64)]) -> Option<(u64, u64)> {
    let mut sorted = claims.to_vec();
    sorted.sort_unstable();
    let mut candidate = SUBID_MIN;
    for &(start, end) in &sorted {
        if candidate + SUBID_COUNT <= start {
            // A gap before this claim already fits the block.
            break;
        }
        if end > candidate {
            // Skip past the overlapping claim.
            candidate = end;
        }
    }
    (candidate + SUBID_COUNT <= SUBID_MAX).then_some((candidate, candidate + SUBID_COUNT))
}

/// The `usermod` argv adding explicit subuid and/or subgid ranges
/// for the seat — the repair path for a pre-existing seat user that
/// arrived without ranges (hand-created, or created as a system
/// user before `--add-subids-for-system` semantics applied). Only
/// the MISSING file's flag is included, so an existing range is
/// never duplicated; `None` when neither is missing (nothing to
/// do). Both flags in one call is verified in a ubi10 container.
///
/// RANGE FORMAT: the blocks from [`first_free_subid_block`] are
/// HALF-OPEN `[start, end)` interval math, but usermod's
/// `FIRST-LAST` is INCLUSIVE — verified in a ubi10 container:
/// `--add-subuids 524288-589823` writes `agent:524288:65536`
/// (exactly useradd's own first allocation) while the unadjusted
/// `524288-589824` writes `65537` — one id too many. The `end - 1`
/// below is that adjustment; the test pins the pair against
/// useradd's allocation shape.
#[must_use]
#[allow(
    clippy::similar_names,
    reason = "subuid/subgid are the file names and flag names; any other spelling is worse"
)]
pub fn seat_usermod_subids_argv(
    host_root: &Path,
    user: &str,
    subuid: Option<(u64, u64)>,
    subgid: Option<(u64, u64)>,
) -> Option<Vec<String>> {
    let mut payload = vec!["usermod".to_string()];
    for (flag, range) in [("--add-subuids", subuid), ("--add-subgids", subgid)] {
        if let Some((first, end)) = range {
            payload.push(flag.to_string());
            payload.push(format!("{first}-{}", end - 1));
        }
    }
    if payload.len() == 1 {
        return None;
    }
    payload.push(user.to_string());
    let mut argv = super::chroot_argv(host_root, &[]);
    argv.extend(payload);
    Some(argv)
}

/// Create (and keep repaired) the seat's config directory chain —
/// the two-level split the delta re-review's second-order bug
/// lived in:
///
/// - `~/.config` — ROOT-OWNED, mode **0755**: traversable, so the
///   seat can READ its own config and the root-owned homegit
///   subtree beneath, but NOT writable, so the seat cannot replace
///   the parent, the homegit links, or move `.config/opencode`
///   aside. The chown set deliberately starts one level deeper (at
///   `.config/opencode`, [`SeatPaths::opencode_config_dir_host`]) —
///   chowning `.config` itself was the rejected shape: it would
///   hand the seat the directory holding the read-only homegit
///   provenance.
/// - `~/.config/opencode` — mode 0700, chowned to the seat by that
///   `chown -R -h`: the seat's private config.
///
/// The first cut created the whole chain 0700 with one recursive
/// `DirBuilder` and chowned from `.config/opencode` down — leaving
/// `.config` root-owned 0700, so the seat could not traverse into
/// its own config (`runuser -u agent -- cat` → Permission denied,
/// reproduced in ubi10; on a fresh VM the dropped session's
/// opencode never loads the example provider). The modes below are
/// set unconditionally, not only at creation, so a re-run repairs
/// a drifted shape (including the 0700 `.config` this chain
/// briefly shipped with).
///
/// # Errors
///
/// The underlying [`std::io::Error`] on create or mode failure
/// (a non-directory in the chain fails here; a symlink was already
/// refused upstream by [`ensure_no_planted_symlink`]).
pub fn create_seat_config_dirs(seat_home_fs: &Path) -> std::io::Result<()> {
    let config_root = seat_home_fs.join(".config");
    if !config_root.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&config_root)?;
    }
    let opencode_dir = config_root.join("opencode");
    if !opencode_dir.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&opencode_dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config_root, std::fs::Permissions::from_mode(0o755))?;
        std::fs::set_permissions(&opencode_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The `chown` argv handing a host path to the seat user
/// (chroot-prefixed): `chown [-R] -h <user>: <path>`. The trailing
/// colon sets the group to the user's LOGIN group (the matching
/// group useradd creates), robust against custom seat names. `-h`
/// NEVER dereferences — verified in a ubi10 container: a bare
/// `chown agent: <symlink>` FOLLOWS the link, so a seat-planted
/// `~/src -> /etc` would hand the `/etc` directory itself to the
/// seat on the next bootstrap re-run (the seat owns its home;
/// owning `/etc` means creating and replacing entries in it — a
/// privilege escalation). `-h` closes exactly that: a symlink
/// operand gets the link itself owned, never its target, and real
/// directories are unaffected.
#[must_use]
pub fn seat_chown_argv(host_root: &Path, user: &str, path: &str, recursive: bool) -> Vec<String> {
    let mut payload = vec!["chown".to_string()];
    if recursive {
        payload.push("-R".to_string());
    }
    payload.push("-h".to_string());
    payload.push(format!("{user}:"));
    payload.push(path.to_string());
    let mut argv = super::chroot_argv(host_root, &[]);
    argv.extend(payload);
    argv
}

/// The sudoers drop-in path relative to the host root: a FIXED
/// name, not per-user — flipping `agent_user` between rebuilds
/// overwrites the one file, so the previous seat name's sudo dies
/// with the opt (spec-authoritative both ways). `sudoers.d` entries
/// containing a `.` or ending in `~` are ignored by sudo;
/// `lrd-agent` is safe. The chroot-executed `visudo` argv uses the
/// same constant with a leading `/` (host-relative, per the
/// chroot's root-IS-the-host-root rule).
const SUDOERS_REL: &str = "etc/sudoers.d/lrd-agent";

/// The sudoers drop-in path. See [`SUDOERS_REL`] for the fixed-name
/// rationale.
#[must_use]
pub fn sudoers_path(host_root: &Path) -> std::path::PathBuf {
    host_root.join(SUDOERS_REL)
}

/// The sudoers drop-in content: passwordless sudo for exactly the
/// seat user. The name is validated to a POSIX login shape at BOTH
/// the resolver and `parse_args` boundaries (no `root`, no
/// whitespace/metacharacters), so a line injection through the
/// username is not reachable; `visudo -c` below is the belt to
/// that brace.
#[must_use]
pub fn sudoers_content(user: &str) -> String {
    format!("{user} ALL=(ALL) NOPASSWD: ALL\n")
}

/// The `visudo` syntax gate for the drop-in: a syntactically broken
/// `sudoers.d` file makes sudo refuse to run for EVERYONE on the
/// box, so the file is validated after writing (and removed again
/// if invalid). Chroot-prefixed (visudo comes with the sudo
/// package, which the sudo step ensures is installed first); the
/// path is [`SUDOERS_REL`] with a leading `/`, host-relative per
/// the chroot boundary's rule.
#[must_use]
pub fn visudo_check_argv(host_root: &Path) -> Vec<String> {
    super::chroot_argv(host_root, &["visudo", "-cf", &format!("/{SUDOERS_REL}")])
}

/// The container-local `curl` argv that fetches the `OpenCode` v2
/// installer: curl and bash are deliberately container-local (the
/// installer deposits its binary into the container and the copy onto
/// the host happens in Rust below), so both binaries must exist in the
/// runtime image (they are installed in the Containerfile), unlike
/// every host-mutating command.
#[must_use]
pub fn opencode_curl_argv() -> Vec<String> {
    vec![
        "curl".to_string(),
        "-fsSL".to_string(),
        OPENCODE_INSTALL_URL.to_string(),
    ]
}

/// The `bash` argv that consumes the installer on stdin: `bash -s --`
/// with the pinned version, so the installer's `--version` flag lands
/// after its own `--` and is never mistaken for a bash flag.
#[must_use]
pub fn opencode_installer_bash_argv() -> Vec<String> {
    ["-s", "--", "--version", OPENCODE_PINNED_VERSION]
        .map(String::from)
        .to_vec()
}

/// Run `lrd bootstrap dev`. The `OpenCode` installer runs with root's
/// home (`/root`); all subprocesses resolve via the ambient `PATH`.
///
/// # Errors
///
/// A [`BootstrapError`] naming the failed step; on success the
/// readiness marker is written last, atomically, under
/// `<host-root>/var/lib/lrd/bootstrap.json`.
#[allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "one linear bootstrap sequence, a step per block; the subid steps bind \
               subuid/subgid pairs — the /etc file names, any other spelling is worse"
)]
pub fn run(args: &BootstrapArgs) -> Result<(), BootstrapError> {
    let root_home = Path::new(ROOT_HOME);
    let host = &args.host_root;
    let mut steps: Vec<&'static str> = Vec::new();

    // A failed rerun must not leave the previous run's success marker
    // behind; the marker is only rewritten on full success, below.
    remove_readiness_marker(host);

    // resolv.conf, chattr-guarded exactly as the script did: -i is
    // best-effort (the file may not be immutable yet), +i is required.
    // The HOST's chattr must run (e2fsprogs is not in the ubi-minimal
    // runtime image), so both flags ride the chroot boundary against
    // the host-relative path /etc/resolv.conf (see chattr_argv).
    let resolv_path = host.join("etc/resolv.conf");
    let resolv_s = resolv_path.display().to_string();
    let unlock = chattr_argv(host, "-i");
    let unlock_refs: Vec<&str> = unlock.iter().map(String::as_str).collect();
    let _ = run_command(STEP_UNLOCK_RESOLV, &unlock_refs, &[]);
    write_file_if_changed(&resolv_path, &resolv_conf(&args.appliance_ip))
        .map_err(|e| BootstrapError::new(STEP_WRITE_RESOLV, format!("{resolv_s}: {e}")))?;
    steps.push(STEP_WRITE_RESOLV);
    let lock = chattr_argv(host, "+i");
    let lock_refs: Vec<&str> = lock.iter().map(String::as_str).collect();
    run_command(STEP_LOCK_RESOLV, &lock_refs, &[])?;
    steps.push(STEP_LOCK_RESOLV);

    // System-wide proxy environment for shells.
    let profile_path = host.join("etc/profile.d/lrd-proxy.sh");
    let profile = profile_proxy_script();
    write_file_if_changed(&profile_path, &profile).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_PROXY_PROFILE,
            format!("{}: {e}", profile_path.display()),
        )
    })?;
    steps.push(STEP_WRITE_PROXY_PROFILE);

    // The SEAT (work item #16, slice 1): the UNPRIVILEGED user the
    // dispatched agent session runs as. The bootstrap container is
    // root (GCE startup scripts are root — that is the platform);
    // it creates the seat here and everything downstream — the CI
    // session's `runuser -l`, opencode, the staged trees at ~/src,
    // the builds — runs as that user. Idempotent in both directions
    // (GCE startup scripts re-run on every boot): a missing user is
    // created, an existing one is adopted with the kvm group
    // re-asserted, and a SYSTEM account of the same name is refused
    // rather than quietly granted /dev/kvm.
    let seat = args.agent_user.as_str();
    let seat_create = match seat_user_passwd_entry(host, seat) {
        None => seat_useradd_argv(host, seat),
        Some((uid, _)) if uid >= SYSTEM_UID_MAX => seat_usermod_groups_argv(host, seat),
        Some((uid, _)) => {
            return Err(BootstrapError::new(
                STEP_CREATE_SEAT_USER,
                format!(
                    "user {seat:?} already exists with system uid {uid} (below \
                     {SYSTEM_UID_MAX}): refusing to adopt a system account as the seat \
                     — pick another instances.dev.agent_user"
                ),
            ));
        }
    };
    let seat_create_refs: Vec<&str> = seat_create.iter().map(String::as_str).collect();
    run_command(STEP_CREATE_SEAT_USER, &seat_create_refs, &[])?;
    steps.push(STEP_CREATE_SEAT_USER);

    // The seat's home in BOTH forms (see [`SeatPaths`] for the one
    // place the host↔container mapping is stated): `home_host` for
    // the chroot-executed chowns below, `home_fs` for this
    // process's own filesystem operations. useradd just created the
    // entry (or the adopted user brought it).
    let Some(paths) = seat_paths(host, seat) else {
        return Err(BootstrapError::new(
            STEP_CREATE_SEAT_USER,
            format!("user {seat:?} has no /etc/passwd entry after creation"),
        ));
    };

    // Rootless podman's subid ranges. useradd allocated them at
    // creation (RHEL 10 auto-allocates for regular users); the
    // repair path covers a pre-existing seat user that arrived
    // without ranges — computing the first free block per file, the
    // same first-fit shape shadow-utils itself uses.
    let subuid = std::fs::read_to_string(host.join("etc/subuid")).unwrap_or_default();
    let subgid = std::fs::read_to_string(host.join("etc/subgid")).unwrap_or_default();
    let subuid_missing = !subid_file_has_user(&subuid, seat);
    let subgid_missing = !subid_file_has_user(&subgid, seat);
    let subuid_block = subuid_missing
        .then(|| first_free_subid_block(&subid_intervals(&subuid)))
        .flatten();
    let subgid_block = subgid_missing
        .then(|| first_free_subid_block(&subid_intervals(&subgid)))
        .flatten();
    if (subuid_missing && subuid_block.is_none()) || (subgid_missing && subgid_block.is_none()) {
        return Err(BootstrapError::new(
            STEP_SEAT_SUBIDS,
            format!(
                "no free subuid/subgid block for the seat {seat:?} inside the login.defs \
                 window ({SUBID_MIN}..{SUBID_MAX}): rootless podman cannot be configured"
            ),
        ));
    }
    if let Some(argv) = seat_usermod_subids_argv(host, seat, subuid_block, subgid_block) {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_command(STEP_SEAT_SUBIDS, &refs, &[])?;
    }
    steps.push(STEP_SEAT_SUBIDS);

    // The safe-outputs hand-back directory: the agent writes its
    // proposals as data to /outputs/safe-outputs.jsonl (the
    // environment-side half of the "writes leave as data, not as
    // actions" contract); `lrd run` cats the file back to the host
    // before teardown. OWNED BY THE SEAT (0755, chowned below): the
    // unprivileged agent session must be able to write there, and
    // the collecting side is root, which reads anything. The
    // file's integrity is checked by `lrd validate-outputs`, not by
    // directory permissions.
    let outputs_dir = host.join("outputs");
    if !outputs_dir.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&outputs_dir)
            .map_err(|e| {
                BootstrapError::new(
                    STEP_CREATE_OUTPUTS,
                    format!("{}: {e}", outputs_dir.display()),
                )
            })?;
    }
    let outputs_chown = seat_chown_argv(host, seat, "/outputs", false);
    let outputs_chown_refs: Vec<&str> = outputs_chown.iter().map(String::as_str).collect();
    run_command(STEP_CREATE_OUTPUTS, &outputs_chown_refs, &[])?;
    steps.push(STEP_CREATE_OUTPUTS);

    // The seat's WORKSPACE: ~/src, where the dispatch materializes
    // the staged repos (the job-driven materializer creates deeper
    // parents itself and chowns the trees; owning the ROOT here
    // means the seat can always create new siblings — a root-owned
    // intermediate would let it build inside a checkout but never
    // stage a second one). Container-side path for the mkdir,
    // host-side path for the chown (the SeatPaths rule); the chain
    // check first refuses a planted symlink, so the is_dir probe
    // cannot be redirected either.
    let seat_src_fs = paths.src_fs();
    ensure_no_planted_symlink(host, &seat_src_fs).map_err(|e| {
        BootstrapError::new(
            STEP_SEAT_WORKSPACE,
            format!("{}: {e}", seat_src_fs.display()),
        )
    })?;
    if !seat_src_fs.is_dir() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&seat_src_fs)
            .map_err(|e| {
                BootstrapError::new(
                    STEP_SEAT_WORKSPACE,
                    format!("{}: {e}", seat_src_fs.display()),
                )
            })?;
    }
    let src_chown = seat_chown_argv(host, seat, &paths.src_host().display().to_string(), false);
    let src_chown_refs: Vec<&str> = src_chown.iter().map(String::as_str).collect();
    run_command(STEP_SEAT_WORKSPACE, &src_chown_refs, &[])?;
    steps.push(STEP_SEAT_WORKSPACE);

    // The seat's per-user `OpenCode` config, written DIRECTLY (the
    // run-29 precedent for root, one directory over). The directory
    // chain carries the two-level trust split (see
    // [`create_seat_config_dirs`]): `~/.config` stays ROOT-OWNED
    // 0755 — traversable so the seat can read its config and the
    // homegit subtree, not writable so it cannot replace the
    // homegit provenance — while `~/.config/opencode` is the seat's
    // private 0700 (the `chown -R -h` below starts THERE, one level
    // below `.config`, never at it). The chain is symlink-checked
    // BEFORE the creates/write, and the chown's `-h` refuses to
    // dereference — together with write_private_atomic's refusal of
    // the final file, a seat-planted link can redirect neither side.
    let seat_config_fs = paths.opencode_config_fs();
    ensure_no_planted_symlink(host, seat_config_fs.parent().unwrap_or(&seat_config_fs)).map_err(
        |e| {
            BootstrapError::new(
                STEP_WRITE_SEAT_OPENCODE_CONFIG,
                format!("{}: {e}", seat_config_fs.display()),
            )
        },
    )?;
    create_seat_config_dirs(&paths.home_fs).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_SEAT_OPENCODE_CONFIG,
            format!("{}: {e}", seat_config_fs.display()),
        )
    })?;
    super::write_private_atomic(&seat_config_fs, opencode_config_json().as_bytes()).map_err(
        |e| {
            BootstrapError::new(
                STEP_WRITE_SEAT_OPENCODE_CONFIG,
                format!("{}: {e}", seat_config_fs.display()),
            )
        },
    )?;
    let seat_config_chown = seat_chown_argv(
        host,
        seat,
        &paths.opencode_config_dir_host().display().to_string(),
        true,
    );
    let seat_config_chown_refs: Vec<&str> = seat_config_chown.iter().map(String::as_str).collect();
    run_command(
        STEP_WRITE_SEAT_OPENCODE_CONFIG,
        &seat_config_chown_refs,
        &[],
    )?;
    steps.push(STEP_WRITE_SEAT_OPENCODE_CONFIG);

    // dnf through the proxy, written authoritatively (guarded
    // replace: no stale proxy line survives).
    let dnf_conf_path = host.join("etc/dnf/dnf.conf");
    let current = std::fs::read_to_string(&dnf_conf_path).unwrap_or_default();
    let rewritten = set_dnf_proxy(&current, PROXY_URL);
    write_file_if_changed(&dnf_conf_path, &rewritten).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_DNF_PROXY,
            format!("{}: {e}", dnf_conf_path.display()),
        )
    })?;
    steps.push(STEP_WRITE_DNF_PROXY);

    // Tooling through the constrained path, installed into the HOST
    // (chroot: the host's dnf, the host's RPM database). The proxy
    // rides the environment (the script relied on dnf.conf, which the
    // container does not see for its own dnf).
    let tooling = dnf_install_argv(host);
    let tooling_refs: Vec<&str> = tooling.iter().map(String::as_str).collect();
    run_command(STEP_INSTALL_TOOLING, &tooling_refs, &INSTALL_PROXY_ENVS)?;
    steps.push(STEP_INSTALL_TOOLING);

    // The sudo opt-in (instances.dev.agent_sudo): passwordless sudo
    // for the seat, the spec-declared, trust-model-recorded
    // exception to the unprivileged-by-default seat. Deterministic
    // in BOTH directions: true writes and validates the drop-in;
    // false removes any stale one, so a rebuild that flips the opt
    // back leaves no grant behind.
    let sudoers = sudoers_path(host);
    if args.agent_sudo {
        // sudo ships in RHEL's @core, but a minimal image (the UBI
        // family, verified) can lack it; ensure it so the drop-in is
        // never silently inert. Idempotent dnf, same constrained
        // egress as the tooling install above.
        if !host.join("usr/bin/sudo").is_file() {
            let install = super::chroot_argv(host, &["dnf", "-y", "install", "sudo"]);
            let install_refs: Vec<&str> = install.iter().map(String::as_str).collect();
            run_command(STEP_AGENT_SUDO, &install_refs, &INSTALL_PROXY_ENVS)?;
        }
        write_file_if_changed(&sudoers, &sudoers_content(seat)).map_err(|e| {
            BootstrapError::new(STEP_AGENT_SUDO, format!("{}: {e}", sudoers.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 0440, the sudoers.d convention: sudo refuses
            // world-writable files; root-only-write is the rule.
            // Applied unconditionally so a drifted mode is repaired
            // even when the bytes were unchanged.
            std::fs::set_permissions(&sudoers, std::fs::Permissions::from_mode(0o440)).map_err(
                |e| BootstrapError::new(STEP_AGENT_SUDO, format!("{}: {e}", sudoers.display())),
            )?;
        }
        // A syntactically broken sudoers.d file makes sudo refuse
        // to run for EVERYONE on the box: validate, and on failure
        // remove the file before failing the bootstrap (the seat
        // error is recoverable; a broken sudo is not).
        let check = visudo_check_argv(host);
        let check_refs: Vec<&str> = check.iter().map(String::as_str).collect();
        if let Err(e) = run_command(STEP_AGENT_SUDO, &check_refs, &[]) {
            let _ = std::fs::remove_file(&sudoers);
            return Err(e);
        }
    } else {
        match std::fs::remove_file(&sudoers) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BootstrapError::new(
                    STEP_AGENT_SUDO,
                    format!("removing {}: {e}", sudoers.display()),
                ));
            }
        }
    }
    steps.push(STEP_AGENT_SUDO);

    // Registry/API name resolution over Private Google Access: the
    // name pins live in the appliance's dnsmasq; the dev VM's
    // resolv.conf points there, so no /etc/hosts pin is needed here.
    let registries_path = host.join("etc/containers/registries.conf");
    write_file_if_changed(&registries_path, registries_conf()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_REGISTRIES,
            format!("{}: {e}", registries_path.display()),
        )
    })?;
    steps.push(STEP_WRITE_REGISTRIES);

    // OpenCode v2, installed through the constrained egress. The
    // installer is fetched with curl and piped to bash (stdin, never a
    // temp file the installer could be swapped out from under).
    // NOTE: curl and bash are deliberately CONTAINER-local commands —
    // the installer deposits its binary into the container's /root and
    // the copy onto the host happens in Rust below — so both binaries
    // must exist in the runtime image (they are installed in the
    // Containerfile), unlike every host-mutating command above. This
    // piping is the one spawn that cannot ride [`run_command`] (its
    // stdout feeds bash's stdin); it stays ambient-PATH, no injection.
    let curl_argv = opencode_curl_argv();
    let curl_refs: Vec<&str> = curl_argv.iter().map(String::as_str).collect();
    let download = Command::new(curl_refs[0])
        .args(&curl_refs[1..])
        .envs(INSTALL_PROXY_ENVS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            BootstrapError::new(STEP_DOWNLOAD_OPENCODE, format!("failed to run curl: {e}"))
        })?;
    if !download.status.success() {
        return Err(BootstrapError::new(
            STEP_DOWNLOAD_OPENCODE,
            format!(
                "curl {OPENCODE_INSTALL_URL} exited with {}: {}",
                download.status,
                String::from_utf8_lossy(&download.stderr).trim()
            ),
        ));
    }
    steps.push(STEP_DOWNLOAD_OPENCODE);

    let mut bash = Command::new("bash")
        .args(opencode_installer_bash_argv())
        .envs(INSTALL_PROXY_ENVS)
        .env("HOME", root_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            BootstrapError::new(
                STEP_RUN_OPENCODE_INSTALLER,
                format!("failed to run bash: {e}"),
            )
        })?;
    if let Some(mut stdin) = bash.stdin.take() {
        // A dead bash shows up as a broken pipe here; the wait below
        // reports the real status either way.
        let _ = stdin.write_all(&download.stdout);
    }
    let status = bash.wait().map_err(|e| {
        BootstrapError::new(
            STEP_RUN_OPENCODE_INSTALLER,
            format!("waiting for installer: {e}"),
        )
    })?;
    if !status.success() {
        return Err(BootstrapError::new(
            STEP_RUN_OPENCODE_INSTALLER,
            format!("opencode installer exited with {status}"),
        ));
    }
    steps.push(STEP_RUN_OPENCODE_INSTALLER);

    // The installer installed to the invoking user's context; the
    // bootstrap runs as root, so install system-wide. The script
    // silently skipped a missing binary; here it is an error — a
    // bootstrap that "succeeds" without opencode hides the failure
    // until first use.
    let installed = root_home.join(OPENCODE_INSTALL_BIN);
    let binary = host.join("usr/local/bin/opencode");
    if !installed.is_file() {
        return Err(BootstrapError::new(
            STEP_INSTALL_OPENCODE_BINARY,
            format!(
                "installer did not produce {} (expected the v2 installer to install it)",
                installed.display()
            ),
        ));
    }
    if let Some(parent) = binary.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            BootstrapError::new(
                STEP_INSTALL_OPENCODE_BINARY,
                format!("{}: {e}", parent.display()),
            )
        })?;
    }
    // Skip the copy when the host binary already matches (mode is
    // still re-applied below): idempotent down to timestamps.
    let current = std::fs::read(&binary);
    let fresh = std::fs::read(&installed).map_err(|e| {
        BootstrapError::new(
            STEP_INSTALL_OPENCODE_BINARY,
            format!("reading {}: {e}", installed.display()),
        )
    })?;
    let needs_write = match current {
        Ok(old) => old != fresh,
        Err(_) => true,
    };
    if needs_write {
        std::fs::write(&binary, &fresh).map_err(|e| {
            BootstrapError::new(
                STEP_INSTALL_OPENCODE_BINARY,
                format!("writing {}: {e}", binary.display()),
            )
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
            BootstrapError::new(
                STEP_INSTALL_OPENCODE_BINARY,
                format!("{}: {e}", binary.display()),
            )
        })?;
    }
    steps.push(STEP_INSTALL_OPENCODE_BINARY);

    // OpenCode provider config, written once system-wide; the
    // profile.d hook copies it into any user's config on first login.
    let share_path = host.join("usr/local/share/lrd/opencode.json");
    write_file_if_changed(&share_path, opencode_config_json()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_OPENCODE_CONFIG,
            format!("{}: {e}", share_path.display()),
        )
    })?;
    let hook_path = host.join("etc/profile.d/lrd-opencode-config.sh");
    write_file_if_changed(&hook_path, opencode_config_hook()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_OPENCODE_CONFIG,
            format!("{}: {e}", hook_path.display()),
        )
    })?;
    steps.push(STEP_WRITE_OPENCODE_CONFIG);

    // The per-user config for root, written DIRECTLY (the profile.d
    // hook above only fires on interactive login; CI's iap-ssh
    // --command shell is neither). 0700 dirs, 0600 file: private to
    // root, like any ~/.config content. write_private_atomic also
    // refuses a planted symlink at the destination, so the write
    // cannot be redirected elsewhere on the host.
    let root_config = root_opencode_config_path(host);
    if let Some(parent) = root_config.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                BootstrapError::new(
                    STEP_WRITE_ROOT_OPENCODE_CONFIG,
                    format!("{}: {e}", parent.display()),
                )
            })?;
    }
    super::write_private_atomic(&root_config, opencode_config_json().as_bytes()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_ROOT_OPENCODE_CONFIG,
            format!("{}: {e}", root_config.display()),
        )
    })?;
    steps.push(STEP_WRITE_ROOT_OPENCODE_CONFIG);

    // LAST, only on full success: the readiness marker (atomic
    // tmp+rename), the input for the rebuild's readiness check
    // and later status display.
    write_readiness_marker(host, "dev", &steps)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests may unwrap fixed fixtures and panic on impossible branches"
    )]

    use super::*;

    /// Byte-for-byte fixtures ported from dev-init.sh.
    const PROFILE_SCRIPT: &str = "export http_proxy=http://lrd-appliance:3128
export https_proxy=http://lrd-appliance:3128
export HTTP_PROXY=http://lrd-appliance:3128
export HTTPS_PROXY=http://lrd-appliance:3128
# NOTE: no CIDR notation here — curl does not honor it in no_proxy, so
# the internal destinations are listed as explicit hostname forms
# (lrd-appliance et al.) instead of 10.200.0.0/16.
export no_proxy=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev
export NO_PROXY=localhost,127.0.0.1,.internal,lrd-appliance,us-east1-docker.pkg.dev,.pkg.dev
";

    const RESOLV: &str = "# lrd: the appliance (dnsmasq) is the only resolver; external
# recursion is refused by design.
nameserver 10.200.1.10
";

    const REGISTRIES: &str = r#"# lrd: the only sanctioned image registry is Google Artifact Registry
# (the lrd-staging repository is addressed by full image references,
# e.g. .../lrd-staging/forge-agent-infra:<tag>, since
# unqualified-search-registries takes hostnames only).
# NOTE: unqualified-search-registries is NAME-RESOLUTION config, not
# an allowlist: fully-qualified references (and any other
# registries.conf entries) are NOT confined by it.
unqualified-search-registries = ["us-east1-docker.pkg.dev"]

# Later (design pending): redirect canonical prefixes (docker.io,
# registry.access.redhat.com) to a staging-repo mirror so arbitrary
# FROM lines keep working without direct registry egress:
#   [[registry]]
#   prefix = "docker.io"
#   location = "us-east1-docker.pkg.dev/REPLACE_ME_PROJECT/lrd-staging/mirror/docker.io"
#   mirror-by-digest-only = true
"#;

    const OPENCODE_JSON: &str = r#"{
  "providers": {
    "example": {
      "name": "Example",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {
        "baseURL": "http://lrd-appliance:4000/v1"
      },
      "models": {
        "example/glm": {
          "name": "GLM 5.3"
        },
        "example/sol": {
          "name": "Sol 6.2",
          "package": "@opencode/ai/providers/openai/responses"
        }
      }
    }
  },
  "share": "disabled",
  "websearch": false
}
"#;

    const OPENCODE_HOOK: &str = r#"# Seed the per-user OpenCode config from the system copy if absent.
if [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then
  mkdir -p "$HOME/.config/opencode" 2>/dev/null || true
  if [ ! -f "$HOME/.config/opencode/opencode.json" ]; then
    cat /usr/local/share/lrd/opencode.json > "$HOME/.config/opencode/opencode.json" 2>/dev/null || true
  fi
fi
"#;

    #[test]
    fn profile_proxy_script_matches_script_fixture() {
        assert_eq!(profile_proxy_script(), PROFILE_SCRIPT);
    }

    #[test]
    fn resolv_conf_substitutes_the_appliance_ip() {
        assert_eq!(resolv_conf("10.200.1.10"), RESOLV);
        assert_eq!(
            resolv_conf("10.0.0.9"),
            "# lrd: the appliance (dnsmasq) is the only resolver; external\n\
             # recursion is refused by design.\n\
             nameserver 10.0.0.9\n"
        );
    }

    #[test]
    fn registries_conf_matches_script_fixture() {
        assert_eq!(registries_conf(), REGISTRIES);
    }

    #[test]
    fn opencode_config_matches_script_fixtures() {
        assert_eq!(opencode_config_json(), OPENCODE_JSON);
        assert_eq!(opencode_config_hook(), OPENCODE_HOOK);
    }

    #[test]
    fn opencode_model_id_composes_with_the_ci_invocation() {
        // The model KEY is the gateway-facing name (opencode passes
        // the key, not <provider>/<key>, to the provider API), and
        // the invocation composes to <provider>/<key>:
        // example/example/glm — what CI passes to `opencode run --model`.
        // The gateway routes on the incoming name (example/*, example/sol),
        // so a `modelID` here would shadow the route and strand every call.
        // The seat is credential-free: no env, no apiKey; the only key
        // is the appliance-held one, and the provider kind rides the
        // default runtime (openai-compatible) speaking Completions.
        let cfg: serde_json::Value = serde_json::from_str(opencode_config_json()).unwrap();
        assert_eq!(
            cfg["providers"]["example"]["models"]["example/glm"],
            serde_json::json!({"name": "GLM 5.3"})
        );
        assert_eq!(
            cfg["providers"]["example"]["models"]["example/sol"],
            serde_json::json!({"name": "Sol 6.2", "package": "@opencode/ai/providers/openai/responses"})
        );
        assert!(
            cfg["providers"]["example"].get("env").is_none(),
            "the seat is credential-free by design — the appliance-held key is the only one"
        );
        assert_eq!(
            cfg["providers"]["example"]["settings"]["baseURL"],
            "http://lrd-appliance:4000/v1"
        );
    }

    #[test]
    fn root_opencode_config_targets_root_through_the_host_mount() {
        // The direct per-user write for the CI seat: through the
        // bootstrap container's host mount, into root's ~/.config.
        assert_eq!(
            root_opencode_config_path(Path::new("/host")),
            std::path::PathBuf::from("/host/root/.config/opencode/opencode.json")
        );
    }

    #[test]
    fn set_dnf_proxy_adds_to_empty_conf() {
        assert_eq!(
            set_dnf_proxy("", PROXY_URL),
            "proxy=http://lrd-appliance:3128\n"
        );
    }

    #[test]
    fn set_dnf_proxy_replaces_stale_line_and_keeps_the_rest() {
        let current = "[main]\ngpgcheck=1\nproxy=http://10.0.0.1:3128\ninstallonly_limit=3\n";
        assert_eq!(
            set_dnf_proxy(current, PROXY_URL),
            "[main]\ngpgcheck=1\ninstallonly_limit=3\nproxy=http://lrd-appliance:3128\n"
        );
    }

    #[test]
    fn set_dnf_proxy_is_idempotent() {
        let once = set_dnf_proxy("[main]\nproxy=http://old:3128\n", PROXY_URL);
        assert_eq!(set_dnf_proxy(&once, PROXY_URL), once);
    }

    #[test]
    fn set_dnf_proxy_only_matches_line_start() {
        // A commented or suffixed proxy mention is not a dnf proxy
        // directive; only `^proxy=` lines are rewritten (sed parity).
        let current = "# proxy=commented\nmetadata_proxy=none\n";
        assert_eq!(
            set_dnf_proxy(current, PROXY_URL),
            "# proxy=commented\nmetadata_proxy=none\nproxy=http://lrd-appliance:3128\n"
        );
    }

    #[test]
    fn dnf_install_argv_targets_the_host_via_chroot() {
        assert_eq!(
            dnf_install_argv(Path::new("/host")),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "dnf".to_string(),
                "-y".to_string(),
                "install".to_string(),
                "git".to_string(),
                "podman".to_string(),
            ]
        );
    }

    #[test]
    fn seat_useradd_and_usermod_target_the_host_via_chroot() {
        // useradd: -m (home from skel), -G kvm (unprivileged
        // /dev/kvm); RHEL 10's shadow-utils auto-allocates the
        // subid ranges for regular users, so there is no range flag
        // here.
        assert_eq!(
            seat_useradd_argv(Path::new("/host"), "agent"),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "useradd".to_string(),
                "-m".to_string(),
                "-G".to_string(),
                "kvm".to_string(),
                "agent".to_string(),
            ]
        );
        // The exists-path: -aG appends (never replaces), idempotent.
        assert_eq!(
            seat_usermod_groups_argv(Path::new("/host"), "agent"),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "usermod".to_string(),
                "-aG".to_string(),
                "kvm".to_string(),
                "agent".to_string(),
            ]
        );
    }

    #[test]
    fn seat_usermod_subids_argv_only_carries_missing_files() {
        // Both missing: both flags, one call (the verified ubi10
        // shape). THE RANGE PIN (S1): the block from
        // first_free_subid_block is half-open [524288, 589824), but
        // usermod's FIRST-LAST is INCLUSIVE — the argv must read
        // 524288-589823, which writes `agent:524288:65536`, exactly
        // what useradd's own first allocation produces (verified in
        // a ubi10 container; the unadjusted 524288-589824 writes
        // 65537 — one id too many).
        let first_block = first_free_subid_block(&[]).unwrap();
        assert_eq!(first_block, (524_288, 589_824));
        assert_eq!(
            seat_usermod_subids_argv(
                Path::new("/host"),
                "agent",
                Some(first_block),
                Some(first_block)
            )
            .unwrap(),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "usermod".to_string(),
                "--add-subuids".to_string(),
                // 524288 + 65536 entries, INCLUSIVE last = 589823.
                "524288-589823".to_string(),
                "--add-subgids".to_string(),
                "524288-589823".to_string(),
                "agent".to_string(),
            ]
        );
        // Only subgid missing: only that flag (an existing range is
        // never duplicated), and the ranges may differ per file —
        // the second free block [589824, 655360) adjusts the same
        // way.
        assert_eq!(
            seat_usermod_subids_argv(Path::new("/host"), "agent", None, Some((589_824, 655_360)))
                .unwrap(),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "usermod".to_string(),
                "--add-subgids".to_string(),
                "589824-655359".to_string(),
                "agent".to_string(),
            ]
        );
        // Nothing missing: nothing to run.
        assert_eq!(
            seat_usermod_subids_argv(Path::new("/host"), "agent", None, None),
            None
        );
    }

    #[test]
    fn subid_intervals_parses_the_shadow_format() {
        assert_eq!(
            subid_intervals("agent:524288:65536\nsecond:589824:65536\n"),
            vec![(524_288, 589_824), (589_824, 655_360)]
        );
        // Malformed lines are skipped, not fatal (a hand-edited
        // file must not break the allocator), and an empty file has
        // no claims.
        assert_eq!(subid_intervals(""), Vec::<(u64, u64)>::new());
        assert_eq!(
            subid_intervals("garbage\nno:fields\nx:nota:number\nroot:100000:65536\n"),
            vec![(100_000, 165_536)]
        );
        // An entry whose start+count overflows u64 is skipped like
        // any other malformed line (checked_add; a corrupted file
        // must not panic the bootstrap).
        assert_eq!(
            subid_intervals(concat!(
                "ok:100:10\n",
                "overflow:18446744073709551615:2\n",
                "overflow2:18446744073709551614:2\n",
                "also-ok:200:10\n",
            )),
            vec![(100, 110), (200, 210)]
        );
    }

    #[test]
    fn first_free_subid_block_is_the_shadow_first_fit() {
        // Empty: the first block of the window (what useradd gives
        // the first regular user on RHEL 10 — the verified ubi10
        // value).
        assert_eq!(first_free_subid_block(&[]), Some((524_288, 589_824)));
        // One user (the first allocation): the next block.
        assert_eq!(
            first_free_subid_block(&[(524_288, 589_824)]),
            Some((589_824, 655_360))
        );
        // A gap before a later claim fits a block.
        assert_eq!(
            first_free_subid_block(&[(600_000, 700_000)]),
            Some((524_288, 589_824))
        );
        // Legacy below-window claims do not block.
        assert_eq!(
            first_free_subid_block(&[(100_000, 165_536)]),
            Some((524_288, 589_824))
        );
        // A claim overlapping the candidate pushes past it.
        assert_eq!(
            first_free_subid_block(&[(500_000, 530_000)]),
            Some((530_000, 595_536))
        );
        // Unsorted input is fine (the allocator sorts).
        assert_eq!(
            first_free_subid_block(&[(589_824, 655_360), (524_288, 589_824)]),
            Some((655_360, 720_896))
        );
        // Exhausted window: None, loud not wrong.
        assert_eq!(first_free_subid_block(&[(0, SUBID_MAX)]), None);
    }

    #[test]
    fn sudoers_shapes_are_exact() {
        assert_eq!(
            sudoers_path(Path::new("/host")),
            std::path::PathBuf::from("/host/etc/sudoers.d/lrd-agent")
        );
        assert_eq!(sudoers_content("agent"), "agent ALL=(ALL) NOPASSWD: ALL\n");
        assert_eq!(
            visudo_check_argv(Path::new("/host")),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "visudo".to_string(),
                "-cf".to_string(),
                "/etc/sudoers.d/lrd-agent".to_string(),
            ]
        );
    }

    #[test]
    fn seat_chown_uses_the_login_group_form_and_never_dereferences() {
        // "user:" (trailing colon) sets the group to the user's
        // LOGIN group — robust against custom seat names whose
        // group spelling might differ. -h never dereferences: a
        // bare `chown agent: <symlink>` FOLLOWS the link (verified
        // in a ubi10 container — a seat-planted ~/src -> /etc would
        // hand /etc to the seat), so every seat chown carries -h.
        assert_eq!(
            seat_chown_argv(Path::new("/host"), "agent", "/outputs", false),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "chown".to_string(),
                "-h".to_string(),
                "agent:".to_string(),
                "/outputs".to_string(),
            ]
        );
        assert_eq!(
            seat_chown_argv(
                Path::new("/host"),
                "dev-agent",
                "/home/dev-agent/.config",
                true
            ),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "chown".to_string(),
                "-R".to_string(),
                "-h".to_string(),
                "dev-agent:".to_string(),
                "/home/dev-agent/.config".to_string(),
            ]
        );
    }

    #[test]
    fn seat_passwd_entry_reads_uid_and_home() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/home/agent:/bin/bash\n",
        )
        .unwrap();
        assert_eq!(
            seat_user_passwd_entry(&dir, "agent"),
            Some((1000, "/home/agent".to_string()))
        );
        assert_eq!(
            seat_user_passwd_entry(&dir, "root"),
            Some((0, "/root".to_string()))
        );
        assert_eq!(seat_user_passwd_entry(&dir, "missing"), None);
    }

    #[test]
    fn seat_paths_states_the_host_container_mapping_once() {
        // The one derivation of the two forms: the passwd home is
        // the HOST-absolute path (chroot operands), and the
        // container-side form is the same path under the mount.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/home/agent:/bin/bash\n",
        )
        .unwrap();
        let paths = seat_paths(&dir, "agent").unwrap();
        assert_eq!(paths.home_host, PathBuf::from("/home/agent"));
        assert_eq!(paths.home_fs, dir.join("home/agent"));
        // The derived seat paths keep the two forms paired: fs for
        // container-side writes, host for chroot-side chowns.
        assert_eq!(paths.src_fs(), dir.join("home/agent/src"));
        assert_eq!(paths.src_host(), PathBuf::from("/home/agent/src"));
        assert_eq!(
            paths.opencode_config_fs(),
            dir.join("home/agent/.config/opencode/opencode.json")
        );
        assert_eq!(
            paths.opencode_config_dir_host(),
            PathBuf::from("/home/agent/.config/opencode")
        );
        // A custom home (not /home/<name>) maps the same way.
        std::fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/var/lib/agent:/bin/bash\n",
        )
        .unwrap();
        let custom = seat_paths(&dir, "agent").unwrap();
        assert_eq!(custom.home_host, PathBuf::from("/var/lib/agent"));
        assert_eq!(custom.home_fs, dir.join("var/lib/agent"));
        // A missing user resolves to None (the create path's
        // precondition).
        assert_eq!(seat_paths(&dir, "nobody-here"), None);
    }

    #[test]
    fn seat_config_dir_modes_pin_the_trust_split() {
        // The delta re-review's second-order bug: the recursive
        // DirBuilder created ~/.config root-owned 0700 and the
        // chown starts one level deeper (.config/opencode), so the
        // seat could not traverse into its own config — on a fresh
        // VM the dropped session's opencode never loads the example
        // provider. The pinned expectations (the ownership halves
        // are proven by the chown-argv test plus the recorded ubi10
        // replay; the modes here):
        //   ~/.config          root-owned 0755 — traversable, not
        //                      seat-writable (the homegit
        //                      provenance beneath stays put)
        //   ~/.config/opencode seat-owned (the chown -R -h starts
        //                      there, never at .config) 0700 — the
        //                      seat's private config
        //   opencode.json      seat-owned 0600 (write_private_atomic
        //                      + that chown)
        // And the chown OPERAND is pinned by the pair:
        // opencode_config_dir_host() is one level BELOW .config, so
        // .config is never a chown target (see the SeatPaths test).
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        // A pre-existing 0700 .config — the exact shape the buggy
        // version shipped — is REPAIRED, not just worked around.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(home.join(".config"))
            .unwrap();
        create_seat_config_dirs(&home).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.join(".config")), 0o755);
        assert_eq!(mode(&home.join(".config/opencode")), 0o700);
        // Idempotent: a second run keeps the same modes (and still
        // repairs a drifted one).
        std::fs::set_permissions(home.join(".config"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        create_seat_config_dirs(&home).unwrap();
        assert_eq!(mode(&home.join(".config")), 0o755);
        assert_eq!(mode(&home.join(".config/opencode")), 0o700);
    }

    #[test]
    fn planted_symlinks_are_refused_in_the_directory_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("home/agent/.config/opencode")).unwrap();
        // A real chain passes.
        assert!(ensure_no_planted_symlink(&dir, &dir.join("home/agent/.config/opencode")).is_ok());
        // A missing tail passes (the caller creates it as a real
        // directory).
        assert!(ensure_no_planted_symlink(&dir, &dir.join("home/agent/src")).is_ok());
        // A planted symlink in the chain is refused, naming it.
        std::os::unix::fs::symlink("/etc", dir.join("home/agent/src")).unwrap();
        let err = ensure_no_planted_symlink(&dir, &dir.join("home/agent/src")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(err.to_string().contains("src"), "{err}");
        // A symlink DEEPER in the chain (the .config hop) is caught
        // too — the walk covers every component under the mount.
        std::fs::remove_file(dir.join("home/agent/src")).unwrap();
        std::fs::remove_dir_all(dir.join("home/agent/.config")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("home/agent/.config")).unwrap();
        assert!(ensure_no_planted_symlink(&dir, &dir.join("home/agent/.config/opencode")).is_err());
        // A regular FILE where a directory belongs is refused as
        // well (not just symlinks).
        std::fs::remove_file(dir.join("home/agent/.config")).unwrap();
        std::fs::write(dir.join("home/agent/.config"), "not a dir").unwrap();
        assert!(ensure_no_planted_symlink(&dir, &dir.join("home/agent/.config/opencode")).is_err());
    }

    #[test]
    fn the_seat_default_matches_the_resolver_and_tf_defaults() {
        // Three copies of the default exist by design (the
        // resolver's spec-level default, the bootstrap's flag-level
        // default, the tf module's variable default): they must
        // agree, or a spec-less tfvars and a flag-less shim would
        // build seats the resolver's tfvars never projected.
        assert_eq!(DEFAULT_SEAT_USER, crate::resolve::DEFAULT_AGENT_USER);
        let tf = std::fs::read_to_string(format!(
            "{}/../../infra/ssh-poc/variables.tf",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let block = tf
            .split("variable \"")
            .find(|b| b.starts_with("agent_user\""))
            .unwrap_or_else(|| panic!("agent_user variable missing from variables.tf"));
        let default = block
            .lines()
            .find(|l| l.trim_start().starts_with("default"))
            .unwrap_or_else(|| panic!("agent_user default missing"));
        assert!(
            default.contains(&format!("\"{DEFAULT_SEAT_USER}\"")),
            "the tf agent_user default drifted from the Rust seat default: {default}"
        );
        // REGEX PARITY (N1): the tf validation must mirror
        // is_posix_login_name — first AND last character
        // alphanumeric, interior '-', '_', '.' only, 1-32 chars —
        // so a bad name fails at PLAN time, not mid-bootstrap. The
        // literal is pinned (not re-implemented) so any change to
        // either side forces this test to be revisited; the Rust
        // rule itself is covered by the resolver/bootstrap parse
        // tests.
        let expected_regex = "^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,30}[a-zA-Z0-9])?$";
        assert!(
            block.contains(&format!("regex(\"{expected_regex}\"")),
            "the tf agent_user validation regex drifted from the Rust \
             is_posix_login_name rule; keep them in lockstep (expected \
             {expected_regex}): the tf block is\n{block}"
        );
        // The pinned regex and the Rust predicate agree on the
        // boundary names (spot-checked here so the pin is not just
        // textual): 1-char and 2-char names pass both, trailing or
        // leading separators fail the Rust rule the regex mirrors.
        for name in ["a", "ab", "dev-agent", "a.b_c-d"] {
            assert!(crate::resolve::is_posix_login_name(name), "{name}");
        }
        for name in ["", "-a", "a-", "a b", "a:b"] {
            assert!(!crate::resolve::is_posix_login_name(name), "{name}");
        }
    }

    #[test]
    fn opencode_curl_argv_is_the_piped_installer_fetch() {
        // The one container-local command pair: the fetch argv that
        // feeds bash's stdin. Pure data, asserted exactly.
        assert_eq!(
            opencode_curl_argv(),
            [
                "curl".to_string(),
                "-fsSL".to_string(),
                OPENCODE_INSTALL_URL.to_string(),
            ]
        );
    }

    #[test]
    fn opencode_installer_bash_argv_pins_the_version() {
        // The installer invocation is exact data: the version pin is
        // what keeps CI off the moving "latest" target.
        assert_eq!(
            opencode_installer_bash_argv(),
            [
                "-s".to_string(),
                "--".to_string(),
                "--version".to_string(),
                OPENCODE_PINNED_VERSION.to_string(),
            ]
        );
    }
}
