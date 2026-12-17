//! `lrd bootstrap runner-host`: idempotent configuration of the
//! runner control VM (docs/research/runner-control-vm.md) — the
//! trusted always-on host that runs gitlab-runner and invokes the
//! `lrd runner-exec` driver per claimed job.
//!
//! Runs INSIDE the privileged bootstrap container with the host
//! root mounted at `/host`, like `bootstrap dev`/`appliance`. The
//! whole runner-host software story rides ONE image: the
//! digest-pinned lrd bootstrap image carries the `lrd` binary, the
//! trusted tf module (`/usr/local/bin/lrd-tf`, what
//! `lrd run --untrusted-job` provisions through) and the job
//! environment spec (`/usr/local/share/lrd/runner-host-job.ncl`) —
//! one digest pins the driver, the provisioner implementation and
//! the spec together. This bootstrap extracts all three onto the
//! host, installs the pinned gitlab-runner/gcloud/tofu, writes
//! `/etc/gitlab-runner/config.toml` (the custom-executor shape from
//! docs/runner-setup.md), reads the `glrt-` runner token from
//! Secret Manager via the metadata identity, and starts the service
//! through the host's systemd (the nsenter boundary, the appliance
//! pattern) — the bootstrap is the ONLY thing that ever starts it:
//! the unit is deliberately NOT enabled, because an enabled unit
//! starts at boot with whatever config.toml the previous boot left
//! on disk, before this bootstrap rewrites it (the fourth control-VM
//! boot crash-looped exactly that way on a stale string-timeout
//! config).
//!
//! The token is a secret end to end: it travels metadata→Rust
//! memory→`write_private_atomic` (0600, atomic rename, never a
//! symlink), landing only inside `config.toml`. It never appears in
//! an argv (every step below is argv-data, and the only
//! token-bearing artifact is the config file itself), never in an
//! error message, and never in tf state (the tf module declares
//! only the secret's IAM binding).
//!
//! Testing contract per the module docs: pure argv/config
//! functions are unit-tested as exact data; subprocess execution is
//! verified by the real control-VM deploy, never faked.

use std::path::{Path, PathBuf};

use std::os::unix::fs::DirBuilderExt as _;

use super::{
    BootstrapArgs, BootstrapError, HttpGet, UreqHttpGet, chroot_argv, nsenter_systemctl_argv,
    run_command, write_file_if_changed, write_private_atomic,
};

/// Pinned gitlab-runner version. CI installs must never be a moving
/// target; the same pin rides the tf module (`var.gitlab_runner_version`
/// → instance metadata → the startup shim passes it here via
/// `--gitlab-runner-version`). Verify the release exists on
/// <https://docs.gitlab.com/runner/install/> before a deploy.
pub const GITLAB_RUNNER_VERSION: &str = "18.6.0";

/// Pinned gcloud CLI version (the tarball download from Google's
/// channel archives). The driver's iap-ssh stages shell out to
/// gcloud; keep it pinned like everything else the runner host
/// executes.
pub const GCLOUD_VERSION: &str = "526.0.0";

/// Pinned `OpenTofu` version — the SAME pin as the repo's CI
/// (.gitlab-ci.yml's tofu-lint job), so the runner host provisions
/// with exactly the tofu the module was validated against.
pub const TOFU_VERSION: &str = "1.13.9";

/// Secret Manager access endpoint for the runner authentication
/// token (the owner creates the project-locked runner on the
/// devspace project and stores the `glrt-` token here out-of-band;
/// see docs/runner-setup.md). tf declares only the SA's binding on
/// this secret, never a value — the token must stay out of tf
/// state entirely.
pub const RUNNER_TOKEN_SECRET_URL: &str = "https://secretmanager.googleapis.com/v1/projects/REPLACE_ME_PROJECT/secrets/lrd-gitlab-runner-token/versions/latest:access";

/// Where this bootstrap (running inside the image's container)
/// finds the trusted tf module: the same path the Containerfile
/// stages it at. One image digest pins the driver binary, this
/// module and the job spec below together.
pub const IMAGE_TF_MODULE_DIR: &str = "/usr/local/bin/lrd-tf";

/// Where this bootstrap finds the job environment spec inside the
/// image (environments/runner-host-job.ncl, staged by the
/// Containerfile).
pub const IMAGE_RUNNER_SPEC: &str = "/usr/local/share/lrd/runner-host-job.ncl";

/// The host-side path the staged spec lands at — also the value the
/// systemd unit sets `LRD_RUNNER_SPEC` to. Absolute, like the
/// driver's staged-spec rule demands.
pub const RUNNER_SPEC_PATH: &str = "/etc/lrd/runner.ncl";

/// The host-side tf module directory, and the `LRD_TRUSTED_TF_DIR`
/// the unit designates (next to the installed lrd binary, the
/// built-in untrusted-job location, made explicit anyway).
pub const HOST_TF_MODULE_DIR: &str = "/usr/local/bin/lrd-tf";

/// The host-side gitlab-runner config path.
pub const RUNNER_CONFIG_PATH: &str = "/etc/gitlab-runner/config.toml";

/// The host-side run root: builds/cache dirs, the driver's
/// `.lrd-runner` run-root (the daemon's working directory) and the
/// readiness marker.
pub const RUNNER_STATE_DIR: &str = "/var/lib/lrd-runner";

/// The gitlab-runner systemd unit this bootstrap writes (the
/// service runs the installed binary against the config above,
/// with the driver configuration in its environment).
pub const RUNNER_SERVICE_NAME: &str = "gitlab-runner";

// Container-local download staging (curl/tar/unzip are
// container-local like the dev bootstrap's OpenCode installer; the
// results are copied onto the host by Rust below or extracted with
// host-root-prefixed destinations).
const TMP_GITLAB_RUNNER: &str = "/tmp/lrd-gitlab-runner-download";
const TMP_GCLOUD: &str = "/tmp/lrd-gcloud-download.tar.gz";
const TMP_TOFU: &str = "/tmp/lrd-tofu-download.zip";

// Step names: the vocabulary shared by error messages and the
// readiness marker's `steps` array.
const STEP_INSTALL_HOST_PACKAGES: &str = "install host packages";
const STEP_DOWNLOAD_GITLAB_RUNNER: &str = "download gitlab-runner";
const STEP_INSTALL_GITLAB_RUNNER: &str = "install gitlab-runner binary";
const STEP_DOWNLOAD_GCLOUD: &str = "download gcloud";
const STEP_EXTRACT_GCLOUD: &str = "extract gcloud";
const STEP_LINK_GCLOUD: &str = "link gcloud";
const STEP_INSTALL_GCLOUD_BETA: &str = "install gcloud beta component";
const STEP_DOWNLOAD_TOFU: &str = "download tofu";
const STEP_INSTALL_TOFU: &str = "install tofu binary";
const STEP_INSTALL_LRD: &str = "install lrd binary";
const STEP_STAGE_TF_MODULE: &str = "stage trusted tf module";
const STEP_STAGE_RUNNER_SPEC: &str = "stage runner spec";
const STEP_FETCH_RUNNER_TOKEN: &str = "fetch runner token";
const STEP_WRITE_RUNNER_CONFIG: &str = "write gitlab-runner config";
const STEP_DISABLE_RUNNER_SERVICE: &str = "disable gitlab-runner service";
const STEP_START_RUNNER_SERVICE: &str = "start gitlab-runner service";

/// The download URL for the pinned gitlab-runner linux/amd64
/// binary (the official S3 binaries channel; the control VM is
/// amd64 — e2-medium).
#[must_use]
pub fn gitlab_runner_download_url(version: &str) -> String {
    format!(
        "https://gitlab-runner-downloads.s3.amazonaws.com/v{version}/binaries/gitlab-runner-linux-amd64"
    )
}

/// The download URL for the pinned gcloud CLI `linux/x86_64` archive
/// (Google's channel archive; the control VM has NAT egress — no
/// appliance proxy on this host).
#[must_use]
pub fn gcloud_download_url(version: &str) -> String {
    format!(
        "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-{version}-linux-x86_64.tar.gz"
    )
}

/// The download URL for the pinned `OpenTofu` `linux/amd64` zip (the
/// same release the CI tofu-lint job installs).
#[must_use]
pub fn tofu_download_url(version: &str) -> String {
    format!(
        "https://github.com/opentofu/opentofu/releases/download/v{version}/tofu_{version}_linux_amd64.zip"
    )
}

/// The container-local `curl` argv for a pinned download: argv
/// data, never a shell. `--max-time` bounds a slow control-VM NAT
/// path so a hung download fails the step instead of stalling
/// boot forever.
#[must_use]
pub fn curl_download_argv(url: &str, dest: &str) -> Vec<String> {
    vec![
        "curl".to_string(),
        "-fsSL".to_string(),
        "--max-time".to_string(),
        "900".to_string(),
        "-o".to_string(),
        dest.to_string(),
        url.to_string(),
    ]
}

/// The container-local `tar` argv that extracts the gcloud archive
/// DIRECTLY into the host's `/usr/local` (filesystem-only host
/// mutation; tar writes through the `/host` mount, no chroot
/// needed). The archive carries its own `google-cloud-sdk/` top
/// level.
#[must_use]
pub fn gcloud_extract_argv(host_root: &Path) -> Vec<String> {
    vec![
        "tar".to_string(),
        "-xzf".to_string(),
        TMP_GCLOUD.to_string(),
        "-C".to_string(),
        host_root.join("usr/local").display().to_string(),
    ]
}

/// The host `dnf` argv for the packages the runner host needs as
/// HOST packages (chroot boundary, the dev pattern): python3 for
/// the gcloud wrapper script (everything else the driver needs
/// arrives as static binaries or from the image).
#[must_use]
pub fn dnf_install_argv(host_root: &Path) -> Vec<String> {
    chroot_argv(host_root, &["dnf", "-y", "install", "python3"])
}

/// The host `gcloud` argv (chroot boundary) that installs the beta
/// component into the extracted SDK: the pinned channel archive
/// omits it, but the driver's iap-ssh paths shell `gcloud beta
/// compute ssh` (the legacy OS Login route used on this host, where
/// authentication is the attached SA's metadata identity). Without
/// the component, gcloud dies on a non-interactive
/// component-install prompt — the fourth control-VM boot lost every
/// safe-outputs collection that way. Mirrors the CI job's own
/// `gcloud components install beta --quiet`; the chroot uses the
/// host's python3 (installed earlier in the sequence).
#[must_use]
pub fn gcloud_beta_install_argv(host_root: &Path) -> Vec<String> {
    chroot_argv(
        host_root,
        &["gcloud", "components", "install", "beta", "--quiet"],
    )
}

/// The container-local `unzip` argv that installs the pinned tofu
/// binary into the host's `/usr/local/bin` (the zip carries a
/// single `tofu` entry).
#[must_use]
pub fn tofu_unzip_argv(host_root: &Path) -> Vec<String> {
    vec![
        "unzip".to_string(),
        "-o".to_string(),
        TMP_TOFU.to_string(),
        "-d".to_string(),
        host_root.join("usr/local/bin").display().to_string(),
    ]
}

/// Validate a gitlab-runner authentication token for the TOML
/// string embedding it gets: `glrt-` prefix (the new-runner
/// workflow's shape) and no quote/backslash/whitespace (which
/// could escape the TOML quoting).
///
/// # Errors
///
/// A message (never the token) naming the offending shape.
pub fn validate_runner_token(token: &str) -> Result<(), String> {
    if !token.starts_with("glrt-") || token.len() <= "glrt-".len() {
        return Err(
            "runner token is not a glrt- (new workflow) runner authentication token".to_string(),
        );
    }
    if token.contains('"') || token.contains('\\') || token.chars().any(char::is_whitespace) {
        return Err(
            "runner token contains a quote, backslash or whitespace (not embeddable in \
             config.toml)"
                .to_string(),
        );
    }
    Ok(())
}

/// Fetch the `glrt-` runner token with the instance's metadata
/// identity (the control VM's SA holds secretAccessor on the
/// secret — the tf module's grant). Never prints or errors with
/// the token.
///
/// # Errors
///
/// A message naming the failed hop without the token.
pub fn fetch_runner_token(http: &dyn HttpGet) -> Result<Vec<u8>, String> {
    super::appliance::fetch_secret_with_metadata_identity(
        http,
        RUNNER_TOKEN_SECRET_URL,
        "roles/secretmanager.secretAccessor on lrd-gitlab-runner-token",
    )
}

/// The `/etc/gitlab-runner/config.toml` this bootstrap generates:
/// the custom-executor shape from docs/runner-setup.md — the four
/// `*_exec` entries all point at the installed `lrd`, builds/cache
/// live under the run root, and `concurrent = 1` for the spike (one
/// environment per claimed job; the dead-man's switch and cost
/// story both assume serial). A pure function of the token and the
/// path constants; the token lands here and nowhere else.
#[must_use]
pub fn runner_config_toml(token: &str) -> String {
    format!(
        concat!(
            "# lrd runner control VM: gitlab-runner custom executor\n",
            "# driven by the `lrd runner-exec` driver. Generated by\n",
            "# `lrd bootstrap runner-host`; the token below is the only\n",
            "# secret in this file (0600 by construction).\n",
            "concurrent = 1\n",
            "check_interval = 0\n",
            "shutdown_timeout = 0\n",
            "\n",
            "[[runners]]\n",
            "  name = \"lrd\"\n",
            "  url = \"https://gitlab.com\"\n",
            "  token = \"{token}\"\n",
            "  executor = \"custom\"\n",
            "  builds_dir = \"{state}/builds\"\n",
            "  cache_dir = \"{state}/cache\"\n",
            "  shell = \"bash\"\n",
            "  tags = [\"lrd\"]\n",
            "  [runners.custom]\n",
            "    config_exec = \"/usr/local/bin/lrd\"\n",
            "    config_args = [\"runner-exec\", \"config\"]\n",
            "    prepare_exec = \"/usr/local/bin/lrd\"\n",
            "    prepare_args = [\"runner-exec\", \"prepare\"]\n",
            "    run_exec = \"/usr/local/bin/lrd\"\n",
            "    run_args = [\"runner-exec\", \"run\"]\n",
            "    cleanup_exec = \"/usr/local/bin/lrd\"\n",
            "    cleanup_args = [\"runner-exec\", \"cleanup\"]\n",
            "    graceful_kill_timeout = 300\n",
            "    force_kill_timeout = 600\n",
        ),
        token = token,
        state = RUNNER_STATE_DIR,
    )
}

/// The gitlab-runner systemd unit: runs the installed binary
/// against [`RUNNER_CONFIG_PATH`] with the driver configuration in
/// its ENVIRONMENT (never the job channel — a claimed job can only
/// speak `CUSTOM_ENV_*`, which is reserved). The daemon's working
/// directory is the run root, so the driver's `.lrd-runner`
/// run-root and `lrd run`'s `.lrd-runs/` scratch land under
/// `/var/lib/lrd-runner` where `lrd list`/`status`/`destroy` find
/// them. ADC is the metadata identity — no `GOOGLE_*` here (the
/// GCP SDKs find the metadata server on their own).
#[must_use]
pub fn gitlab_runner_unit() -> String {
    format!(
        concat!(
            "# Generated by `lrd bootstrap runner-host`; the runner host's\n",
            "# gitlab-runner service. Driver configuration rides the\n",
            "# daemon's environment (operator channel), never the job's.\n",
            "[Unit]\n",
            "Description=GitLab Runner (lrd driver)\n",
            "After=network-online.target\n",
            "Wants=network-online.target\n",
            "\n",
            "[Service]\n",
            "Type=simple\n",
            "WorkingDirectory={state}\n",
            "ExecStart=/usr/local/bin/gitlab-runner run --working-directory {state} --config {config}\n",
            "Environment=LRD_RUNNER_SPEC={spec}\n",
            "Environment=LRD_TRUSTED_TF_DIR={tfdir}\n",
            // Runner-host jobs run as root in the guest (the environment,
            // not any in-VM account, is the principal — the agent-run
            // PoC stance). OS Login would map the control-VM SA to an
            // unprivileged `sa_<unique-id>` user, which cannot dnf install
            // and cannot rootless-podman pull; gcloud's `user@instance`
            // form makes the login principal explicit.
            "Environment=LRD_SSH_USER=root\n",
            "Restart=always\n",
            "RestartSec=10\n",
            "\n",
            "[Install]\n",
            "WantedBy=multi-user.target
# Deliberately NOT enabled: the bootstrap (per boot, via the GCE
# startup script) is the only starter — enabling this unit bakes
# the boot-4 crash-loop landmine (stale config + enabled unit).\n",
        ),
        state = RUNNER_STATE_DIR,
        config = RUNNER_CONFIG_PATH,
        spec = RUNNER_SPEC_PATH,
        tfdir = HOST_TF_MODULE_DIR,
    )
}

/// The host-side unit path.
#[must_use]
pub fn unit_path(host_root: &Path) -> PathBuf {
    host_root.join(format!("etc/systemd/system/{RUNNER_SERVICE_NAME}.service"))
}

/// The ordered systemctl argvs (nsenter boundary) that bring the
/// runner service up after the config and unit are written:
/// daemon-reload, `disable`, then `start` — single-shot and
/// idempotent, with NO `restart` anywhere in the sequence.
///
/// Why `disable`, not `enable`: an enabled unit starts at BOOT with
/// whatever config.toml the previous boot left on disk, BEFORE this
/// bootstrap rewrites it — the fourth control-VM boot crash-looped
/// exactly that way on a stale string-timeout config while the
/// startup script's bootstrap container was still pulling the image
/// (serial: `FATAL: ... force_kill_timeout ... incompatible types`
/// from 20:06:57, fresh config only at 20:07:50). Disabling (an
/// older bootstrap's `enable` may still be on disk) makes the
/// bootstrap the only thing that ever starts the service, always
/// against the config it just wrote. `disable` without `--now`
/// leaves a running service alone.
///
/// Why `start`, never `restart`: `systemctl start` on an already
/// running service is a no-op, so a rerun bootstrap never kills an
/// in-flight claimed job (the fourth boot's `restart` orphaned
/// spike-1 'running' mid-tofu-apply; the shutdown timed out). A
/// changed config on a rerun is NOT auto-applied to a running
/// daemon — restart it by hand between jobs if that is needed.
#[must_use]
pub fn runner_service_control_sequence() -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            STEP_DISABLE_RUNNER_SERVICE,
            nsenter_systemctl_argv(&["daemon-reload"]),
        ),
        (
            STEP_DISABLE_RUNNER_SERVICE,
            nsenter_systemctl_argv(&["disable", RUNNER_SERVICE_NAME]),
        ),
        (
            STEP_START_RUNNER_SERVICE,
            nsenter_systemctl_argv(&["start", RUNNER_SERVICE_NAME]),
        ),
    ]
}

/// The host-side readiness marker path
/// (`/var/lib/lrd-runner/bootstrap.json`, the run root — not the
/// dev/appliance `/var/lib/lrd` one, so a status check on the
/// control VM cannot mistake a dev marker for the runner's).
#[must_use]
pub fn readiness_marker_path(host_root: &Path) -> PathBuf {
    host_root.join("var/lib/lrd-runner/bootstrap.json")
}

/// Copy `src` to `dst` only when the bytes differ (idempotent down
/// to timestamps); preserves the source mode (exec bits).
fn copy_file_if_changed(src: &Path, dst: &Path) -> Result<bool, std::io::Error> {
    let fresh = std::fs::read(src)?;
    if std::fs::read(dst).is_ok_and(|old| old == fresh) {
        return Ok(false);
    }
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(src, dst)?;
    Ok(true)
}

/// Recursively copy a directory tree, file-by-file idempotently
/// (see [`copy_file_if_changed`]). Only regular files and
/// directories — the tf module has no symlinks.
fn copy_dir_if_changed(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_if_changed(&entry.path(), &to)?;
        } else {
            copy_file_if_changed(&entry.path(), &to)?;
        }
    }
    Ok(())
}

/// Atomically install a binary at `dest` via write-temp + rename:
/// the destination may be a RUNNING executable (the runner service
/// starts at boot before this bootstrap, per boot 5), and an
/// in-place write fails with ETXTBSY while `rename()` over a busy
/// binary is allowed — the running process keeps the old inode.
/// The temp name is deterministic so a crashed attempt is consumed
/// by the next run rather than accumulating litter.
///
/// # Errors
///
/// A [`BootstrapError`] under `step` for any copy, permission, or
/// rename failure (the paths are named, never the contents).
fn install_binary_atomic(
    step: &'static str,
    src: &Path,
    dest: &Path,
) -> Result<(), BootstrapError> {
    let tmp = dest.with_extension("new");
    std::fs::copy(src, &tmp)
        .map_err(|e| BootstrapError::new(step, format!("{}: {e}", tmp.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| BootstrapError::new(step, format!("{}: {e}", tmp.display())))?;
    }
    std::fs::rename(&tmp, dest)
        .map_err(|e| BootstrapError::new(step, format!("{}: {e}", dest.display())))
}

/// Run `lrd bootstrap runner-host`. Downloads run container-local
/// (curl/tar/unzip), host mutations go through the `/host` mount
/// and the chroot/nsenter boundaries; the token fetch uses
/// production HTTP.
///
/// # Errors
///
/// A [`BootstrapError`] naming the failed step; on success the
/// readiness marker is written last, atomically, to
/// `<host-root>/var/lib/lrd-runner/bootstrap.json`.
pub fn run(args: &BootstrapArgs) -> Result<(), BootstrapError> {
    run_with(args, &UreqHttpGet::default())
}

/// Like [`run`], but with an injectable [`HttpGet`] for tests of
/// the token-fetch logic (a pure function over the transport — no
/// process execution is involved).
///
/// # Errors
///
/// See [`run`].
#[allow(
    clippy::too_many_lines,
    reason = "one linear bootstrap sequence, a step per block"
)]
pub fn run_with(args: &BootstrapArgs, http: &dyn HttpGet) -> Result<(), BootstrapError> {
    let host = &args.host_root;
    let mut steps: Vec<&'static str> = Vec::new();

    // A failed rerun must not leave the previous run's success
    // marker behind (the run-root marker, not the dev/appliance
    // shared one).
    let _ = std::fs::remove_file(readiness_marker_path(host));

    // Host packages: python3 for the gcloud wrapper. Everything
    // else arrives as static binaries or from the image.
    let dnf = dnf_install_argv(host);
    let dnf_refs: Vec<&str> = dnf.iter().map(String::as_str).collect();
    run_command(STEP_INSTALL_HOST_PACKAGES, &dnf_refs, &[])?;
    steps.push(STEP_INSTALL_HOST_PACKAGES);

    // gitlab-runner: pinned binary from the official S3 channel,
    // downloaded container-local and copied onto the host (mode
    // preserved by fs::copy; made executable explicitly in case
    // the channel serves a 0644 file).
    let gr_url = gitlab_runner_download_url(&args.gitlab_runner_version);
    let gr_dl = curl_download_argv(&gr_url, TMP_GITLAB_RUNNER);
    let gr_dl_refs: Vec<&str> = gr_dl.iter().map(String::as_str).collect();
    run_command(STEP_DOWNLOAD_GITLAB_RUNNER, &gr_dl_refs, &[])?;
    steps.push(STEP_DOWNLOAD_GITLAB_RUNNER);
    let gr_bin = host.join("usr/local/bin/gitlab-runner");
    copy_file_if_changed(Path::new(TMP_GITLAB_RUNNER), &gr_bin).map_err(|e| {
        BootstrapError::new(
            STEP_INSTALL_GITLAB_RUNNER,
            format!("{}: {e}", gr_bin.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gr_bin, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
            BootstrapError::new(
                STEP_INSTALL_GITLAB_RUNNER,
                format!("{}: {e}", gr_bin.display()),
            )
        })?;
    }
    steps.push(STEP_INSTALL_GITLAB_RUNNER);

    // gcloud: pinned channel archive, extracted directly into the
    // host's /usr/local (its own google-cloud-sdk/ top level), with
    // the wrapper symlinked onto the daemon's PATH.
    let gcloud_url = gcloud_download_url(GCLOUD_VERSION);
    let gcloud_dl = curl_download_argv(&gcloud_url, TMP_GCLOUD);
    let gcloud_dl_refs: Vec<&str> = gcloud_dl.iter().map(String::as_str).collect();
    run_command(STEP_DOWNLOAD_GCLOUD, &gcloud_dl_refs, &[])?;
    steps.push(STEP_DOWNLOAD_GCLOUD);
    let extract = gcloud_extract_argv(host);
    let extract_refs: Vec<&str> = extract.iter().map(String::as_str).collect();
    run_command(STEP_EXTRACT_GCLOUD, &extract_refs, &[])?;
    steps.push(STEP_EXTRACT_GCLOUD);
    let gcloud_link = host.join("usr/local/bin/gcloud");
    let gcloud_target = "/usr/local/google-cloud-sdk/bin/gcloud";
    if std::fs::symlink_metadata(&gcloud_link).is_err() {
        std::os::unix::fs::symlink(gcloud_target, &gcloud_link).map_err(|e| {
            BootstrapError::new(
                STEP_LINK_GCLOUD,
                format!("{} -> {gcloud_target}: {e}", gcloud_link.display()),
            )
        })?;
    }
    steps.push(STEP_LINK_GCLOUD);

    // The beta component the archive omits: the driver's iap-ssh
    // paths shell `gcloud beta compute ssh` on this host, and
    // without the component gcloud dies on an unanswerable
    // component-install prompt (fourth boot: every safe-outputs
    // collection lost). Runs through the chroot boundary with the
    // host's python3, mirroring the CI job's own install.
    let beta = gcloud_beta_install_argv(host);
    let beta_refs: Vec<&str> = beta.iter().map(String::as_str).collect();
    run_command(STEP_INSTALL_GCLOUD_BETA, &beta_refs, &[])?;
    steps.push(STEP_INSTALL_GCLOUD_BETA);

    // tofu: the same pin CI validates the module with.
    let tofu_url = tofu_download_url(TOFU_VERSION);
    let tofu_dl = curl_download_argv(&tofu_url, TMP_TOFU);
    let tofu_dl_refs: Vec<&str> = tofu_dl.iter().map(String::as_str).collect();
    run_command(STEP_DOWNLOAD_TOFU, &tofu_dl_refs, &[])?;
    steps.push(STEP_DOWNLOAD_TOFU);
    let unzip = tofu_unzip_argv(host);
    let unzip_refs: Vec<&str> = unzip.iter().map(String::as_str).collect();
    run_command(STEP_INSTALL_TOFU, &unzip_refs, &[])?;
    steps.push(STEP_INSTALL_TOFU);

    // The driver itself: this very binary, copied onto the host
    // (current_exe inside the bootstrap container is the image's
    // /usr/local/bin/lrd) — ATOMICALLY: the runner service may
    // already be executing the destination (a unit left enabled by
    // an older bootstrap claims jobs before this script runs), and
    // an in-place write to a running executable is ETXTBSY — boot
    // 5's failure class. rename() over a busy binary is allowed.
    let exe = std::env::current_exe().map_err(|e| {
        BootstrapError::new(STEP_INSTALL_LRD, format!("cannot locate this binary: {e}"))
    })?;
    install_binary_atomic(STEP_INSTALL_LRD, &exe, &host.join("usr/local/bin/lrd"))?;
    steps.push(STEP_INSTALL_LRD);

    // The trusted tf module out of the image: one digest pins the
    // driver, the provisioner implementation and the spec — this is
    // the "one image pins everything" claim made real. A missing
    // module in the image is an image-build contract failure, not a
    // runner-host failure; the error says so.
    if !Path::new(IMAGE_TF_MODULE_DIR).is_dir() {
        return Err(BootstrapError::new(
            STEP_STAGE_TF_MODULE,
            format!(
                "{IMAGE_TF_MODULE_DIR} is missing from the bootstrap image: the \
                 Containerfile must stage the trusted tf module there (the \
                 one-image-pins-everything contract)"
            ),
        ));
    }
    copy_dir_if_changed(
        Path::new(IMAGE_TF_MODULE_DIR),
        &host.join(HOST_TF_MODULE_DIR.trim_start_matches('/')),
    )
    .map_err(|e| {
        BootstrapError::new(
            STEP_STAGE_TF_MODULE,
            format!("{IMAGE_TF_MODULE_DIR} -> {HOST_TF_MODULE_DIR}: {e}"),
        )
    })?;
    steps.push(STEP_STAGE_TF_MODULE);

    // The job environment spec out of the image, staged at the
    // absolute path the daemon environment will name.
    let spec_dst = host.join(RUNNER_SPEC_PATH.trim_start_matches('/'));
    copy_file_if_changed(Path::new(IMAGE_RUNNER_SPEC), &spec_dst).map_err(|e| {
        BootstrapError::new(
            STEP_STAGE_RUNNER_SPEC,
            format!("{IMAGE_RUNNER_SPEC} -> {}: {e}", spec_dst.display()),
        )
    })?;
    steps.push(STEP_STAGE_RUNNER_SPEC);

    // The glrt- token: metadata ADC → Secret Manager → validated →
    // written 0600 (the only place it ever lands is the config
    // below).
    let token_bytes =
        fetch_runner_token(http).map_err(|e| BootstrapError::new(STEP_FETCH_RUNNER_TOKEN, e))?;
    let token = String::from_utf8(token_bytes).map_err(|_| {
        BootstrapError::new(STEP_FETCH_RUNNER_TOKEN, "runner token is not valid UTF-8")
    })?;
    // Trim only the trailing newline a shell-created secret may
    // carry; anything else embedded would fail the validation.
    let token = token.trim_end_matches(['\n', '\r']);
    validate_runner_token(token).map_err(|e| BootstrapError::new(STEP_FETCH_RUNNER_TOKEN, e))?;

    // The runner config: 0600 (it contains the token), atomic
    // (temp file + rename, never a world-readable window).
    let config_dst = host.join(RUNNER_CONFIG_PATH.trim_start_matches('/'));
    write_private_atomic(&config_dst, runner_config_toml(token).as_bytes()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_RUNNER_CONFIG,
            format!("{}: {e}", config_dst.display()),
        )
    })?;
    // The run root (the daemon's working directory; the driver's
    // builds/cache/runs land here) and the unit. The unit is public
    // config — write_file_if_changed.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(host.join(RUNNER_STATE_DIR.trim_start_matches('/')))
        .map_err(|e| {
            BootstrapError::new(STEP_WRITE_RUNNER_CONFIG, format!("{RUNNER_STATE_DIR}: {e}"))
        })?;
    write_file_if_changed(&unit_path(host), &gitlab_runner_unit()).map_err(|e| {
        BootstrapError::new(
            STEP_WRITE_RUNNER_CONFIG,
            format!("{}: {e}", unit_path(host).display()),
        )
    })?;
    steps.push(STEP_WRITE_RUNNER_CONFIG);

    // Bring the service up through the HOST's systemd (nsenter
    // boundary, the appliance pattern): daemon-reload picks the
    // unit up, disable removes the boot-time start an older
    // bootstrap's `enable` may have left behind, and start launches
    // it exactly once, against the config just written above —
    // never a restart (see runner_service_control_sequence).
    for (step, argv) in runner_service_control_sequence() {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_command(step, &refs, &[])?;
        if steps.last() != Some(&step) {
            steps.push(step);
        }
    }

    // LAST, only on full success: the readiness marker under the
    // run root (atomic tmp+rename).
    let marker = readiness_marker_path(host);
    let body = super::readiness_marker_json(
        "runner-host",
        &steps,
        &super::utc_rfc3339(std::time::SystemTime::now()),
        env!("CARGO_PKG_VERSION"),
    );
    super::write_atomic(&marker, &body)
        .map_err(|e| BootstrapError::new(super::STEP_MARKER, format!("{}: {e}", marker.display())))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]

    use super::*;

    #[test]
    fn download_urls_carry_the_pins() {
        assert_eq!(
            gitlab_runner_download_url(GITLAB_RUNNER_VERSION),
            format!(
                "https://gitlab-runner-downloads.s3.amazonaws.com/v{GITLAB_RUNNER_VERSION}/binaries/gitlab-runner-linux-amd64"
            )
        );
        assert_eq!(
            gcloud_download_url(GCLOUD_VERSION),
            format!(
                "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-{GCLOUD_VERSION}-linux-x86_64.tar.gz"
            )
        );
        // The tofu pin matches what CI's tofu-lint installs — keep
        // the two in lockstep.
        assert_eq!(TOFU_VERSION, "1.13.9");
        assert_eq!(
            tofu_download_url(TOFU_VERSION),
            format!(
                "https://github.com/opentofu/opentofu/releases/download/v{TOFU_VERSION}/tofu_{TOFU_VERSION}_linux_amd64.zip"
            )
        );
    }

    #[test]
    fn curl_download_argv_is_exact_data() {
        assert_eq!(
            curl_download_argv("https://example.com/x", "/tmp/x"),
            [
                "curl".to_string(),
                "-fsSL".to_string(),
                "--max-time".to_string(),
                "900".to_string(),
                "-o".to_string(),
                "/tmp/x".to_string(),
                "https://example.com/x".to_string(),
            ]
        );
    }

    #[test]
    fn gcloud_extract_and_unzip_target_the_host_root() {
        // tar/unzip are container-local but write through the /host
        // mount with host-root-prefixed destinations — no chroot
        // needed for pure file extraction.
        assert_eq!(
            gcloud_extract_argv(Path::new("/host")),
            [
                "tar".to_string(),
                "-xzf".to_string(),
                TMP_GCLOUD.to_string(),
                "-C".to_string(),
                "/host/usr/local".to_string(),
            ]
        );
        assert_eq!(
            tofu_unzip_argv(Path::new("/host")),
            [
                "unzip".to_string(),
                "-o".to_string(),
                TMP_TOFU.to_string(),
                "-d".to_string(),
                "/host/usr/local/bin".to_string(),
            ]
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
                "python3".to_string(),
            ]
        );
    }

    #[test]
    fn gcloud_beta_install_argv_targets_the_host_via_chroot() {
        // Mirrors the CI job's own `gcloud components install beta
        // --quiet` (the pinned archive omits the component the
        // driver's iap-ssh paths need).
        assert_eq!(
            gcloud_beta_install_argv(Path::new("/host")),
            [
                "chroot".to_string(),
                "/host".to_string(),
                "gcloud".to_string(),
                "components".to_string(),
                "install".to_string(),
                "beta".to_string(),
                "--quiet".to_string(),
            ]
        );
    }

    #[test]
    fn runner_service_control_sequence_is_single_shot_start() {
        // Exact argv data for the enable/start ordering: reload,
        // disable, start — through the nsenter boundary, in that
        // order, with the service name last on every systemctl.
        let seq = runner_service_control_sequence();
        let argvs: Vec<Vec<String>> = seq.iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(
            argvs,
            [
                vec![
                    "nsenter".to_string(),
                    "-t".to_string(),
                    "1".to_string(),
                    "-m".to_string(),
                    "-r".to_string(),
                    "-w".to_string(),
                    "--".to_string(),
                    "/usr/bin/systemctl".to_string(),
                    "daemon-reload".to_string(),
                ],
                vec![
                    "nsenter".to_string(),
                    "-t".to_string(),
                    "1".to_string(),
                    "-m".to_string(),
                    "-r".to_string(),
                    "-w".to_string(),
                    "--".to_string(),
                    "/usr/bin/systemctl".to_string(),
                    "disable".to_string(),
                    "gitlab-runner".to_string(),
                ],
                vec![
                    "nsenter".to_string(),
                    "-t".to_string(),
                    "1".to_string(),
                    "-m".to_string(),
                    "-r".to_string(),
                    "-w".to_string(),
                    "--".to_string(),
                    "/usr/bin/systemctl".to_string(),
                    "start".to_string(),
                    "gitlab-runner".to_string(),
                ],
            ]
        );
        // The fourth-boot contract: nothing in the sequence ever
        // restarts (or stops) the service — a restart kills
        // in-flight claimed jobs, and an enable bakes in the
        // boot-time start this exists to prevent.
        for (_, argv) in &seq {
            assert!(
                !argv.contains(&"restart".to_string())
                    && !argv.contains(&"enable".to_string())
                    && !argv.contains(&"stop".to_string()),
                "forbidden service op in {argv:?}"
            );
        }
    }

    #[test]
    fn validate_runner_token_enforces_the_glrt_shape() {
        validate_runner_token("glrt-abc123").unwrap();
        for bad in [
            "",
            "glrt-",
            "glpat-oldstyle",
            "glrt-has\"quote",
            "glrt-has\\backslash",
            "glrt-has space",
            "glrt-new\nline",
        ] {
            assert!(validate_runner_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn runner_config_toml_is_the_documented_executor_shape() {
        let toml = runner_config_toml("glrt-testtoken");
        // The documented custom-executor contract: the four
        // entrypoints all point at the installed lrd, with the
        // builds/cache dirs under the run root.
        for line in [
            "concurrent = 1\n",
            "  executor = \"custom\"\n",
            "  builds_dir = \"/var/lib/lrd-runner/builds\"\n",
            "  cache_dir = \"/var/lib/lrd-runner/cache\"\n",
            "  tags = [\"lrd\"]\n",
            "    config_exec = \"/usr/local/bin/lrd\"\n",
            "    config_args = [\"runner-exec\", \"config\"]\n",
            "    prepare_exec = \"/usr/local/bin/lrd\"\n",
            "    prepare_args = [\"runner-exec\", \"prepare\"]\n",
            "    run_exec = \"/usr/local/bin/lrd\"\n",
            "    run_args = [\"runner-exec\", \"run\"]\n",
            "    cleanup_exec = \"/usr/local/bin/lrd\"\n",
            "    cleanup_args = [\"runner-exec\", \"cleanup\"]\n",
            "    graceful_kill_timeout = 300\n",
            "    force_kill_timeout = 600\n",
        ] {
            assert!(toml.contains(line), "config.toml missing {line:?}:\n{toml}");
        }
        // The token appears exactly once — in the runners' token
        // line, quoted.
        assert_eq!(toml.matches("glrt-testtoken").count(), 1);
        assert!(toml.contains("  token = \"glrt-testtoken\"\n"));
        assert!(toml.contains("  url = \"https://gitlab.com\"\n"));
        // No template braces left behind.
        assert!(
            !toml.contains('{'),
            "the generated toml must carry the token inline, not as a format placeholder"
        );
    }

    #[test]
    fn gitlab_runner_unit_carries_the_driver_environment() {
        let unit = gitlab_runner_unit();
        for line in [
            "ExecStart=/usr/local/bin/gitlab-runner run --working-directory /var/lib/lrd-runner --config /etc/gitlab-runner/config.toml\n",
            "Environment=LRD_RUNNER_SPEC=/etc/lrd/runner.ncl\n",
            "Environment=LRD_TRUSTED_TF_DIR=/usr/local/bin/lrd-tf\n",
            "Environment=LRD_SSH_USER=root\n",
            "WorkingDirectory=/var/lib/lrd-runner\n",
            "Restart=always\n",
        ] {
            assert!(unit.contains(line), "unit missing {line:?}:\n{unit}");
        }
        // No credential-shaped environment: ADC is the metadata
        // identity, found by the SDKs, never an env var here.
        assert!(!unit.contains("GOOGLE_"));
        assert!(!unit.contains("token"));
    }

    #[test]
    fn paths_land_where_the_docs_say() {
        assert_eq!(
            unit_path(Path::new("/host")),
            PathBuf::from("/host/etc/systemd/system/gitlab-runner.service")
        );
        assert_eq!(
            readiness_marker_path(Path::new("/host")),
            PathBuf::from("/host/var/lib/lrd-runner/bootstrap.json")
        );
    }

    #[test]
    fn copy_dir_if_changed_is_idempotent_and_preserves_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let src = dir.join("src/module");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("main.tf"), b"one\n").unwrap();
        std::fs::write(src.join("nested/variables.tf"), b"two\n").unwrap();
        std::fs::set_permissions(src.join("main.tf"), std::fs::Permissions::from_mode(0o644))
            .unwrap();

        let dst = dir.join("dst/lrd-tf");
        copy_dir_if_changed(&src, &dst).unwrap();
        assert_eq!(
            std::fs::read_to_string(dst.join("main.tf")).unwrap(),
            "one\n"
        );
        assert_eq!(
            std::fs::read_to_string(dst.join("nested/variables.tf")).unwrap(),
            "two\n"
        );
        let mode = std::fs::metadata(dst.join("main.tf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
        // No stray files.
        assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 2);
    }

    /// A fake `HttpGet` for the token hop, mirroring the appliance
    /// tests' shape.
    struct FakeHttp {
        token: String,
    }

    impl super::super::HttpGet for FakeHttp {
        fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, String> {
            use base64::Engine as _;
            match url {
                super::super::appliance::METADATA_TOKEN_URL => {
                    assert!(headers.contains(&("Metadata-Flavor", "Google")));
                    Ok(format!(r#"{{"access_token":"{}"}}"#, self.token))
                }
                RUNNER_TOKEN_SECRET_URL => {
                    assert!(
                        headers.iter().any(|(k, v)| *k == "Authorization"
                            && *v == format!("Bearer {}", self.token))
                    );
                    let data =
                        base64::engine::general_purpose::STANDARD.encode("glrt-fixture-token");
                    Ok(format!(r#"{{"payload":{{"data":"{data}"}}}}"#))
                }
                other => Err(format!("unexpected url {other}")),
            }
        }
    }

    #[test]
    fn fetch_runner_token_end_to_end_with_fake_http() {
        let http = FakeHttp {
            token: "tok".to_string(),
        };
        assert_eq!(
            fetch_runner_token(&http).unwrap(),
            b"glrt-fixture-token".to_vec()
        );
    }
}

#[cfg(test)]
mod atomic_install_tests {
    #![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]
    use super::*;

    #[test]
    fn install_binary_atomic_replaces_via_rename_and_consumes_the_temp() {
        // The boot-5 failure class: an in-place write to a running
        // executable is ETXTBSY. The helper must write-temp + rename
        // (rename over a busy binary is allowed) and leave no .new
        // litter on success.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let src = dir.join("src");
        let dest = dir.join("dest");
        std::fs::write(&src, b"new-bytes").unwrap();
        std::fs::write(&dest, b"old-bytes").unwrap();
        install_binary_atomic("test step", &src, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-bytes");
        assert!(!dest.with_extension("new").exists(), "no .new litter");
        // Re-run with identical content: still clean, still consumed.
        install_binary_atomic("test step", &src, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-bytes");
        assert!(!dest.with_extension("new").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o111,
                0o111,
                "executable bits set"
            );
        }
    }
}
