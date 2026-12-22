//! `lrd` - forge-agent-infra tooling (CLI entry point).

use std::process::ExitCode;

use lrd::cli::{self, ParseError};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("version" | "--version" | "-V") => {
            println!("lrd {VERSION}");
            ExitCode::SUCCESS
        }
        Some("broker") => run_broker(&args[1..]),
        Some("iap-ssh") => match cli::parse_iap_ssh(&args[1..]) {
            Ok(parsed) => {
                let path = std::env::var("PATH").unwrap_or_default();
                match cli::run_iap_ssh(&parsed, &path) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("lrd iap-ssh: failed to start the SSH session: {e}");
                        // Transport bring-up failure, not a remote
                        // command failure: the distinct code is the
                        // retry contract with callers like the CI
                        // vmssh helper (see
                        // cli::IAP_SSH_TRANSPORT_FAILURE_EXIT).
                        ExitCode::from(cli::IAP_SSH_TRANSPORT_FAILURE_EXIT)
                    }
                }
            }
            Err(ParseError::HelpRequested) => {
                print_iap_ssh_help();
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("lrd iap-ssh: {e}");
                print_iap_ssh_help();
                ExitCode::from(2)
            }
        },
        // The ACP session client (docs/research/acp-session-control.md):
        // drives `opencode acp` in the dev VM under deadline management.
        Some("acp-session") => lrd::acp_session::run_acp_session(&args[1..]),
        // Hidden internal subcommand, deliberately NOT in help: the
        // scripted fake ACP agent the acp-session integration tests
        // spawn (upstream's src/bin/fake-agent.rs pattern).
        Some("__fake-acp-agent") => lrd::acp_session::run_fake_acp_agent(&args[1..]),
        Some("bootstrap") => run_bootstrap(&args[1..]),
        Some("resolve") => run_resolve(&args[1..]),
        Some("policy-limits") => run_policy_limits(&args[1..]),
        // Hidden internal subcommand, deliberately NOT in help: the
        // pipe-watcher cleanup child `lrd run` re-execs into it.
        Some("__cleanup-watch") => run_cleanup_watch(&args[1..]),
        Some("run") => run_run(&args[1..]),
        Some("list") => run_list(&args[1..]),
        Some("status") => run_status(&args[1..]),
        Some("attach") => run_attach(&args[1..]),
        Some("outputs") => run_outputs(&args[1..]),
        Some("destroy") => run_destroy(&args[1..]),
        Some("reap") => run_reap(&args[1..]),
        Some("registry") => run_registry(&args[1..]),
        Some("reconcile") => run_reconcile(&args[1..]),
        Some("poll") => lrd::poll::run_poll(&args[1..]),
        Some("artifact") => run_artifact(&args[1..]),
        Some("validate-outputs") => run_validate_outputs(&args[1..]),
        Some("translate-outputs") => run_translate_outputs(&args[1..]),
        Some("homegit") => run_homegit(&args[1..]),
        Some("container-auth") => run_container_auth(&args[1..]),
        Some("build-env") => run_build_env(&args[1..]),
        Some("runner-exec") => run_runner_exec(&args[1..]),
        Some(other) => {
            eprintln!("lrd: unknown command '{other}'");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn parse_broker_args(args: &[String]) -> Result<lrd::broker::BrokerArgs, ()> {
    let mut out = lrd::broker::BrokerArgs {
        listen: "0.0.0.0:8080".to_string(),
        upstream: "https://inference.example.com".to_string(),
        api_key_file: String::new(),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().ok_or(());
        match arg.as_str() {
            "--listen" => out.listen = value()?,
            "--upstream" => out.upstream = value()?,
            "--api-key-file" => out.api_key_file = value()?,
            _ => return Err(()),
        }
    }
    if out.api_key_file.is_empty() {
        return Err(());
    }
    Ok(out)
}

fn run_broker(args: &[String]) -> ExitCode {
    let Ok(bargs) = parse_broker_args(args) else {
        eprintln!(
            "usage: lrd broker --listen 0.0.0.0:8080 --upstream https://inference.example.com --api-key-file KEYFILE",
        );
        return ExitCode::from(2);
    };
    match lrd::broker::serve(&bargs) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lrd broker: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_bootstrap(args: &[String]) -> ExitCode {
    use lrd::bootstrap::{self, BootstrapParseError};
    let parsed = match bootstrap::parse_args(args) {
        Ok(parsed) => parsed,
        Err(BootstrapParseError::HelpRequested) => {
            print_bootstrap_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd bootstrap: {e}");
            print_bootstrap_help();
            return ExitCode::from(2);
        }
    };
    let result = match parsed.mode {
        bootstrap::BootstrapMode::Dev => bootstrap::dev::run(&parsed),
        bootstrap::BootstrapMode::Appliance => bootstrap::appliance::run(&parsed),
        bootstrap::BootstrapMode::RunnerHost => bootstrap::runner_host::run(&parsed),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lrd bootstrap {}: {e}", parsed.mode.as_str());
            ExitCode::from(1)
        }
    }
}

fn run_resolve(args: &[String]) -> ExitCode {
    use lrd::resolve::{self, ResolveError, ResolveParseError};
    let parsed = match resolve::parse_args(args) {
        Ok(parsed) => parsed,
        Err(ResolveParseError::HelpRequested) => {
            print_resolve_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd resolve: {e}");
            print_resolve_help();
            return ExitCode::from(2);
        }
    };
    match resolve::run_resolve(&parsed) {
        Ok(code) => code,
        Err(ResolveError::Validation(e)) => {
            eprintln!("lrd resolve: {e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("lrd resolve: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_policy_limits(args: &[String]) -> ExitCode {
    use lrd::resolve::{self, PolicyLimitsError, PolicyLimitsParseError, ResolveError};
    let parsed = match resolve::parse_policy_limits_args(args) {
        Ok(parsed) => parsed,
        Err(PolicyLimitsParseError::HelpRequested) => {
            print_policy_limits_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd policy-limits: {e}");
            print_policy_limits_help();
            return ExitCode::from(2);
        }
    };
    match resolve::run_policy_limits(&parsed) {
        Ok(code) => code,
        // Both validation halves are spec-caused (the spec does not
        // validate, or the dispatch target is outside its declared
        // set): the same exit class `lrd resolve` gives a refused
        // spec.
        Err(
            PolicyLimitsError::Validation(e)
            | PolicyLimitsError::Resolve(ResolveError::Validation(e)),
        ) => {
            eprintln!("lrd policy-limits: {e}");
            ExitCode::from(2)
        }
        Err(PolicyLimitsError::Resolve(ResolveError::Bounds { message })) => {
            eprintln!("lrd policy-limits: {message}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("lrd policy-limits: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_help() {
    println!("lrd {VERSION} - forge-agent-infra tooling");
    println!();
    println!("USAGE:");
    println!("  lrd <COMMAND>");
    println!();
    println!("COMMANDS:");
    println!("  version    Print the version");
    println!("  iap-ssh    SSH to the sandbox VM via gcloud/IAP delegation");
    println!("  acp-session  Drive the agent session over ACP under the job deadline");
    println!("  resolve    Compile a Nickel spec into an OpenTofu var file (needs --run-id)");
    println!(
        "  policy-limits  Print the safe-outputs policy narrowing a spec's outputs.targets compile to"
    );
    println!("  run        One command from zero to an SSH seat (resolve, apply, wait, connect)");
    println!("  list       List local runs and their lock/state (read-only, no GCP)");
    println!("  status     Show one run's lock, scratch, VM, and last-apply state (no GCP)");
    println!("  attach     Open an interactive SSH seat on a run's dev VM");
    println!("  outputs    Fetch and validate a run's safe-outputs JSONL from its dev VM");
    println!("  destroy    Tear down a run's environment by run id (tofu destroy + lock release)");
    println!(
        "  reap       Sweep a run's agent-created lrd-<run-id>-* instances/disks (dry-run default)"
    );
    println!(
        "  registry   The run registry: release a run's lease without a destroy (work item #20)"
    );
    println!(
        "  poll       Scan the admitted user repos for launch issues and plan the dispatches (launch Option A)"
    );
    println!(
        "  reconcile  Sweep the project's dead-run lrd-* resources + finish their releases (the lifecycle pass)"
    );
    println!(
        "  artifact   Quarantine-fetch and validate the CI artifact channel (session artifacts, run scratch)"
    );
    println!("  validate-outputs  Validate a safe-outputs JSONL file (gh-aw proposal vocabulary)");
    println!("  translate-outputs  Translate validated JSONL into agentic-job's hand-back shape");
    println!(
        "  homegit    Dispatch-time homegit: clone/check/link scripts for the dev VM
  container-auth  Per-user registry pull credentials (auth.json) onto the dev VM"
    );
    println!("  build-env  Build-env catalog: list profiles, resolve the cache tag/Containerfile");
    println!(
        "  runner-exec  gitlab-runner custom-executor driver stages (config/prepare/run/cleanup)"
    );
    println!("  broker     Run the inference broker TEST DOUBLE (production: agentgateway)");
    println!("  bootstrap  Configure the dev VM or appliance (runs in the bootstrap container)");
}

fn print_run_help() {
    println!(
        "  lrd run [SPEC.ncl] [--run-id ID] [--tf-dir DIR] [--detach] [--untrusted-job] [--lease-ttl DUR]"
    );
    println!();
    println!("  The single command from zero to an SSH seat: resolve the");
    println!("  spec (or build one from a short questionnaire), apply the");
    println!("  OpenTofu slice, wait for readiness (bootstrap marker plus");
    println!("  a real inference round-trip), and connect. The run id is");
    println!("  REQUIRED trusted identity: --run-id, an interactive");
    println!("  prompt, or nothing (see `lrd resolve --help` for the");
    println!("  derivation rule). --tf-dir names the SOURCE OpenTofu");
    println!("  module (default infra/ssh-poc relative to the cwd, a repo");
    println!("  checkout for now); each run COPIES it into a per-run");
    println!("  scratch dir (.lrd-runs/<run-id>/ under the cwd, or");
    println!("  $LRD_TF_DIR) with its own state, tfvars, network");
    println!("  allocation, and lockfile — runs with different run ids");
    println!("  are independent, and a second run with the SAME run id is");
    println!("  refused while its lockfile exists.");
    println!();
    println!("  By default the environment is lifecycle-bound to this");
    println!("  process: a cleanup subprocess tears it down (tofu destroy)");
    println!("  when `lrd run` dies for ANY reason (exit, signal, crash,");
    println!("  /bin/timeout). --detach opts out: no cleanup child is");
    println!("  spawned, and after readiness the connection info is");
    println!("  printed instead of connecting. A detached environment");
    println!("  lives until an explicit `lrd destroy <run-id>`: the");
    println!("  environment-level dead-man's switch is DESIGNED (roadmap 3)");
    println!("  but NOT yet built — nothing reclaims a detached run");
    println!("  automatically, so it keeps consuming quota until destroyed.");
    println!("  Follow-ups on a detached run: `lrd list`, `lrd status");
    println!("  <run-id>`, `lrd attach <run-id>`, `lrd outputs <run-id>`,");
    println!("  `lrd destroy <run-id>`. The readiness wait is bounded at");
    println!("  30 attempts (~30 min, >3x the appliance's measured bring-up);");
    println!("  wrap the command in /bin/timeout for a tighter bound.");
    println!();
    println!("  --untrusted-job runs with the caller treated as");
    println!("  untrusted job code: reserved variables (LRD_/GOOGLE_/");
    println!("  CLOUDSDK_/TF_VAR_/CUSTOM_ENV_*) are refused outright and the tf");
    println!("  module must come from LRD_TRUSTED_TF_DIR or the lrd-tf");
    println!("  directory next to the binary, never from the checkout.");
    println!("  See docs/architecture.md for the full boundary.");
    println!();
    println!("  --lease-ttl overrides the run-registry lease's wall-clock");
    println!("  bound (bare seconds or Ns/Nm/Nh/Nd; the default is the");
    println!("  dispatched phase-timeout derivation, 12h, or 7 days for an");
    println!("  operator run). The lease exists only when the registry is");
    println!("  configured (LRD_REGISTRY_BUCKET names the bucket; unset,");
    println!("  no lease is acquired at all): it is the lifecycle");
    println!("  binding's cross-runner run-id claim, acquired as the run's");
    println!("  FIRST cloud effect and released by every teardown path.");
}

/// Run the hidden `__cleanup-watch` subcommand: wait for EOF on
/// stdin (the parent died), then `tofu destroy`. Takes the run's
/// scratch dir and var file as its two arguments; anything else is a
/// usage error.
fn run_cleanup_watch(args: &[String]) -> ExitCode {
    use lrd::run;
    if args.len() != 2 {
        eprintln!(
            "usage: lrd {} SCRATCH-DIR VAR-FILE (internal; spawned by lrd run)",
            run::CLEANUP_WATCH_SUBCOMMAND
        );
        return ExitCode::from(2);
    }
    match run::run_cleanup_watch(&args[0], &args[1]) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lrd run: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_run(args: &[String]) -> ExitCode {
    use lrd::run::{self, RunParseError};
    let parsed = match run::parse_args(args) {
        Ok(parsed) => parsed,
        Err(RunParseError::HelpRequested) => {
            print_run_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd run: {e}");
            print_run_help();
            return ExitCode::from(2);
        }
    };
    match run::run_run(&parsed) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lrd run: {e}");
            ExitCode::from(1)
        }
    }
}

/// The parsed form of one worker subcommand's arguments, as
/// dispatched by [`run_worker_subcommand`].
pub enum WorkerParsed {
    /// `lrd list`.
    List(lrd::worker::ListArgs),
    /// `lrd status <run-id>`.
    Status(String),
    /// `lrd attach <run-id> [--trace|--serial[--appliance]]`.
    Attach(lrd::worker::AttachArgs),
    /// `lrd outputs <run-id>`.
    Outputs(String),
    /// `lrd destroy <run-id> [--force]`.
    Destroy(lrd::worker::DestroyArgs),
}

/// Shared dispatch for the worker subcommands (`list`, `status`,
/// `attach`, `outputs`, `destroy`): parse, print help on request,
/// and run — the same shape as `run_run`. The trust boundary guard
/// (runner-pivot phase 0.5) runs first: these subcommands drive
/// tofu/gcloud, so the same reserved-variable rule as `lrd run`
/// applies.
fn run_worker_subcommand(
    command: &'static str,
    args: &[String],
    parse: fn(&[String]) -> Result<WorkerParsed, lrd::worker::WorkerParseError>,
    help: fn(),
) -> ExitCode {
    if let Err(e) = lrd::worker::guard_worker_entry() {
        eprintln!("lrd {command}: {e}");
        return ExitCode::from(1);
    }
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(lrd::worker::WorkerParseError::HelpRequested) => {
            help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd {command}: {e}");
            help();
            return ExitCode::from(2);
        }
    };
    let result = match parsed {
        WorkerParsed::List(_) => lrd::worker::run_list(),
        WorkerParsed::Status(run_id) => lrd::worker::run_status(&run_id),
        WorkerParsed::Attach(parsed) => lrd::worker::run_attach(&parsed),
        WorkerParsed::Outputs(run_id) => lrd::worker::run_outputs(&run_id),
        WorkerParsed::Destroy(parsed) => lrd::worker::run_destroy(&parsed),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lrd {command}: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_list(args: &[String]) -> ExitCode {
    run_worker_subcommand(
        "list",
        args,
        |a| lrd::worker::parse_list_args(a).map(WorkerParsed::List),
        print_list_help,
    )
}

fn run_status(args: &[String]) -> ExitCode {
    run_worker_subcommand(
        "status",
        args,
        |a| lrd::worker::parse_run_id_arg(a).map(WorkerParsed::Status),
        print_status_help,
    )
}

fn run_attach(args: &[String]) -> ExitCode {
    run_worker_subcommand(
        "attach",
        args,
        |a| lrd::worker::parse_attach_args(a).map(WorkerParsed::Attach),
        print_attach_help,
    )
}

fn run_outputs(args: &[String]) -> ExitCode {
    run_worker_subcommand(
        "outputs",
        args,
        |a| lrd::worker::parse_run_id_arg(a).map(WorkerParsed::Outputs),
        print_outputs_help,
    )
}

fn run_destroy(args: &[String]) -> ExitCode {
    run_worker_subcommand(
        "destroy",
        args,
        |a| lrd::worker::parse_destroy_args(a).map(WorkerParsed::Destroy),
        print_destroy_help,
    )
}

/// Run the `registry` subcommand family — the run registry's
/// CLI surface (work item #20). All protocol lives in the library
/// ([`lrd::registry`], [`lrd::run`]'s lease section); this entry
/// point parses argv and dispatches. The release leg drives gcloud
/// storage under the caller's credentials, so it runs the same
/// trust-boundary guard as the other credentialed subcommands.
fn run_registry(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            print_registry_help();
            ExitCode::SUCCESS
        }
        Some("release") => {
            if let Err(e) = lrd::worker::guard_worker_entry() {
                eprintln!("lrd registry: {e}");
                return ExitCode::from(1);
            }
            if args.len() != 2 {
                eprintln!("usage: lrd registry release <run-id>");
                return ExitCode::from(2);
            }
            match lrd::run::run_registry_release(&args[1]) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("lrd registry: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(other) => {
            eprintln!("lrd registry: unknown subcommand {other:?} (release is the one)");
            print_registry_help();
            ExitCode::from(2)
        }
    }
}

fn print_registry_help() {
    println!("  lrd registry release <run-id>");
    println!();
    println!("  Release the run's run-registry lease (the lifecycle");
    println!("  binding, work item #20) WITHOUT a destroy — the");
    println!("  no-tfvars teardown path: `lrd run` acquires the lease as");
    println!("  its FIRST cloud effect, so a run that died before the");
    println!("  tfvars write holds a lease over zero resources that no");
    println!("  destroy will ever release. The release is receipted on");
    println!("  the scratch's generation file (the run's incarnation");
    println!("  token), so a replacement run that re-acquired the id in");
    println!("  between is refused, never deleted; the terminal record");
    println!("  reads `failed`. The registry bucket comes from");
    println!("  LRD_REGISTRY_BUCKET; unset, this is a no-op (the lease's");
    println!("  opt-in gate — unset means no lease exists at all).");
}

/// Run the `reap` subcommand: the same trust-boundary guard as the
/// other worker subcommands (the reaper drives gcloud under the
/// caller's credentials — a credentialed, mutating surface), then
/// parse, print help on request, and run.
fn run_reap(args: &[String]) -> ExitCode {
    use lrd::reap::{self, ReapParseError};
    if let Err(e) = lrd::worker::guard_worker_entry() {
        eprintln!("lrd reap: {e}");
        return ExitCode::from(1);
    }
    let parsed = match reap::parse_args(args) {
        Ok(parsed) => parsed,
        Err(ReapParseError::HelpRequested) => {
            print_reap_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd reap: {e}");
            print_reap_help();
            return ExitCode::from(2);
        }
    };
    match reap::run_reap(&parsed) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("lrd reap: {e}");
            ExitCode::from(1)
        }
    }
}

/// Run the `reconcile` subcommand: the same trust-boundary guard
/// as the other worker subcommands (the pass drives gcloud under
/// the caller's credentials — a credentialed, mutating surface),
/// then parse, print help on request, and run. Everything the pass
/// can fail at lands in its report (exit 1 with the failure list),
/// so the command entry itself has no error path beyond the guard
/// and the parse.
fn run_reconcile(args: &[String]) -> ExitCode {
    use lrd::reconcile::{self, ReconcileParseError};
    if let Err(e) = lrd::worker::guard_worker_entry() {
        eprintln!("lrd reconcile: {e}");
        return ExitCode::from(1);
    }
    let parsed = match reconcile::parse_args(args) {
        Ok(parsed) => parsed,
        Err(ReconcileParseError::HelpRequested) => {
            print_reconcile_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd reconcile: {e}");
            print_reconcile_help();
            return ExitCode::from(2);
        }
    };
    reconcile::run_reconcile(&parsed)
}

fn print_reconcile_help() {
    println!("  lrd reconcile [--project P] [--bucket B] [--apply | --dry-run]");
    println!("                [--pass-id ID] [--drift-issue PROJECT#IID]");
    println!();
    println!("  The lifecycle binding's periodic reconciliation pass: sweep");
    println!("  every lrd-* instance and disk in the project whose run is");
    println!("  dead in the run registry (expired lease, terminal dispatch");
    println!("  pipeline via one plain status GET, or a terminal record),");
    println!("  finish dead runs' releases (the reclaim step), and report.");
    println!("  The reaper runs in the teardown; this runs when the teardown");
    println!("  never did (a canceled pipeline skipping the when:always");
    println!("  teardown, a teardown that died mid-destroy). Runs under the");
    println!("  sweep SA's credentials in CI (WIF-impersonated) or the");
    println!("  operator's gcloud; instances are deleted before disks with");
    println!("  each dead run's dev VM first (the credential holder); a");
    println!("  failed listing refuses the apply; per-resource failures");
    println!("  never abort the pass. The fast path's pipeline GET and the");
    println!("  sweep notes use the notes credential (GITLAB_COM_TOKEN or");
    println!("  glab); without it the pass is forge-blind: the TTL bound");
    println!("  paces every decision.");
    println!();
    println!("  DRY RUN by default (no deletes, no registry writes, no");
    println!("  notes); --apply is the explicit gate, --dry-run the explicit");
    println!("  no-op for the CI job's non-apply legs. --project defaults");
    println!(
        "  to {} and --bucket to {} (infra/lrd-run-registry),",
        lrd::cli::DEFAULT_PROJECT,
        lrd::reconcile::DEFAULT_BUCKET
    );
    println!("  unless LRD_REGISTRY_BUCKET names another bucket (the");
    println!("  lease wiring's one registry-name variable);");
    println!("  never-registered lrd-* resources (drift) are KEPT and");
    println!("  reported; --drift-issue names the ops issue the drift note");
    println!("  posts to on set change (deduplicated by the reports/drift");
    println!("  registry object).");
}

/// Run the `validate-outputs` subcommand: check a safe-outputs JSONL
/// file (parseable, `type` present, type from the known gh-aw
/// vocabulary) and report the line count and types found. This is
/// the environment-side check that runs before handing the file to
/// the forge-side applier.
fn run_validate_outputs(args: &[String]) -> ExitCode {
    use lrd::safe_outputs;
    let path = match safe_outputs::parse_args(args) {
        Ok(path) => path,
        Err(safe_outputs::ValidateOutputsParseError::HelpRequested) => {
            print_validate_outputs_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd validate-outputs: {e}");
            return ExitCode::from(2);
        }
    };
    match safe_outputs::validate_file(std::path::Path::new(&path)) {
        Ok(report) => {
            println!("{}: {}", path, report.summary());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lrd validate-outputs: {path}: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_validate_outputs_help() {
    println!("  lrd validate-outputs <safe-outputs.jsonl>");
    println!();
    println!("  Validate a safe-outputs JSONL file: every non-empty line");
    println!("  must be a JSON object with a string \"type\" from the known");
    println!(
        "  gh-aw proposal vocabulary ({}).",
        lrd::safe_outputs::KNOWN_TYPES.join(", ")
    );
    println!("  Prints the line count and type counts. This is the");
    println!("  environment-side check that runs before handing the file to");
    println!("  the forge-side applier.");
}

/// Run the `translate-outputs` subcommand: read a validated
/// safe-outputs JSONL (the worker contract: `type` + `body`) and
/// write the equivalent JSONL in agentic-job's per-type field shape
/// for the CI-side `agentic-job collect`/`check` gate. See
/// `translate_for_agentic_job` for the field mapping. `--pr-branch`
/// names the fork branch injected into `create_pull_request`
/// proposals (the trusted side derives it from the run id);
/// `--commit-message FILE` (with `--run-id`) additionally writes the
/// patch producer's commit message for the run's one proposal
/// (nothing is written when the hand-back holds none).
fn run_translate_outputs(args: &[String]) -> ExitCode {
    use lrd::safe_outputs;
    const USAGE: &str = "usage: lrd translate-outputs <safe-outputs.jsonl> <outputs.jsonl>";
    const USAGE_MORE: &str = "       [--pr-branch BRANCH] [--run-id ID] [--commit-message FILE]";
    let parsed = match safe_outputs::parse_translate_args(args) {
        Ok(parsed) => parsed,
        Err(safe_outputs::TranslateParseError::HelpRequested) => {
            println!("  {USAGE}\n  {USAGE_MORE}");
            return ExitCode::SUCCESS;
        }
        Err(safe_outputs::TranslateParseError::Usage) => {
            eprintln!("lrd translate-outputs: {USAGE}\n  {USAGE_MORE}");
            return ExitCode::from(2);
        }
    };
    let safe_outputs::TranslateArgs {
        input,
        output,
        pr_branch,
        run_id,
        commit_message,
    } = parsed;
    let content = match std::fs::read_to_string(&input) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("lrd translate-outputs: {input}: {e}");
            return ExitCode::from(1);
        }
    };
    match safe_outputs::translate_for_agentic_job(&content, pr_branch.as_deref()) {
        Ok(translated) => {
            if let Some(file) = commit_message {
                // The commit message rides beside the hand-back
                // (never inside it: the engine's check admits only
                // its own hand-back file names in the outputs
                // directory). parse_translate_args held --run-id to
                // it, so the unwrap is the parser's own invariant.
                let run_id = run_id.as_deref().unwrap_or_default();
                match safe_outputs::create_pull_request_proposal(&content) {
                    Ok(Some((title, body))) => {
                        let message = safe_outputs::patch_commit_message(&title, &body, run_id);
                        if let Err(e) = std::fs::write(&file, message) {
                            eprintln!("lrd translate-outputs: {file}: {e}");
                            return ExitCode::from(1);
                        }
                    }
                    Ok(None) => {
                        println!(
                            "lrd translate-outputs: no create_pull_request proposal; no commit message written"
                        );
                    }
                    Err(e) => {
                        eprintln!("lrd translate-outputs: {input}: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            match std::fs::write(&output, translated) {
                Ok(()) => {
                    println!("translated {input} -> {output}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lrd translate-outputs: {output}: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            eprintln!("lrd translate-outputs: {input}: {e}");
            ExitCode::from(1)
        }
    }
}

/// Run the `homegit` subcommand family — the dispatch-time slice of
/// the design doc's homegit contract. All policy (URL allowlist,
/// secret-shape refusal, the opencode merge rule) lives in the
/// library; these entry points only parse argv-as-data and shuttle
/// text. The token is read from an ENVIRONMENT variable (`--token-env`,
/// never argv) and its script output is then secret-bearing: pipe it,
/// never print it.
fn run_homegit(args: &[String]) -> ExitCode {
    use lrd::homegit;
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => homegit_usage_help(),
        Some("clone-script") => run_homegit_clone_script(&args[1..]),
        Some("check") => run_homegit_check(&args[1..]),
        Some("link-script") => {
            print!("{}", homegit::link_script());
            ExitCode::SUCCESS
        }
        Some(other) => homegit_usage(&format!("unknown subcommand {other}")),
    }
}

/// `lrd homegit clone-script --url URL [--ref REF] [--token-env VAR]`:
/// print the VM-side clone script. The token is read from an
/// ENVIRONMENT variable (never argv); with one, the output is
/// secret-bearing and must only be piped, never printed.
fn run_homegit_clone_script(rest: &[String]) -> ExitCode {
    use lrd::homegit;
    let mut url = String::new();
    let mut refspec: Option<String> = None;
    let mut token_env: Option<String> = None;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().ok_or("missing value");
        match arg.as_str() {
            "--url" => match value() {
                Ok(v) => url = v,
                Err(e) => return homegit_usage(e),
            },
            "--ref" => match value() {
                Ok(v) => refspec = Some(v),
                Err(e) => return homegit_usage(e),
            },
            "--token-env" => match value() {
                Ok(v) => token_env = Some(v),
                Err(e) => return homegit_usage(e),
            },
            "--help" | "-h" => return homegit_usage_help(),
            other => return homegit_usage(&format!("unknown option {other}")),
        }
    }
    if url.is_empty() {
        return homegit_usage("--url is required");
    }
    let token = match token_env
        .map(|var| std::env::var(&var).map_err(|e| format!("cannot read token env {var}: {e}")))
        .transpose()
    {
        Ok(t) => t,
        Err(e) => {
            eprintln!("lrd homegit clone-script: {e}");
            return ExitCode::from(2);
        }
    };
    match homegit::clone_script(&url, refspec.as_deref(), token.as_deref()) {
        Ok(script) => {
            print!("{script}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lrd homegit clone-script: {e}");
            ExitCode::from(2)
        }
    }
}

/// `lrd container-auth write-script --auth-env VAR`: print the
/// VM-side authfile write script. The auth JSON is read from an
/// ENVIRONMENT variable (never argv); the output is secret-bearing
/// (base64-wrapped credential) and must only be piped, never
/// printed. Validates the shape fail-closed before producing
/// anything.
///
/// `lrd container-auth validate --auth-env VAR`: the same shape
/// check with NO script output — the CI job's pre-provision
/// validation (round 5: pipeline 3145639551 spent 19 minutes — a
/// provision plus a readiness wait — to learn a string was not
/// JSON). Prints only the registry hostnames, which are not secret
/// (the dispatch script prints the same list); the credential value
/// never appears.
fn run_container_auth(args: &[String]) -> ExitCode {
    use lrd::container_auth;
    let mut auth_env: Option<String> = None;
    let mut validate_only = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "write-script" => {}
            "validate" => validate_only = true,
            "--auth-env" => match it.next() {
                Some(v) => auth_env = Some(v.clone()),
                None => return container_auth_usage("--auth-env needs a variable name"),
            },
            "--help" | "-h" | "help" => return container_auth_usage_help(),
            other => return container_auth_usage(&format!("unknown option {other}")),
        }
    }
    let Some(var) = auth_env else {
        return container_auth_usage(
            "--auth-env is required (the variable holding the auth.json contents)",
        );
    };
    let payload = match std::env::var(&var) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lrd container-auth: cannot read auth env {var}: {e}");
            return ExitCode::from(2);
        }
    };
    if validate_only {
        return match container_auth::validate_and_registries(&payload) {
            Ok(registries) => {
                println!(
                    "container-auth: valid podman auth.json for: {} (credential value never printed)",
                    registries.join(" ")
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!(
                    "lrd container-auth: the auth variable is not a valid podman auth.json: {e}"
                );
                ExitCode::from(2)
            }
        };
    }
    match container_auth::write_script(&payload) {
        Ok(script) => {
            print!("{script}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lrd container-auth: refusing to write an authfile: {e}");
            ExitCode::from(2)
        }
    }
}

fn container_auth_usage(msg: &str) -> ExitCode {
    eprintln!("lrd container-auth: {msg}");
    container_auth_usage_help()
}

fn container_auth_usage_help() -> ExitCode {
    println!("  lrd container-auth write-script --auth-env VAR");
    println!("  lrd container-auth validate --auth-env VAR");
    println!();
    println!("  write-script prints the VM-side script that installs a podman");
    println!("  auth.json (/root/.config/containers/auth.json, mode 0600) so pulls");
    println!("  from registry.redhat.io work; validate runs the same shape check");
    println!("  with no script output (the CI job's pre-provision validation).");
    println!("  The auth JSON is read from the ENV variable VAR (never argv) and");
    println!("  must be the podman authfile shape");
    println!("  ({{\"auths\": {{\"registry.redhat.io\": {{...}}}}}}) — RAW JSON, not");
    println!("  base64: decode a base64-stored variable before handing it over.");
    println!("  The write-script output is secret-bearing: pipe it through base64");
    println!("  and iap-ssh stdin, never print it. A NEW credential class (not a");
    println!("  forge credential): anything on the VM can read the credential");
    println!("  value — scope it pull-only and prefer short-lived tokens (see the");
    println!("  module docs).");
    ExitCode::SUCCESS
}

/// `lrd homegit check --url URL` (report on stdin): validate the URL
/// and enforce the design contract over the clone script's report —
/// no secret-shaped files, no clobbering of the bootstrap
/// opencode.json. Prints the pinning record (resolved commit SHA).
fn run_homegit_check(rest: &[String]) -> ExitCode {
    use lrd::homegit;
    let mut url = String::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--url" => match it.next().cloned() {
                Some(v) => url = v,
                None => return homegit_usage("--url needs a value"),
            },
            "--help" | "-h" => return homegit_usage_help(),
            other => return homegit_usage(&format!("unknown option {other}")),
        }
    }
    if url.is_empty() {
        return homegit_usage("--url is required");
    }
    if let Err(e) = homegit::validate_homegit_url(&url) {
        eprintln!("lrd homegit check: {e}");
        return ExitCode::from(2);
    }
    let mut report = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut report).is_err() {
        eprintln!("lrd homegit check: cannot read the clone report on stdin");
        return ExitCode::from(2);
    }
    match homegit::check_tree(&report) {
        Ok(check) => {
            println!(
                "homegit ok: {} files, pinned at {}",
                check.files,
                check
                    .resolved_sha
                    .as_deref()
                    .unwrap_or("<sha not reported>")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lrd homegit check: {e}");
            ExitCode::from(1)
        }
    }
}

/// `lrd build-env` — the build-env catalog (capability-components
/// §2). Subcommands:
///
/// - `list` — print the catalog's profile names, one per line.
/// - `tag --profile NAME` — print the profile's content-keyed OCI
///   tag (closed-world: unknown profiles fail closed).
/// - `containerfile --profile NAME` — print the generated
///   Containerfile for the layer-build job.
/// - `packages --profile NAME` — print the flattened, sorted,
///   comma-joined package list (the `AGENT_TOOLS` variable the
///   VM-native dispatch path forwards; the same resolution the
///   layer path caches, so both paths agree by construction).
///
/// `--catalog PATH` overrides the checked-in default
/// (environments/build-envs.toml, relative to the cwd).
fn run_build_env(args: &[String]) -> ExitCode {
    use lrd::buildenv;
    let mut subcommand: Option<&str> = None;
    let mut profile: Option<String> = None;
    let mut catalog_path = buildenv::CATALOG_PATH.to_string();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "  lrd build-env [list|tag|containerfile|packages] [--catalog PATH] [--profile NAME]"
                );
                return ExitCode::SUCCESS;
            }
            "list" | "tag" | "containerfile" | "packages" if subcommand.is_none() => {
                subcommand = Some(arg);
            }
            "--profile" => {
                if let Some(v) = it.next().cloned() {
                    profile = Some(v);
                } else {
                    eprintln!("lrd build-env: --profile needs a value");
                    return ExitCode::from(2);
                }
            }
            "--catalog" => {
                if let Some(v) = it.next().cloned() {
                    catalog_path = v;
                } else {
                    eprintln!("lrd build-env: --catalog needs a value");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("lrd build-env: unknown option or subcommand '{other}'");
                return ExitCode::from(2);
            }
        }
    }
    let Some(subcommand) = subcommand else {
        eprintln!(
            "lrd build-env: a subcommand is required (list, tag, containerfile, or packages)"
        );
        return ExitCode::from(2);
    };
    let catalog_text = match std::fs::read_to_string(&catalog_path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("lrd build-env: cannot read catalog {catalog_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let catalog = match buildenv::parse_catalog(&catalog_text) {
        Ok(catalog) => catalog,
        Err(e) => {
            eprintln!("lrd build-env: {e}");
            return ExitCode::from(2);
        }
    };
    match subcommand {
        "list" => {
            for name in catalog.profile_names() {
                println!("{name}");
            }
            ExitCode::SUCCESS
        }
        "tag" | "containerfile" | "packages" => {
            let Some(profile) = profile else {
                eprintln!("lrd build-env: --profile is required for {subcommand}");
                return ExitCode::from(2);
            };
            match catalog.resolve(&profile) {
                Ok(resolved) => {
                    if subcommand == "tag" {
                        println!("{}", resolved.image_tag);
                    } else if subcommand == "packages" {
                        println!("{}", buildenv::tools_variable(&resolved.packages));
                    } else {
                        print!("{}", buildenv::containerfile(&resolved));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lrd build-env: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => unreachable!("subcommand charset-checked above"),
    }
}

/// Run the `runner-exec` subcommand family — the gitlab-runner
/// custom-executor driver (runner-pivot phase 1). All policy lives
/// in the library ([`lrd::runner_exec`]); this entry point only
/// parses argv and dispatches. The four subcommands are the
/// `config_exec`/`prepare_exec`/`run_exec`/`cleanup_exec`
/// invocations a custom-executor runner makes.
fn run_runner_exec(args: &[String]) -> ExitCode {
    use lrd::runner_exec::{self, RunnerExecCommand, RunnerExecParseError};
    let parsed = match runner_exec::parse_args(args) {
        Ok(parsed) => parsed,
        Err(RunnerExecParseError::HelpRequested) => {
            print_runner_exec_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd runner-exec: {e}");
            print_runner_exec_help();
            return ExitCode::from(2);
        }
    };
    match parsed {
        RunnerExecCommand::Config => runner_exec::run_config(),
        RunnerExecCommand::Prepare => runner_exec::run_prepare(),
        RunnerExecCommand::Run { script, stage } => runner_exec::run_stage(&script, &stage),
        RunnerExecCommand::Cleanup => runner_exec::run_cleanup(),
    }
}

fn print_runner_exec_help() {
    println!("  lrd runner-exec config");
    println!("  lrd runner-exec prepare");
    println!("  lrd runner-exec run <script-path> <stage-name>");
    println!("  lrd runner-exec cleanup");
    println!();
    println!("  The gitlab-runner custom-executor driver (runner-pivot");
    println!("  phase 1): each subcommand is one runner stage invocation.");
    println!("  config emits the config_exec JSON (and creates the");
    println!("  run-root's builds/cache dirs); prepare provisions the");
    println!("  job's environment via `lrd run --detach --untrusted-job`");
    println!("  (run id derived from CUSTOM_ENV_CI_JOB_ID, spec staged");
    println!("  from the operator-designated LRD_RUNNER_SPEC); run ships");
    println!("  the runner-generated script's BYTES into the dev VM over");
    println!("  iap-ssh and executes them there with the allowlisted job");
    println!("  env (get_sources/cache/artifact helper stages are REJECTED");
    println!("  — no forge credential reaches the guest); cleanup collects");
    println!("  safe-outputs and tears down, never failing the job. See");
    println!("  docs/ for the operator guides (the runner wiring itself is deployment config).");
}

fn homegit_usage(msg: &str) -> ExitCode {
    eprintln!("lrd homegit: {msg}");
    homegit_usage_help()
}

fn homegit_usage_help() -> ExitCode {
    println!("  lrd homegit clone-script --url URL [--ref REF] [--token-env VAR]");
    println!("  lrd homegit check --url URL < clone-report");
    println!("  lrd homegit link-script");
    println!();
    println!("  Dispatch-time homegit support (developer-owned config repo).");
    println!("  clone-script prints the VM-side clone script (pipe it through");
    println!("  base64 and iap-ssh stdin, never print it: with --token-env the");
    println!("  output is secret-bearing, and the token is read from VAR, not");
    println!("  argv). check consumes the clone script's stdout report and");
    println!("  enforces the design contract: no secret-shaped files, no");
    println!("  clobbering of the bootstrap opencode.json; it prints the");
    println!("  resolved commit SHA (pinned, not floating). link-script prints");
    println!("  the VM-side placement script (homegit's opencode/ subtree");
    println!("  symlinked alongside ~/.config/opencode/opencode.json).");
    ExitCode::SUCCESS
}

fn print_bootstrap_help() {
    println!("  lrd bootstrap dev|appliance|runner-host [--appliance-ip IP]");
    println!("      [--host-root DIR] [--forge-token-enabled]");
    println!("      [--appliance-services-image IMAGE]");
    println!("      [--gitlab-runner-version N.N.N]");
    println!();
    println!("  Idempotent host configuration, run INSIDE the privileged");
    println!("  bootstrap container with the host root mounted at /host");
    println!("  (--host-root overrides it, e.g. for tests). dev: proxy env,");
    println!("  dnf, registries.conf, tooling, opencode. appliance: dnsmasq,");
    println!("  squid, firewall ports, the Example key fetch, and the");
    println!("  appliance services container (squid+dnsmasq+agentgateway");
    println!("  from the digest-pinned lrd-appliance image, configs");
    println!("  generated here and bind-mounted in). runner-host: the");
    println!("  runner control VM — pinned gitlab-runner/gcloud/tofu, the");
    println!("  lrd driver + trusted tf module + job spec out of the image,");
    println!("  config.toml (token from Secret Manager via metadata ADC,");
    println!("  never argv), and the gitlab-runner service started");
    println!("  (single-shot, never restarted; the unit is not enabled —");
    println!("  the bootstrap is the only thing that starts it).");
    println!("  --forge-token-enabled (appliance) opts in to the optional");
    println!("  forge read token fetch; without it no Secret Manager call is");
    println!("  made for that token. --appliance-services-image (appliance)");
    println!("  overrides the services image (lrd-bootstrap/lrd-appliance");
    println!("  or lrd-staging/lrd-appliance during the transition,");
    println!("  sha tag or digest). On success dev writes a readiness marker");
    println!("  to <host-root>/var/lib/lrd/bootstrap.json; on failure it exits");
    println!("  nonzero naming the failed step.");
}

fn print_resolve_help() {
    println!("  lrd resolve <spec.ncl> --run-id <id> [--output out.json]");
    println!();
    println!("  Exports the Nickel spec with the vendored Nickel");
    println!("  interpreter, validates it against the environment");
    println!("  schema, and writes the OpenTofu variables file");
    println!("  (default: <name>.tfvars.json).");
    println!();
    println!("  The run id names the environment and its resources");
    println!("  (the resource prefix lrd-<run id>- is computed from it).");
    println!("  It is minted from");
    println!("  trusted caller identity, never picked by the spec: for CI");
    println!("  runs derive it from the MR iid and pipeline id (e.g.");
    println!("  mr123-p456); interactively use the operator session. It");
    println!("  must be 1-16 lowercase letters, digits, or interior");
    println!("  hyphens (backend resource-name limits cap its length).");
}

fn print_policy_limits_help() {
    println!(
        "  lrd policy-limits <spec.ncl> --run-id <id> --target-repo <owner/repo> [--propose-mr]"
    );
    println!();
    println!("  Resolve the spec and print, as one JSON object on stdout,");
    println!("  the safe-outputs policy narrowing its outputs.targets");
    println!("  compile to for the target repository (docs/architecture.md):");
    println!("  the --outputs / --max-outputs values for `agentic-job policy`.");
    println!("  A spec that declares no targets prints the ceiling request");
    println!("  (all / max). Fails closed when the target repository is not");
    println!("  among the spec's declared targets, or the bounds cross-check");
    println!("  refuses the spec; the bounds are read from");
    println!("  .gitlab/agentic-job/bounds.toml relative to the checkout root.");
    println!();
    println!("  The run id follows the `lrd resolve` rule (trusted caller");
    println!("  identity, never the spec); --target-repo is the dispatch's");
    println!("  TARGET_PROJECT; --propose-mr matches AGENT_PROPOSE_MR=1.");
}

fn print_list_help() {
    println!("  lrd list");
    println!();
    println!("  Enumerate the local runs (.lrd-runs/ under the cwd, or");
    println!("  the $LRD_TF_DIR scratch when that override is set) and");
    println!("  print, per run: the run id, whether the run.lock is held");
    println!("  (with the owner pid and start time when parseable), and");
    println!("  whether a terraform.tfstate exists (with size and mtime).");
    println!("  Strictly read-only local data — no subprocesses, no GCP.");
    println!("  A lock with no state is a run mid-apply; a state with no");
    println!("  lock is a detached (or crashed) run.");
}

fn print_status_help() {
    println!("  lrd status <run-id>");
    println!();
    println!("  Show one run's local facts: lock state (and whether the");
    println!("  owner pid is alive), the scratch directory, the dev VM");
    println!("  name (lrd-<run-id>-vm), the tfvars, and what the scratch's");
    println!("  terraform.tfstate says — the managed google_compute_instance");
    println!("  names/statuses and output keys it recorded. HONESTLY: the");
    println!("  state is a snapshot from the LAST APPLY, not live GCP");
    println!("  state — this command never talks to GCP, so a VM destroyed");
    println!("  or stopped elsewhere still shows its last recorded status.");
    println!();
    println!("  When NO local scratch exists (the coordinator seat — the");
    println!("  machine that dispatched the run), status instead routes to");
    println!("  the GitLab API: the most recent dispatch pipeline with");
    println!("  AGENT_RUN_ID == <run-id>, its job states, and the");
    println!("  silent-variable-drop warning. Token: GITLAB_COM_TOKEN or");
    println!("  glab's gitlab.com config entry. The scan covers the last");
    println!("  30 api-source pipelines on main; older dispatches are not");
    println!("  findable this way (the run-record store is the durable");
    println!("  fix).");
}

fn print_attach_help() {
    println!("  lrd attach <run-id> [--trace | --serial [--appliance]]");
    println!();
    println!("  Open your presence on a run. The default is an");
    println!("  interactive SSH seat on the run's dev VM (the");
    println!("  lrd-<run-id>-vm instance), reusing the iap-ssh machinery");
    println!("  and the same LRD_SSH_PRIVATE_KEY/LRD_SSH_USER/");
    println!("  LRD_GCLOUD_ACCOUNT environment contract `lrd run` uses.");
    println!();
    println!("  Resolution order: when the run registry is configured");
    println!("  (LRD_REGISTRY_BUCKET), the run's LEASE is read first —");
    println!("  under your own gcloud credentials — and a resolved lease");
    println!("  routes the seat directly (its project/zone/vm) after");
    println!("  printing the run's facts (age, expiry, dispatch pipeline,");
    println!("  reporting issue). Every other registry state — unset,");
    println!("  no lease, unreadable — falls back to today's ladder");
    println!("  behind a one-line notice: the local scratch's tfvars");
    println!("  (operator seat), else a gcloud instance lookup");
    println!("  (coordinator seat). The pre-registry presence refusal");
    println!("  (lock absent AND no state) applies only on that ladder;");
    println!("  a live run's lock never blocks attaching — talking to a");
    println!("  live worker is the point.");
    println!();
    println!("  The watch modes (read-only streams, mutually exclusive):");
    println!("  --trace follows the run's dispatch pipeline's");
    println!("  dispatch job trace — the rendered session log, the");
    println!("  same stream the GitLab job page shows — from byte zero,");
    println!("  printing increments at a 5s poll until the job ends");
    println!("  (Ctrl-C to stop sooner). It needs a gitlab.com token");
    println!("  (GITLAB_COM_TOKEN or glab's config) and NOTHING else: no");
    println!("  gcloud, no IAP — a pure-API coordinator can watch. The");
    println!("  lease-bearing resolution and the follow itself are");
    println!("  Reporter-grade reads (job logs); the NO-LEASE fallback");
    println!("  resolves through the pipeline-variables scan, which");
    println!("  needs the same Maintainer-grade token `lrd status`");
    println!("  needs — with only a Reporter-grade token the fallback");
    println!("  finds nothing and its refusal says so.");
    println!("  --serial follows an instance's serial console via");
    println!("  gcloud (the teardown's one-shot capture as a follow");
    println!("  loop, under your own credentials; no IAP rights");
    println!("  needed) — the dev VM's console by default, the");
    println!("  appliance's with --appliance.");
    println!();
    println!("  OPERATOR-GRADE assumption: the lease read, the instance");
    println!("  lookup, the serial poll, and the IAP tunnel run under");
    println!("  YOUR gcloud credentials, which need storage read rights");
    println!("  on the registry bucket, compute read rights on the run's");
    println!("  project, and IAP forwarding rights for the seat");
    println!("  (serial needs none). Authentication rests on the");
    println!("  dispatch-time coordinator key: dispatch with");
    println!("  `scripts/agent-dispatch.sh --ssh-key <pubkey>` so your");
    println!("  public key lands in the VM's metadata, then set");
    println!("  LRD_SSH_PRIVATE_KEY to the matching private half here.");
    println!();
    println!("  LIFETIME (be aware): attaching to a CI-dispatched run");
    println!("  gets you a DEBUGGING SEAT for the duration of that job's");
    println!("  agent task — when the task completes, the job's");
    println!("  after_script tears the environment down and the seat");
    println!("  vanishes with it. This is not a persistent worker; an");
    println!("  explicit release/idle-deadline worker mode is future work");
    println!("  (ROADMAP 1i).");
}

fn print_outputs_help() {
    println!("  lrd outputs <run-id>");
    println!();
    println!("  Fetch /outputs/safe-outputs.jsonl from the run's dev VM");
    println!("  through the same capped, bounded collection path `lrd run`");
    println!("  uses at teardown: the content is guest-controlled, so at");
    println!("  most 1 MiB is kept, the session has a deadline, and the");
    println!("  result is validated with the `validate-outputs` rules. The");
    println!("  JSONL is written to <run-id>-safe-outputs.jsonl locally and");
    println!("  printed to stdout. No proposals on the VM is not an error.");
    println!();
    println!("  When NO local scratch exists (the coordinator seat),");
    println!("  outputs instead fetches the <run-id>-safe-outputs.jsonl JOB");
    println!("  ARTIFACT from GitLab — the most recent dispatch pipeline");
    println!("  whose agent-run job succeeded — writes it locally under");
    println!("  the same name, prints, and validates it the same way.");
    println!("  Token: GITLAB_COM_TOKEN or glab's gitlab.com config entry.");
}

fn print_destroy_help() {
    println!("  lrd destroy <run-id> [--force]");
    println!();
    println!("  Tear down a run's environment: tofu destroy in the run's");
    println!("  scratch with the run's own var file (which carries the");
    println!("  per-run network allocation), releasing the run.lock only");
    println!("  on a successful destroy — the same teardown body the");
    println!("  cleanup child of a non-detached `lrd run` uses. Refused");
    println!("  when the lockfile names a LIVE pid (the run's owner is");
    println!("  still working) unless --force; a dead or stale lock does");
    println!("  not refuse — that is exactly what this command is for.");
    println!("  The scratch directory (and its state file) is kept as the");
    println!("  evidence of what was destroyed.");
}

/// Run the `artifact` subcommand: the CI artifact channel's
/// validation layer (the session-artifact quarantine fetch, the
/// offline quarantine validation, and the scratch tripwire). Parse,
/// print help on request, then run — with the worker trust guard
/// scoped to the CREDENTIALED subcommand: `fetch` resolves a GitLab
/// token and speaks the API under it, so it runs the same
/// reserved-variable guard as `lrd run` and the worker subcommands
/// (the supervisor-job context the guard exists for). `validate`
/// and `validate-scratch` are offline file checks — no credential,
/// no network, no environment read — and they run where pipeline
/// variables are ambient by construction: every dispatched run
/// exports `LRD_PROVISION=true` pipeline-wide (visible to every
/// job, rust-lint included, which extends `.rust-job` and sets no
/// `LRD_TRUSTED_ENV`), so guarding the offline legs refused the
/// pipeline's own variables and failed every dispatched run at
/// lint (work item #21's acp-prove-1 diagnosis, since merge
/// 42243c8). The scoping is by subcommand, not by variable name —
/// see `the_entry_guard_is_scoped_to_the_credentialed_fetch_leg`
/// in tests/artifact.rs.
fn run_artifact(args: &[String]) -> ExitCode {
    use lrd::artifact::{self, ArtifactCommand, ArtifactParseError};
    let parsed = match artifact::parse_args(args) {
        Ok(parsed) => parsed,
        Err(ArtifactParseError::HelpRequested) => {
            print_artifact_help();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("lrd artifact: {e}");
            print_artifact_help();
            return ExitCode::from(2);
        }
    };
    let result = match &parsed {
        // The credentialed leg: the guard refuses reserved variables
        // (job- or pipeline-controlled input merging into the
        // supervisor's environment) before the fetch's token is ever
        // resolved or spent, exactly as it does for `lrd run` and
        // the worker subcommands. The offline validators in the
        // other arms deliberately skip it — see the function docs.
        ArtifactCommand::Fetch(args) => {
            if let Err(e) = lrd::worker::guard_worker_entry() {
                eprintln!("lrd artifact: {e}");
                return ExitCode::from(1);
            }
            artifact::run_fetch(args)
        }
        ArtifactCommand::Validate(args) => artifact::run_validate(args),
        ArtifactCommand::ValidateScratch(args) => artifact::run_validate_scratch(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lrd artifact: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_artifact_help() {
    println!("  lrd artifact fetch|validate|validate-scratch ...");
    println!();
    println!("  The CI artifact channel's validation layer: session");
    println!("  artifacts are UNTRUSTED DATA, fetched by path into a");
    println!("  quarantine (never auto-extracted) and validated against");
    println!("  an exact allowlist; the run scratch is validated before");
    println!("  teardown destroys under it (see docs/architecture.md).");
    println!();
    println!("  fetch: --run-id ID --consumer teardown|apply [--propose-mr]");
    println!("         --pipeline-id N [--job-name NAME] [--job-id N]");
    println!("         --api-root URL --project-id ID --quarantine DIR");
    println!("    Resolve the session job in THIS pipeline, preflight its");
    println!("    artifact tree against the declared ceiling (any planted");
    println!("    path refuses), fetch the consumer's paths by name into a");
    println!("    fresh 0700 quarantine, and validate what landed. The");
    println!("    credentialed leg: the supervisor trust guard runs first");
    println!("    (reserved variables are refused without");
    println!("    LRD_TRUSTED_ENV=1); the offline validators below read no");
    println!("    environment and run unguarded by design.");
    println!();
    println!("  validate: --run-id ID --consumer teardown|apply [--propose-mr]");
    println!("            --root DIR");
    println!("    The offline validation of a materialized quarantine tree");
    println!("    (the same layer fetch runs after downloading).");
    println!();
    println!("  validate-scratch: --run-id ID --scratch DIR --tf-dir DIR");
    println!("    Validate a restored run scratch: exact allowlist, size");
    println!("    bounds, parse checks, the tf module byte-identical to the");
    println!("    checkout, and the tfstate namespace fence (every");
    println!("    name-bearing attribute inside lrd-<run-id>-).");
}

fn print_reap_help() {
    println!("  lrd reap <run-id> [--project P] [--apply]");
    println!();
    println!("  Sweep the AGENT-CREATED cloud resources of a run: GCE");
    println!("  instances and disks whose names start with the run's");
    println!("  lrd-<run-id>- prefix (the vm-launcher's IAM-condition");
    println!("  discipline). Those resources are not in the run's tofu");
    println!("  state, so tofu destroy never touches them — this sweep is");
    println!("  what makes them die with the run.");
    println!();
    println!("  DRY RUN by default: lists what would be deleted (name,");
    println!("  type, zone, creation timestamp) and exits 0. Deletion is");
    println!("  behind an explicit --apply. Trusted-side command: it runs");
    println!("  under YOUR gcloud credentials (broad compute authority),");
    println!("  and run ids may contain hyphens — lrd-foo- is also run");
    println!("  foo-2's prefix — so the isolation is a guard stack, not");
    println!("  the prefix alone: the own run's tf-managed trio");
    println!("  (lrd-<run-id>-vm, -target-1, -appliance, and their");
    println!("  same-named boot disks) is excluded (tofu destroy owns it);");
    println!("  any OTHER run's tf-managed shape is excluded structurally");
    println!("  (live or dead); names inside another LIVE run's prefix are");
    println!("  excluded while that run lives (enumerated from the");
    println!("  listing itself plus the GitLab pipeline scan when a token");
    println!("  resolves — a FAILED scan refuses --apply outright: a");
    println!("  spend leak is recoverable, a cross-run deletion is not).");
    println!("  Instances are deleted before disks; a resource already");
    println!("  gone counts as success; per-resource failures don't abort");
    println!("  the sweep and the exit is nonzero with the failure list.");
    println!();
    println!("  --project defaults to the run's own tfvars project when a");
    println!(
        "  local scratch exists, else {} (the only supported",
        lrd::cli::DEFAULT_PROJECT
    );
    println!("  project today). The sweep is project-wide and deletes in");
    println!("  each resource's own zone.");
}

fn print_iap_ssh_help() {
    println!("  lrd iap-ssh --name N [--project P] [--zone Z] [-- COMMAND...]");
    println!("  lrd iap-ssh --name N [--project P] [--zone Z] --command CMD");
    println!("  lrd iap-ssh --name N ... --ssh-private-key KEY --ssh-user USER [-- COMMAND...]");
    println!();
    println!("  --name is REQUIRED: instances are named lrd-<run-id>-vm");
    println!("  (one per run), so no default can be right. `lrd attach");
    println!("  <run-id>` derives the name for you. --project defaults to");
    println!(
        "  {} and --zone to {} (the PoC's shared deployment);",
        cli::DEFAULT_PROJECT,
        cli::DEFAULT_ZONE
    );
    println!("  a run resolved from a spec with different values needs them");
    println!("  passed explicitly.");
    println!();
    println!("  Authentication is delegated to gcloud; the VM has no other");
    println!("  reachable SSH path. COMMAND arguments are shell-quoted");
    println!("  individually and run by the remote shell; --command takes one");
    println!("  verbatim, remote-shell-interpreted string. The two are mutually");
    println!("  exclusive.");
    println!();
    println!("  With --ssh-private-key (or LRD_SSH_PRIVATE_KEY, plus");
    println!("  LRD_SSH_USER for the login user, default root), the metadata-key");
    println!("  path is used instead of gcloud's OS Login SSH: gcloud compute");
    println!("  start-iap-tunnel plus plain ssh -i KEY. The matching public key");
    println!("  must have been provisioned into the dev VM's ssh-keys instance");
    println!("  metadata (lrd run does this from LRD_SSH_PUBLIC_KEY). This is");
    println!("  the path CI uses; gcloud's OS Login SSH does not work under");
    println!("  workload-identity federation.");
    println!();
    println!("  Exit codes: the remote command's status, except 255 for an");
    println!(
        "  ssh connection failure and {} for a session bring-up",
        cli::IAP_SSH_TRANSPORT_FAILURE_EXIT
    );
    println!("  failure (tunnel spawn/listen) — the two transport-shaped");
    println!("  codes a bounded-retry caller retries.");
}
