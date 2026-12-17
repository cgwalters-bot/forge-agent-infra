# EXAMPLE VALUES: this spec's cloud values (GCP project, region,
# zone, machine types, image family, service accounts,
# administrators) are EXAMPLES — set them for your own cloud and
# organization before resolving a run; REPLACE_ME_* values MUST be
# set by the operator. The current backend supports RHEL images
# (the resolver pins image project to "rhel-cloud"; families name
# public image families in it).
#
# An forge-agent-infra environment spec — the VM-LAUNCH PROVING shape.
# Identical to environments/ssh-poc.ncl except that the dev VM's single
# attached identity is the per-run vm-launcher instead of the staging
# reader (instances.dev.vm_launch = true below). This spec exists for
# DISPATCHED PROVING RUNS of work item #7 phase 1 only, selected
# per-run via the dispatch `--spec` flag (scripts/agent-dispatch.sh →
# the AGENT_SPEC pipeline variable → the agent-run job's `lrd run`
# invocation). It is NEVER the checked-in default: the default spec
# (environments/ssh-poc.ncl) keeps vm_launch=false, and flipping this
# field in the DEFAULT spec would hand every dispatched agent the
# launcher identity — the capability is opt-in per run, by whoever is
# dispatching that run, not a property of the repo's steady state.
#
# TRUST CONSEQUENCE (docs/architecture.md, "The vm-launcher SA" — the
# recorded, fenced exception to the environment credential invariant):
# with vm_launch set, the tf module creates the per-run vm-launcher SA
# (lrd-<run-id>-vl) and attaches it to the dev VM, so the UNTRUSTED
# seat gains a cloud-spend credential — fenced by a custom role
# (instance/disk verbs only, no iam.serviceAccountUser so created VMs
# are SA-less, no compute.images.* so only public stock images boot),
# a name-prefix IAM condition, a subnet-only compute.subnetworks.use
# grant, the compute-API egress allowlist entry, and the teardown
# reaper. Read that section before dispatching against this spec; the
# proving run's briefing (tasks/curl-native-1.md) carries the
# live-verification list.
{
    schema_version
      | Number
      | doc "Config schema version; bump on breaking changes."
      = 0,

    name
      | String
      | doc "Environment name; also the resource-name component."
      = "vm-launch",

    description = "The vm-launch proving environment: the ssh-poc shape with the dev VM's identity swapped to the per-run vm-launcher (work item #7 phase 1). Selected per dispatched run via --spec; never the default.",

    forge_token_enabled
      | Bool
      | doc "Whether the appliance opts in to the optional forge read
        token (lrd-forge-read-token in Secret Manager): the fetch, its
        IAM grant, and the bootstrap flag all key off this. Default
        false - with it off the bootstrap makes no Secret Manager call
        for the token, so a missing grant can never break the
        bootstrap. Header injection itself stays disabled until a
        TLS-terminating forge proxy exists (see docs/ADRs/0003-strict-egress-via-the-appliance.md)."
      = false,

    egress = {
          mode
            | [| 'mirrored, 'get-proxy, 'open, 'unrestricted |]
            | doc "mirrored: zero internet egress; content arrives only as
              staged containers (air-gap / lid-closed profile).
              get-proxy: destination-allowlisted GET/HEAD/CONNECT through
              the appliance L7 proxy (what runs live today).
              open: full internet, still through the appliance - logging,
              DNS and the single-egress-point invariant never degrade.
              unrestricted: direct egress with no proxy at all, exactly
              what a GitHub Actions runner gets - for baselines and
              trusted work; the environment is then just a VM."
            | default
            = 'get-proxy,

          allowlist
            | Array String
            | doc "ADDITIONAL destination domains for get-proxy mode,
              merged at generation with the appliance's compiled floor
              (ALLOWED_SITES in crates/lrd/src/bootstrap/
              appliance.rs): the additions and the floor are validated
              as ONE set, so an entry that equals, subsumes, or is
              subsumed by a floor entry is refused - squid treats
              overlapping dstdomain entries as FATAL, and an entry
              the floor already covers is an error, not a duplicate.
              Entries are dstdomain syntax (an optional leading '.'
              is the subdomain wildcard), each an exact hostname
              with a stated why, per ADR-0003 rule 5. Empty by
              default: the floor carries the reviewed set, and
              RHEL toolchains arrive via the RHUI mirror (dnf
              install cargo), not rustup's hosts. The long-term
              shape for per-work toolchains is a build-env profile
              (environments/build-envs.toml), which needs no egress
              at all. The capability catalog remains the design
              doc's sourcing direction for this field."
            = [],

          dns
            | doc "The environment never resolves external names; the
              appliance is the sole resolver."
            = "appliance-only",
        },

    gcp = {
      project = "REPLACE_ME_PROJECT",
      # The resource prefix is NOT specifiable: the resolver computes
      # it as "lrd-" + the trusted --run-id + "-" (identity is derived
      # from caller identity, never picked by the spec).
      region = "us-east1",
      zone = "us-east1-b",
      labels = { app = "lrd" },
    },

    instances = {
      dev = {
        # Nested-virt-capable (N2; E2 excludes nested virtualization on
        # GCP) - local kernel sanity checks instead of remote-boot
        # serial debugging.
        machine_type = "n2-standard-2",
        nested_virt = true,
        # THE proving-run difference: the dev VM's single attached SA
        # becomes the per-run vm-launcher (lrd-<run-id>-vl), which ALSO
        # carries the staging/cache reader grants - GCP allows exactly
        # one attached SA per instance, so the launcher must hold the
        # grants the bootstrap's registry pulls depend on. The fence
        # (work item #7 option A, phase 1): a custom role with only
        # instance/disk verbs behind a name-prefix IAM condition,
        # compute.subnetworks.use bound ONLY to this run's subnet
        # (the structural network confinement), and no
        # iam.serviceAccountUser anywhere - agent-created VMs are
        # SA-less test subjects (target-1's shape) that boot with the
        # run's target tag and inherit its network darkness. Honest
        # residuals: spend is quota- and teardown-bounded, not
        # hard-capped, and whether GCE evaluates the name-prefix IAM
        # condition at instance CREATE time is unverified (the proving
        # run's live-verification list). See this file's header for
        # why this is true HERE and false in the default spec.
        vm_launch = true,
        # The SEAT user (work item #16, slice 1): identical to the
        # default spec — the vm-launch capability changes the dev
        # VM's attached IDENTITY, not the seat's in-VM shape. The
        # agent that launches test VMs still runs unprivileged
        # (kvm + rootless podman); the launcher SA's authority is
        # cloud-side, fenced by its IAM role — see the metadata
        # caveat in docs/architecture.md's seat row (the GCE metadata
        # server serves the attached SA's tokens to ANY process on
        # the VM regardless of user, so "unprivileged seat" bounds
        # blast radius, not cloud identity reach).
        agent_user = "agent",
        # Same opt-in as the default spec: passwordless sudo for the
        # seat user when a proving run needs it, spec-declared and
        # trust-model-recorded. Default false.
        agent_sudo = false,
        # RHEL 10 by default; "rhel-9" remains a selectable option
        # for work targeting the older major.
        image = { project = "rhel-cloud", family = "rhel-10" },
        # Documentation only (the tf module derives the attached
        # identity from vm_launch, never from this string): with
        # vm_launch=true the attached identity is the per-run
        # vm-launcher, which carries the staging/cache reader grants.
        service_account = "lrd-<run-id>-vl",
        tools = ["opencode"],
        # Advisory today (the access.transport precedent): which
        # build-env catalog profile (environments/build-envs.toml)
        # the dispatch materializes on this VM before the agent
        # runs. Consumed via the dispatch path (AGENT_BUILD_ENV —
        # scripts/agent-dispatch.sh --build-env), like AGENT_REPOS:
        # the materialization is job-driven, and the resolver models
        # but does not yet consume this field. "none" = the seat
        # ships only the bootstrap toolchain (git, podman, opencode).
        build_env = "none",
      },
      # The first test subject: the machine the kernel developer
      # patches and boots. A TEST SUBJECT holds nothing - no service
      # account, no internet path (network-layer egress denied: all
      # protocols, all destinations; PGA access blocked by firewall,
      # not just by lack of NAT) - and is reachable only from the dev
      # VM on the internal network. Its serial console output is readable by
      # the operator via the GCE API (see the target resource in
      # infra/ssh-poc/main.tf).
      "target-1" = {
        machine_type = "n2-standard-2",
        image = { project = "rhel-cloud", family = "rhel-10" },
        # No service account — test subjects hold nothing
        service_account = null,
        # Boot disk larger for kernel builds
        disk_gb = 50,
      },
      appliance = {
        machine_type = "e2-small",
        image = { project = "rhel-cloud", family = "rhel-10" },
        service_account = "lrd-appliance",
        services = [
          {
            name = "l7-proxy",
            kind = "squid",
            port = 3128,
          },
          {
            name = "inference",
            kind = "agentgateway",
            image = "ghcr.io/agentgateway/agentgateway",
            port = 4000,
            upstream = "https://inference.example.com/v1",
            # Held only by the appliance; delivered via the
            # forge-to-Secret-Manager workflow, never in a guest.
            credential = "inference-key",
            models = ["example/*"],
          },
        ],
      },
    },

    capabilities = {
      "inference.example" = {
        models = ["zai-org/glm-5-3"],
        api = "chat-completions",
      },
    },

    access = {
      # The transport value is advisory; the resolver models but does
      # not consume it. The LIVE credential path is chosen by the run
      # owner, not the spec: operators use gcloud's OS Login SSH
      # (this value), CI uses a per-run metadata SSH key injected via
      # tfvars by `lrd run` (LRD_SSH_PUBLIC_KEY) — a deliberate
      # closed-world exclusion, like the run id, because the key is
      # per-invocation caller material.
      transport = "iap-ssh-oslogin",
      administrators = ["user:REPLACE_ME_ADMIN@example.com"],
    },

    # Unset for proving runs: the dispatch teardown (and the reaper)
    # is the lifecycle owner.
    lifecycle = { ttl_hours = null },
}
