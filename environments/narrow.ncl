# EXAMPLE VALUES: this spec's cloud values (GCP project, region,
# zone, machine types, image family, service accounts,
# administrators) are EXAMPLES — set them for your own cloud and
# organization before resolving a run; REPLACE_ME_* values MUST be
# set by the operator. The current backend supports RHEL images
# (the resolver pins image project to "rhel-cloud"; families name
# public image families in it).
#
# An forge-agent-infra environment spec. The high-level choice is
# egress.mode; everything else is details of one of four uniform
# topologies. The schema/value split into a named contract comes with
# the resolver; today the fields carry their own annotations.
{
    schema_version
      | Number
      | doc "Config schema version; bump on breaking changes."
      = 0,

    name
      | String
      | doc "Environment name; also the resource-name component."
      = "narrow",

    description
      | String
      | doc "Issue #19's narrow dispatch bridge shape: a scratch-only
        workspace, appliance-inference only, and a one-comment output
        narrowing — the narrow run's single note lands on the tracker
        issue it names and nowhere else. Deliberately NOT the
        tracker-launch shape: that one attaches the staging-reader SA
        (lrd-trk-launch-sr), whose grant covers the shared staging
        registry — private images of this repo's tree and every
        staged input repo. The narrow dispatch has no repos staged at
        all; its dev VM (via dev_no_sa) attaches only the per-run
        pull-only identity scoped to lrd-bootstrap — the toolchain-
        only repository, no private content (ADR-0006)."
      = "The narrow bridge shape (scratch-only, lrd-bootstrap-pull-only identity, one-comment output).",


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
      # from caller identity, never picked by the spec). A launched
      # run derives its id as <prefix>-<issue-iid> (the poller's
      # contract), giving "lrd-trk-<iid>-" resources.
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
        # When true, the dev VM's single attached SA becomes the
        # per-run vm-launcher (lrd-<run-id>-vl), which ALSO carries
        # the staging/cache reader grants - GCP allows exactly one
        # attached SA per instance, so the launcher must hold the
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
        # condition at instance CREATE time is unverified. Default
        # false: the dev VM keeps the plain staging-reader identity
        # (read-only, no compute verbs, no spend authority).
        vm_launch = false,
        # The SEAT user (work item #16, slice 1): the unprivileged
        # account the dispatched agent session runs as. The
        # bootstrap creates it with kvm-group nested-virt access and
        # rootless-podman subuid/subgid ranges; the CI session drops
        # to it (runuser -l) and everything downstream — opencode,
        # the staged trees at ~/src, the build — runs as this user.
        # CONSUMED (the vm_launch pattern): spec → tfvars → instance
        # metadata → the bootstrap's useradd. "root" is refused by
        # the resolver: the seat being unprivileged is the point,
        # and the operator's root SSH path (LRD_SSH_USER) is
        # per-invocation caller material, never a spec field.
        agent_user = "agent",
        # The sudo opt-in (work item #16): passwordless sudo for the
        # seat user, the spec-declared exception the trust model
        # records (docs/architecture.md's seat row). CONSUMED like
        # agent_user; default false means no sudoers drop-in exists
        # at all — the seat has no in-VM privilege path. The
        # privileged flows that need root (bootc install
        # --privileged, bcvk to-disk onto the boot disk) are what
        # this opt or the root-VM slice are for.
        agent_sudo = false,
        # Issue #19's narrow bridge: the dev VM attaches only the
        # per-run narrow pull identity (tf: google_service_account
        # lrd_narrow_pull, bound to lrd-bootstrap alone) — the
        # toolchain-only registry. It cannot read lrd-staging (the
        # repository tree, other dispatches' staged input repos) or
        # lrd-cache: no identity with those grants is attached. The
        # seat reaches its appliance over the LAN for inference
        # and nothing else.
        no_staging_reader = true,
        # RHEL 10 by default; "rhel-9" remains a selectable option
        # for work targeting the older major.
        image = { project = "rhel-cloud", family = "rhel-10" },
        # ADVISORY — the tf module decides the attached identity,
        # keyed off vm_launch / no_staging_reader above (the dev
        # VM's identity is not consumable from this file today;
        # see docs/architecture.md). Kept here as the record of
        # intent for the narrow shape.
        service_account = null,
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

    # NOTE: ttl_hours is a recognized-but-unenforced field today
    # (no reaper reads it; orphaned narrow runs are bounded only by
    # the reconcile enable sequence, issue #31). Kept null on purpose;
    # a number here would be decoration, not a bound. See
    # docs/dispatch-reference.md ("Known residuals").
    lifecycle = { ttl_hours = null },
    outputs = {
        targets = [
            {
                forge = "gitlab",
                repo = "REPLACE_ME_GROUP/users/example-user/tracker",
            },
        ],
    },
}
