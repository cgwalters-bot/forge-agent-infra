# EXAMPLE VALUES: this spec's cloud values (GCP project, region,
# zone, machine types, image family, service accounts,
# administrators) are EXAMPLES — set them for your own cloud and
# organization before resolving a run; REPLACE_ME_* values MUST be
# set by the operator. The current backend supports RHEL images
# (the resolver pins image project to "rhel-cloud"; families name
# public image families in it).
#
# An forge-agent-infra environment spec — the RUNNER-HOST JOB shape.
# The environment `lrd runner-exec prepare` provisions for each
# claimed CI job (`lrd run --detach --untrusted-job`, run id
# job<CI_JOB_ID>), staged out of the lrd bootstrap image by
# `lrd bootstrap runner-host` (one image digest pins the driver, the
# tf module and this spec; see docs/research/runner-control-vm.md).
# Modeled on environments/ssh-poc.ncl; the closed-world schema is the
# same, so this file resolves identically. The high-level choice is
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
      = "runner-job",

    description = "The runner-host job environment: provisioned per claimed CI job from the runner control VM by the `lrd runner-exec` driver (docs/runner-setup.md). The run id is the derived job<id>, so parallel jobs never collide.",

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
      # from caller identity, never picked by the spec). Runner jobs
      # use run id job<CI_JOB_ID>, giving "lrd-job<id>-".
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
        # RHEL 10 by default; "rhel-9" remains a selectable option
        # for work targeting the older major.
        image = { project = "rhel-cloud", family = "rhel-10" },
        # Exactly one attached identity: the staging reader
        # (lrd-<run-id>-sr), whose only grant is read-only on the
        # lrd-staging Artifact Registry repository - used for pulling
        # input containers. No write or broad-read authority; PGA
        # (private_ip_google_access) reaches Google APIs without an
        # internet path.
        service_account = "lrd-job-sr",
        tools = ["opencode"],
      },
      # The test subject: the machine the CI job patches and boots.
      # A TEST SUBJECT holds nothing - no service account, no
      # internet path (network-layer egress denied: all protocols,
      # all destinations; PGA access blocked by firewall, not just by
      # lack of NAT) - and is reachable only from the dev VM on the
      # internal network. Its serial console output is readable by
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
      # not consume it. The LANDED runner path is OS Login, not the
      # metadata key: prepare's curated child env passes no
      # LRD_SSH_PUBLIC_KEY, so dev_ssh_keys is empty and the tf module
      # enables OS Login (enable-oslogin=TRUE when no metadata keys);
      # gcloud maps the control-VM SA to an sa_<uid> user with
      # passwordless sudo (roles/compute.osAdminLogin), observed
      # live. The value names the intended hardened shape — a per-job
      # metadata keypair minted by prepare, dying with the job —
      # which remains future work (the residuals in
      # docs/runner-setup.md).
      transport = "iap-ssh-metadata-key",
      administrators = ["user:REPLACE_ME_ADMIN@example.com"],
    },

    # Unset for the manual PoC; per-job teardown is the driver's
    # cleanup stage (plus the dead-man's switch), not a TTL.
    lifecycle = { ttl_hours = null },
}
