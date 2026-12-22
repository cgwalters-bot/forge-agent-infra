# Usage

How to deploy and use forge-agent-infra as a consumer: install
the `lrd` CLI, write an environment spec, dispatch a run, and read its
outputs — plus the trust boundary a deployer must uphold.

Status, honestly: **GCP is the reference implementation** — every
command below works against GCP today, provisioned through the
OpenTofu module in `infra/`. AWS and KubeVirt are planned, not built
(see [architecture](architecture.md#multi-cloud)); base images and
provider selection are configuration, not code. The reference dispatch
path was a forge CI pipeline; wiring the dispatch trigger to your own
forge (GitLab or GitHub) is a deployer task, and the shapes it must
have are described under
[Dispatch a run](#dispatch-a-run).

## Install `lrd`

Two images and one binary ship on version tags (CI builds the same
artifacts, without publishing, on every PR):

**The runtime image** — `lrd` plus the tf module and the
runner-host spec, the same image the VM bootstrap installs on guests:

```console
$ podman pull ghcr.io/cgwalters-forge/forge-agent-infra:latest
$ podman run --rm ghcr.io/cgwalters-forge/forge-agent-infra:latest version
```

**The toolbox image** — the runtime image plus gcloud and tofu; the
workstation orchestration path (`lrd run`, `attach`, `outputs`).
Credentials are mounted, never baked:

```console
$ podman run --rm -v "$PWD:/work" -v "$HOME/.config/gcloud:/work/.gcloud:rw" \
    ghcr.io/cgwalters-forge/forge-agent-infra-toolbox:latest run environments/my-env.ncl --run-id my-run
```

Pin the image **digest** from the latest GitHub Release for real
workloads, not `:latest`. For a host with no container runtime, the
release also publishes a static musl binary:

```console
$ curl -fsSLO https://github.com/cgwalters-forge/forge-agent-infra/releases/latest/download/lrd-x86_64-unknown-linux-musl
$ curl -fsSLO https://github.com/cgwalters-forge/forge-agent-infra/releases/latest/download/lrd-x86_64-unknown-linux-musl.sha256
$ sha256sum -c lrd-x86_64-unknown-linux-musl.sha256
$ chmod +x lrd-x86_64-unknown-linux-musl && sudo mv lrd-x86_64-unknown-linux-musl /usr/local/bin/lrd
$ lrd version
```

Building from source at the revision you deploy is the alternative —
`cargo build --release` (binary at `target/release/lrd`), ~20 minutes
cold.

## Prerequisites

- **A cloud project** (GCP today) with the compute, network, DNS,
  registry, and secret APIs enabled, under an org/folder policy
  ceiling you control. The sandbox is the project: deleting it tears
  down the whole run world.
- **An approved inference endpoint** and its credential, stored in
  the secret store where the appliance's identity can read it. The
  guest never receives this credential; the appliance's gateway holds
  it.
- **A forge token for the publisher** — a scoped token that can post
  the outputs you want (comments, merge requests) to the target
  repository. It is held only by the host-side publisher, never in
  the guest.
- **OpenTofu** (or Terraform) — `lrd` drives the module in
  `infra/ssh-poc/` to provision each run.
- **An agent harness** for the seat. The reference deployment installs
  [OpenCode](https://opencode.ai/); anything speaking the same
  session protocol can be staged the same way.

## Write an environment spec

Environments are described in
[Nickel](https://nickel-lang.org/) specs under `environments/`. The
spec is the capability authority: it sets the topology, the egress
mode, the seat, and the output targets. A minimal, generic example:

```nickel
{
  schema_version = 0,
  name = "my-run",

  egress = {
    # 'get-proxy is the default posture: destination-allowlisted
    # GET/HEAD/CONNECT through the appliance L7 proxy.
    # 'mirrored = zero internet egress (air-gap emulation);
    # 'open = full internet, still through the appliance;
    # 'unrestricted = direct egress, no proxy (baselines only).
    mode = 'get-proxy,
    # ADDITIONS to the maintainer-reviewed floor, each an exact
    # hostname with a stated why; validated against the floor as one
    # merged set (overlaps are refused).
    allowlist = [],
  },

  gcp = {
    # Set these per provider/deployment.
    project = "your-project",
    region = "your-region",
    zone = "your-zone",
  },

  instances = {
    dev = {
      machine_type = "n2-standard-2",
      nested_virt = true,
      # Set the boot image per provider/deployment, e.g. the stock
      # image family your deployment standardizes on.
      image = { project = "your-image-project", family = "your-base" },
      # The unprivileged seat the agent session runs as; "root" is
      # refused by the resolver.
      agent_user = "agent",
      # Optional, fenced capability: let the guest boot its own
      # throwaway test VMs (a narrowly-scoped launcher identity).
      vm_launch = false,
    },
    "target-1" = {
      # A test subject: no service account, no egress, reachable
      # only from the dev VM.
      machine_type = "n2-standard-2",
      image = { project = "your-image-project", family = "your-base" },
      service_account = null,
    },
    appliance = {
      machine_type = "e2-small",
      image = { project = "your-image-project", family = "your-base" },
      service_account = "lrd-appliance",
      services = [
        { name = "l7-proxy", kind = "squid", port = 3128 },
        {
          name = "inference",
          kind = "agentgateway",
          image = "ghcr.io/agentgateway/agentgateway",
          port = 4000,
          # Set to your approved inference endpoint; the credential
          # is held by the appliance, never delivered to a guest.
          upstream = "https://your-inference-endpoint/v1",
          credential = "your-inference-key",
        },
      ],
    },
  },

  # Which repositories may receive this run's output, and how much.
  # Set to your target repository.
  outputs.targets = [
    { forge = "gitlab", repo = "your-group/your-repo" },
  ],

  lifecycle = { ttl_hours = 24 },
}
```

Compile and inspect a spec before dispatching:

```console
$ lrd resolve my-env.ncl --run-id my-run     # Nickel → plan variables
$ lrd policy-limits my-env.ncl --run-id my-run --target-repo your-group/your-repo
```

`resolve` validates the spec against its contracts (the resolver
refuses what the bounds refuse); `policy-limits` prints the exact
safe-outputs policy the spec's `outputs.targets` compiles to. Run IDs
are lowercase DNS-label-shaped, 1–16 characters, and prefix every
cloud resource the run creates (`lrd-<run-id>-…`).

## Dispatch a run

Two entry points, one trust shape:

- **Operator path (local)**: `lrd run` is the single command from
  zero to an SSH seat — resolve the spec, apply the infrastructure,
  wait for readiness (bootstrap marker plus a real inference
  round-trip), and connect:

  ```console
  $ lrd run environments/my-env.ncl --run-id my-run
  $ lrd run environments/my-env.ncl --run-id my-run --detach   # no cleanup child
  ```

  By default the environment is lifecycle-bound to the `lrd run`
  process: a cleanup child tears it down when the process dies for
  any reason. `--detach` opts out and prints connection info at
  readiness instead of connecting.

- **CI-driver path (dispatch)**: a forge CI job — the same seat a
  human sits in — exchanges its OIDC job token for short-lived cloud
  credentials via workload identity federation and drives the same
  pipeline: provision → agent session → teardown → gated publish.
  The federation admission must be pinned to the protected default
  branch of the dispatching repository, and job variables must never
  merge into the trusted driver's environment (the `--untrusted-job`
  flag asserts the full inversion: every reserved variable is
  refused, spec paths must be absolute, and the infrastructure
  module must come from a trusted install — a claimed checkout
  supplying its own executor code is the privilege-escalation path).

Give the agent a task as a file (task text is data, never
authority), and let it work in the staged checkout on the guest.

## Supervise and read outputs

```console
$ lrd list                      # local runs and their state (read-only)
$ lrd status my-run             # lock, scratch, VM, last-apply state
$ lrd attach my-run             # interactive SSH seat on the guest
$ lrd outputs my-run            # fetch + validate the safe-outputs JSONL
```

The agent never writes to your forge. It emits proposals — one JSON
object per line in `safe-outputs.jsonl` (`add_comment`,
`create_pull_request`, `noop`, `missing_tool`, `missing_data`; see
[architecture](architecture.md#safe-outputs) for the schema and the
ceilings). The host-side pipeline is:

1. `lrd validate-outputs` checks the JSONL in the guest, before
   cleanup, against the proposal vocabulary and quotas.
2. `lrd translate-outputs` converts it to the engine's input format.
3. The gate (credential-free, bounds-checked) refuses malformed or
   over-limit batches whole.
4. The trusted publisher — the only job holding the forge-write
   token — revalidates the checked report against policy and applies
   it: comments land on the target, a merge request opens as a
   **draft** from the bot fork for human review.

## Tear down

```console
$ lrd destroy my-run    # tofu destroy + lock release
$ lrd reap my-run       # sweep the run's agent-created instances/disks (dry-run default)
```

A scheduled `reconcile` pass is the lifecycle backstop: it sweeps the
project for dead-run resources and finishes their releases, so a
canceled or crashed run cannot leak compute forever. Everything the
run created carries the `lrd-<run-id>-` prefix, which is what the
sweep matches.

## The trust boundary a deployer must uphold

The machinery enforces most of the boundary, but the parts below are
**yours** — a violation here breaks the model from the trusted side,
where no gate can catch it:

1. **Never put credentials in the guest.** No forge-write tokens, no
   cloud credentials, no secrets in task text, spec files, or
   per-user config. Anything you forward into the guest is assumed
   readable by a compromised guest root. The only deliberate
   exceptions are the fenced ones (the read-only pull identities, the
   opt-in registry pull credential) — and each is a declared
   residual, not a closed issue.
2. **The host-side publish gate is the point.** Do not give the agent
   session a forge-write token "to make publishing easier" — that
   converts proposals back into actions and discards the one
   property the whole design exists for. The publisher is the only
   forge-write job, its token is scoped to exactly the outputs you
   allow, and it never rides an environment the agent can reach.
3. **Scope the publisher token** to its job (environment-scoped CI
   variable), never a wildcard scope visible to other jobs; rotate
   it; and never echo it (`set -x`, `env`) in any job that carries
   it.
4. **Pin the trust anchors**: the engine is release-pinned and
   digest-verified; the infrastructure module comes from a trusted
   install, never from a claimed checkout; the federation pool
   exchanges only for your protected default branch.
5. **Keep the audit current**: re-verify the credential invariant
   (guests hold no exterior-write credential) whenever you change
   the provisioning modules, the dispatch forwarding surface, or the
   guest forwarding flags. The acceptance tests in
   [architecture](architecture.md#acceptance-tests-the-definition-of-enforced)
   are the definition of "enforced" — run them against your
   deployment, especially the negative controls (denial is success).

---

*This document was drafted with LLM assistance.*
