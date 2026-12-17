# Architecture

This is the architecture document for the agentic cloud sandbox: the
design's source of truth for the export. It describes the two-plane
shape, the trust invariants, the egress and safe-outputs machinery,
the runner model, and the multi-cloud direction.

Status, stated honestly: the design is **deployed and proven on its
GCP leg** — dispatch → per-run environment → gated publication has run
end to end repeatedly — while several arrival features described here
(inline human approval, live apply of policy updates, the brokered
cloud verb) are **design, not code**. Treat every "the" as a design
statement; where a mechanism is enforced today the text says so, and
the residuals are named rather than hidden. GCP is the reference
implementation; AWS and KubeVirt are planned (see
[Multi-cloud](#multi-cloud)). Base images and provider selection are
configuration, not code.

## The story

An engineer is fixing a hard problem — say, an embargoed security
flaw in a core package — and wants AI assistance without leakage.
They get a full interactive environment: IDE, shell, root or a
scoped seat, nested virtualization, and the ability to boot real
cloud VMs from images they build. During the work, their agent reads
another repository, finds a real bug, drafts a fix, and files a
proposal. A human reviews it and approves; a merge request opens
from a fork. The same environment, driven by a CI job instead of a
person, runs dispatched agent work with identical security
properties.

The one-sentence promise: **AI assistance with a leakage surface of
exactly one channel — the approved inference endpoint — where every
other byte path is denied, scoped, or checked, and every exterior
write is a checked proposal.**

## Core principles (all prior art; the composition is the contribution)

1. **The security principal is the environment, not any account
   inside it.** The user may be root on the guest VM. That is fine
   because nothing inside the VM is an enforcement point or holds an
   authority that matters.
2. **The sandbox is the cloud project.** The per-run cloud project
   (or account/namespace) is the lifecycle boundary, the billing and
   quota boundary, the IAM boundary, and the policy perimeter.
   Deleting the project tears down the entire world transactionally.
3. **A trusted control tier outside the sandbox.** A small,
   separately administered tier — the *appliance* and the
   host-side driver/publisher — is the only place credentials exist,
   where high-level validation happens, and through which the
   sandbox talks to the world. The guest VMs are untrusted by
   construction.
4. **Writes leave as data, not as actions.** A single JSONL of
   proposals, checked credential-free against caller-owned bounds,
   applied by a trusted host-side publisher (*safe outputs*).
5. **Everything is declarative and compiled.** One environment spec
   compiles into network policy, IAM bindings, proxy rules, and
   safe-output bounds. Untrusted inputs (task text, branches,
   per-user config) can shrink, never widen.

## The two planes

```mermaid
flowchart TB
  ORG["org policy ceiling<br/>(folder-level, human-owned)"]

  subgraph MGMT["trusted plane — driver + publisher, human-administered"]
    CONTROL["control tier<br/>L7 egress proxy / inference gateway /<br/>safe-outputs check / publisher"]
  end

  subgraph ENV["ephemeral guest plane — the sandbox (delete = teardown)"]
    DEV["guest VM (dev seat)<br/>untrusted, agent works here"]
    NESTED["nested virt<br/>(qemu/KVM, optional)"]
    TEST["test subjects<br/>untrusted, identity-less,<br/>serial console via cloud APIs"]
    DEV --- NESTED
    DEV --- TEST
  end

  ORG --> MGMT
  ORG --> ENV
  HUMAN["human driver<br/>(identity-fed proxy / SSO)"] --> DEV
  CI["CI driver<br/>(forge OIDC → workload identity)"] --> DEV
  DEV -->|proxied egress| CONTROL
  TEST -->|no egress at all| CONTROL
  CONTROL -->|"apply forge writes (trusted publisher,<br/>outside the sandbox)"| FORGE["forge<br/>(GitLab / GitHub)"]
```

### The trusted plane: driver and publisher

The trusted plane has two roles, both outside the guest VMs:

- **The driver** — the runner/executor machinery (a custom executor
  on a control VM, or a dispatch job on a protected CI pipeline)
  that provisions the per-run environment, supervises the agent
  session, and tears everything down. It holds the provisioning
  credential, exchanged from the forge's OIDC job token via
  workload identity federation, so no long-lived secret is ever
  forwarded into a run.
- **The publisher** — the host-side job that applies checked
  proposals to the forge. It is the only holder of the forge-write
  credential, it revalidates the checked proposal batch against the
  compiled policy before writing, and nothing in the guest can reach
  it.

The **appliance** is the per-run, trusted service VM inside the
environment: the L7 egress proxy, the DNS authority, and the
inference gateway. It holds the only secret that exists inside the
per-run world (the model credential), fetched from the secret store
under its own identity, never placed in any guest. If the guest VM
is fully compromised — it is root, assume it — the attacker gets:
whatever the environment was allowed to read, through logged,
path-scoped channels, and nothing more.

### The inference tier: a gateway, not a hand-rolled proxy

The egress broker for model traffic is
[agentgateway](https://github.com/agentgateway/agentgateway) (Linux
Foundation, Rust, Apache-2.0), deployed on the appliance: the agent
client speaks an OpenAI-compatible API to it, it forwards to the
approved inference endpoint, holds the upstream credential on the
trusted side, and provides budget/spend controls and rate limits.
The lesson that got us here is worth keeping: a hand-rolled ~300-line
HTTP proxy written as a stopgap was found exploitable (redirect
bypass, chunked-body corruption) within hours of review. Do not own
HTTP parsing code; the stopgap survives only as a test double.

### The runtime identity: constrained by topology first

The identity attached to the guest VMs will be seized by guest root
from the metadata service — that is assumed — so its authority must
be bounded by **topology before permissions**:

- The control tier's credentials live outside the sandbox project;
  the runtime identity has no IAM bindings there at all, so the
  obvious takeover path — guest root uses the seized credential to
  reset, re-disk, or snapshot the control tier through the cloud API
  — fails at authentication.
- The runtime identity is enumerated narrow: create/boot/delete its
  *own* instances, disks, and images; read its own buckets. No IAM
  mutation, no service enablement, no network administration, no
  `actAs` on any identity but itself.
- **The dangerous verbs are denied, not merely ungranted** — an
  org-level deny policy blocks metadata-key writes, identity
  swapping, snapshot creation, and IAM/network administration, so a
  future accidental grant cannot silently reopen the takeover path.
  Negative API tests pin this: the runtime identity attempting every
  control-tier-adjacent operation must fail.

## Trust invariants

The invariants a deployer must uphold — restated as rules, with the
honest residuals:

1. **The guest holds no credential that can write to the exterior
   world.** Every exterior-write credential — forge publication,
   registry writes, cloud-resource creation, secret material — is
   held by the trusted plane. The guest's attached identity is
   read-only at most; test subjects hold no identity at all; the
   model credential never enters a guest (the guest gets an
   unauthenticated LAN path to the appliance's gateway). This was
   verified as a running-system audit, not just asserted — re-verify
   it whenever the provisioning modules change.
2. **Safe outputs are data, not actions.** The agent never writes to
   the forge. It emits a JSONL of proposals; a credential-free gate
   checks them against caller-owned bounds; the trusted publisher
   applies what passed. Worst case is "a proposal nobody applies."
3. **Egress is scoped, reads are logged.** Reads leave the sandbox
   only as scoped requests through the appliance. Worst case is
   "the reads and inference the environment already had."
4. **Untrusted inputs can shrink, never widen.** Task text, claimed
   checkout content, per-user config (see [the environment
   spec](#the-environment-spec)) are data. A hostile branch of a
   trusted project is the baseline attacker; labels route jobs, they
   never vouch for them, and job variables never merge into the
   trusted driver's environment.
5. **Failure is closed.** Deleting trust anchors, ignoring proxy
   variables, or malformed inspection must yield *no* connectivity,
   never direct connectivity.

Residuals, stated honestly: a scoped read credential forwarded into
the guest by operator choice (e.g. a registry pull credential) is a
declared exception class — shape-checked, pull-only, rotation-bound —
but guest root can read the value; and the inference payload still
goes to the model provider — *which* endpoint and under which terms
is an organizational decision this system records, not one it makes.

## Egress: default-deny, one proxy

All untrusted seats reach the exterior only through the appliance's
L7 proxy; everything else is dark or fail-closed
([ADR-0003](ADRs/0003-strict-egress-via-the-appliance.md) is the
checkable contract). Egress classes:

| Class | Examples | Mechanism |
|---|---|---|
| Model/inference | the approved inference endpoint | Allowlisted **and** credential-bound — hostname allowlisting alone is not safe (an allowed model domain plus an attacker-supplied key is an exfiltration path to the attacker's account) |
| Forge reads | the forge (GitLab / GitHub) | Path-scoped proxy reads; credential injection is a control-tier function, never a guest-held token |
| Build dependencies | package registries and mirrors | GET/HEAD to allowlisted hosts |
| Cloud control | in-project cloud APIs | Private access + project-scoped identity — not via the L7 proxy, same philosophy |

Design notes:

- **NAT is not enforcement.** Guest-to-proxy-only firewall rules
  (hierarchical, not editable by project identities) plus a proxy
  tier with its own reachability.
- **The metadata/DNS resolver is a bytes-out channel no L7 policy
  covers.** The environment therefore does not resolve external
  names at all: the appliance is the sole resolution authority —
  clients hand hostnames to the proxy, which resolves on the trusted
  side; in-guest resolvers answer only internal names. This
  eliminates the DNS exfil channel outright rather than filtering it
  (no resolver allowlist to get right, no record types to enumerate)
  and kills the DNS-rebinding class. Agents have demonstrably
  exfiltrated through DNS when it was left open; the acceptance
  criterion is denial of any external resolution, not detection.
- **L7 means interception.** Per-environment or short-lived
  interception CA issued by the trusted tier; only public trust
  material ever in the guest; QUIC/UDP-443 blocked; certificate-pinned
  clients are explicit passthrough exceptions or refused. This is the
  design's direction; the reference deployment enforces
  hostname-level policy without TLS interception today (the honest
  residual is recorded in ADR-0003).
- **Test subjects get less than the dev VM**: default-deny with no
  proxy, no DNS, no identity, no inference. The guest under test is
  presumed broken or hostile; nothing about containment depends on
  it behaving.

## Ingress: delegate to the cloud identity

No public IPs on anything the sandbox owns; the cloud provider's
identity-fed front door is the only public surface.

- **Interactive access** rides the provider's identity-aware proxy
  (IAP on GCP), IAM-authorized and audited, federated from your SSO.
- **CI as driver** uses the same seat a human sits in: the forge
  job's OIDC token is exchanged for short-lived, claim-scoped cloud
  credentials via workload identity federation, with the admission
  pinned to the protected default branch of the dispatching
  repository. No long-lived secret is ever forwarded into a run.
- **Test-VM debugging** happens through the cloud's serial-console
  and console-screenshot APIs — reachable with **no network path
  into the guest at all**. This is the OS-dev windfall: early-boot
  debugging becomes a browser tab.
- The identity proxy is an entrance, not a filter: interactive
  sessions are bidirectional and can carry bytes out via terminal
  output; attach/detach audit records feed the run ledger, and
  whether a logged-in human is an authorized export recipient is an
  explicit policy (an embargo profile can require export review).

Three identities, never co-located: **provisioner** (workload-federation
driver; broad in the sandbox project, nothing outside), **runtime**
(in-project, narrow, read-mostly), **publisher** (outside the sandbox,
holds the forge write token). The full inbound contract is
[ADR-0002](ADRs/0002-strict-inbound-allowlisting.md).

## The runner model

The runner tier is a set of **classes**, each with its own
isolation, capacity, and trust envelope. Two rules are
class-invariant: every class routes by explicit tag (no
catch-all/untagged execution), and no class ever hands an untrusted
job a credential it could not otherwise hold.

- **Per-job VM class** (the reference class, and the only one the
  agentic lane ever uses): each job gets a freshly provisioned
  guest VM, runs there, and is destroyed at cleanup; nested KVM is
  available. Untrusted code never shares a kernel with anything
  trusted, and no credential ever enters the guest. Throughput is
  deliberately low; that is a capacity choice, not an accident.
- **Container class** (possible, cheaper): a conventional container
  executor for hermetic, high-churn, non-secret workloads (lint,
  docs builds, schema validation). Honest residuals: shared-kernel
  isolation, docker-socket-is-root-equivalent footguns, and
  cross-job contamination on a shared host — acceptable for CI and
  cache-warm builds, categorically **not** for the agentic lane.

The driver on the trusted control VM runs the provision → supervise
→ teardown loop; its implementation comes from operator-controlled
installs, never from claimed checkout content. A reconciliation
backstop (a scheduled sweep that deletes the run's cloud resources
if teardown never ran) bounds orphaned environments.

## Safe outputs

**Egress** is how the sandbox touches the world to read or use it;
**safe outputs** is how it changes the world. Everything that leaves
the sandbox is one or the other, and the guest holds no credential
in either direction.

The agent session writes one JSON object per non-empty line to a
proposal file (`safe-outputs.jsonl`). The proposal types:

- `add_comment` — a comment on the target: findings, summaries,
  proposed diffs (as patches in the body or as a merge-request
  proposal).
- `create_pull_request` — a merge-request/pull-request proposal:
  title, body, and the working-tree changes; the trusted side
  derives the branch from the run ID, stages a clean patch, and
  opens a **draft** merge request from a bot fork. The agent cannot
  select the destination repository.
- `noop` — an explicit "nothing to propose", with a message.
- `missing_tool` / `missing_data` — part of the task could not be
  done because a tool or information is absent; a short reason.

Reference ceilings (enforced at generation and by the engine): each
line at most 64 KiB; at most 1,000 lines; bodies at most 65,000
characters; reasons at most 256; titles at most 128; at most 10
proposals per batch, 5 of any one comment type, one patch-carrying
proposal; translated batch at most 1 MiB; patches at most 1 MiB and
50 files, with boundary paths (CI config, trust code, infrastructure)
refused outright. Over-limit batches are refused whole, never
truncated.

The pipeline: the session's JSONL is validated in the guest
(`validate-outputs`), translated to the engine's format, checked
credential-free against the compiled bounds (the **gate**), and only
then applied by the trusted **publisher**, which revalidates the
checked report against policy before it writes. The engine is
release-pinned and digest-verified. The environment spec's
`outputs.targets` narrows per run: which repositories may receive
output, and how much — the effective limit is the minimum of the
bounds and the spec's, and a spec can never widen past the bounds.

Human approval tiers: **auto-apply** (what the bounds already
allow), **approve-to-apply** (a human reviews the rendered proposal
and approves with their own federated identity — an approval is an
action signed by the human, never a chat message the agent could
forge; approve-to-apply is design, not yet built), **draft-only**
(everything outside the allowlists: exported as a patch the human
applies themselves).

## The environment spec

One declarative spec (written in
[Nickel](https://nickel-lang.org/)) describes the environment:
topology, machine types, images, egress mode and additions, the
seat, output targets, lifecycle. The resolver compiles it (in
trusted context, in-process) into the infrastructure configuration,
the proxy/DNS policy, and the safe-output bounds.

- **The spec is the capability authority.** An input that can edit a
  task but not the spec cannot widen the run's shape. The compiled
  egress floor is maintainer-reviewed; spec additions are strictly
  additive and validated against the floor (overlaps are refused).
- **Untrusted config can shrink, never widen.** Per-user
  configuration (a personal "homegit" repo of prompts, skills, tool
  preferences) is an input, never an authority: it can narrow the
  allowlist and tune prompts, never widen egress, grant forge
  writes, or add safe-output types. The compiler refuses; it never
  silently ignores.
- **Pinned, not floating**: user config is referenced by URL +
  commit SHA, resolved in trusted context before provisioning; no
  secrets in it, ever.
- **Embargo profile**: the strictest setting of the same spec —
  egress reduced to the package mirror (GET) + scoped forge reads +
  the inference endpoint + cloud control; artifacts stay in-project
  and die with the project; cross-repo proposals held until embargo
  lift. A design target, not a deployed toggle.

The spec's long-term direction is capabilities rather than hostnames
(`bugtracker.read`, `build-toolchain.attach` as declarative units
compiled into proxy routes, credential injection, and client config,
sourced from vendor-documented network requirements). Hostname
allowlists remain the fallback syntax.

## Confidentiality placement

A dispatched run cannot be more confidential than its own transcript:
the session log streams to the dispatching project's job trace, so
the dispatch home is part of the confidentiality boundary, not just
plumbing. Three standing rules:

- **Placement is measured, per run, and recorded**: the target
  home's effective readership, the dispatch home's, and the
  relationship between them. Similar numbers do not establish
  equivalent readers — that is a judgment, not arithmetic.
- **Classified text never lands in the repo.** Briefings carry
  public-data scoping; context that must ride a run is concatenated
  at dispatch time on the trusted side; the repo carries only the
  shape. (Task channels can rewrite variable-borne text — digest-bound
  task objects fetched by the trusted side are the structural fix.)
- **The owner's ruling is the only deviation mechanism**, recorded
  per run, never a precedent.

## Multi-cloud

The sandbox is designed to become *a set of per-cloud (or
per-platform) scopes*: a GCP project, an AWS account, a KubeVirt
namespace (in-cluster VMs — the cheapest possible "cloud", and the
shape that exercises whether the design generalizes *away* from a
single public cloud rather than merely *across* them).

**Status, honestly**: GCP is the reference implementation and the
only proven backend. AWS and KubeVirt are planned; nothing on them
is built or proven, and this document does not pretend otherwise.

What is already vendor-neutral (no backend work needed): the spec
model and resolver, the dispatch pipeline and trigger bridge, the
safe-outputs channel and gate, git staging from input containers,
and the session-attach protocol. What is vendor-shaped and must grow
a backend seam: the lifecycle engine (cloud APIs, state, instance
and disk verbs), the registry (e.g. Artifact Registry → ECR →
in-cluster registry), the network (VPC + firewall rules → security
groups → namespaces/NetworkPolicies), identity (workload identity
federation → the provider's equivalent), DNS (the appliance's
resolver), and image sources.

The generalization test to hold the design to: a spec compiled for
another backend must traverse the *same* resolve → run → readiness →
agent → destroy pipeline with only the backend resource plugin
differing — no fork of the dispatch, no fork of the trust model, no
fork of the output-targets contract. If the answer to "which parts
know they're on which cloud?" is "all of them", the design fails; if
it is "the resource plugin", it passes. Explicit non-goals for that
work: Azure for now, multi-cloud within one run, and a generalized
identity broker beyond the narrow driver.

## Corrected claims (kept so they are not rediscovered)

- Cloud NAT does not enforce anything; topology does.
- Provider firewalls (including hierarchical ones) do not block the
  metadata server. No secrets in metadata; minimal or no attached
  identity.
- An allowlisted hostname is not a safe capability; bind the
  credential and the tenant.
- Identity labels are not human/agent separation on one
  root-compromisable box; the environment is the principal.
- Service perimeters are not universal exfiltration prevention;
  audit allowed services for server-side-fetch and confused-deputy
  shapes.
- The identity-aware proxy is an entrance, not a shell or an output
  guard.
- Nested-virtualization support matrices go stale; maintain a tested
  cloud/region/shape/kernel matrix.

## Acceptance tests (the definition of "enforced")

1. Guest root and nested guests cannot reach arbitrary
   public/private IPs, IPv6, alternate ports, UDP, DoH/DoT, or
   external names at all — the L7 proxy is the sole resolution
   authority; success is denial.
2. Ignoring proxy variables, deleting trust anchors, bad/pinned
   certs, and CONNECT/SNI/Host mismatch all fail closed (no direct
   fallback).
3. An allowed model domain with an attacker-owned credential or
   upload endpoint is rejected (credential-aware inference binding).
4. Redirects, encoded paths, HTTP/2 coalescing, WebSockets, gRPC,
   and CONNECT variants cannot expand the approved capability.
5. An untrusted branch or per-user-config revision cannot expand
   policy, alter the applied policy digest, retrieve
   publisher/provisioner credentials, or impersonate the human.
6. Logs, artifacts, caches, and connection surfaces have explicit
   recipient/retention controls; reprovisioning does not silently
   preserve compromised executable state.
7. Policy revocation terminates existing long-lived proxy sessions,
   not only new connections.
8. The selected VM/region/kernel boots and accelerates
   representative nested workloads under the restrictive policy,
   with measured startup and I/O cost.
9. A cross-repo proposal under an embargo profile is held or
   flagged; approval events carry an authenticated human identity
   bound to the proposal digest; service-origin tools cannot bypass
   the publication path.

---

*This document was drafted with LLM assistance.*
