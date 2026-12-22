# Architecture

This is the design of forge-agent-infra: the
source of truth for the export. It describes the two-plane shape,
the trust invariants, the egress and safe-outputs machinery, the
runner model, and the multi-cloud direction.

Status, stated honestly: the design is **deployed and proven on its
reference GCP implementation** — dispatch → per-run environment →
gated publication has run end to end repeatedly — while several
features described here (inline human approval, live apply of policy
updates, the brokered cloud verb) are **design, not code**. Treat
every "the" as a design statement; where a mechanism is enforced
today the text says so. GCP is the reference implementation; AWS and
KubeVirt are planned (see [Multi-cloud](#multi-cloud)).

## The story

An engineer fixing a hard problem — say an embargoed security flaw in a
core package — wants AI assistance without leakage. They get a full
interactive environment: IDE, shell, root, nested virtualization, and the
ability to boot real cloud VMs from images they build. During the work,
their agent reads another repository, finds a real bug, drafts a fix, and
files a proposal. A draft merge request opens from a fork for a human to
review and merge. The same environment, driven by a CI job instead of a person,
runs dispatched agent work with identical security properties.

The one-sentence promise: **AI assistance with a leakage surface of
exactly one channel — the approved inference endpoint — every other byte
path denied, scoped, or checked, and every exterior write a checked
proposal.**

Two more top-level goals:

- **Aim for streamlined access to enterprise content, container base
  images by default.** Many enterprises run air-gapped for good reasons;
  in this environment the official base-image registries and distro
  repos should be reachable with no registration ceremony and no
  subscription credentials in any untrusted VM — and the environment
  can *emulate* customer air-gap as a first-class profile.
- **Aim for agentic development of your own products.** Most
  things should be doable inside the sandbox. The hard confidential
  case stays the anchor scenario and is proven on its reference leg (a
  recorded run built a patched RPM rootless and booted it as the machine
  from its own image). Widening scope widens the
  workload, not the leakage surface.

## Core principles

All prior art; the composition is the contribution.

1. **The security principal is the environment, not any account inside it.**
   The user is root on the dev VM. That is fine because nothing inside the VM
   is an enforcement point or holds an authority that matters.
2. **The sandbox is the cloud project.** GCP project = lifecycle boundary +
   billing/quota boundary + IAM boundary + VPC-SC perimeter. Deleting the
   project tears down the entire world transactionally.
3. **A trusted control tier outside the sandbox** — a "proxy VM", exactly the
   gh-aw / agentic-job / Anthropic pattern: the only place credentials exist,
   where high-level validation happens, and through which the sandbox talks to
   the world. The dev VM and test VMs are untrusted by construction.
4. **Writes leave as data, not as actions.** A single JSONL of proposals,
   checked credential-free against caller-owned bounds, applied by a trusted
   host-side publisher (safe-outputs). Deployer-owned CI/CD tokens are the
   dispatch-side credentials; they never reach the guest or any agent-visible
   environment.
5. **Everything is declarative and compiled.** One environment spec, compiled
   into network policy, IAM bindings, proxy rules, and safe-output bounds.
   Untrusted inputs (MR branches, homegit) can shrink, never widen.

## Architecture

_Target shape_ (the separate-project/in-project split, the org-level deny,
the runtime-SA enumeration) — the deployed system shares one GCP project for the per-run environment and targets with a public SA shape; see
below for what is deployed today.

```mermaid
flowchart TB
  ORG["org policy ceiling<br/>(folder-level, human-owned)"]

  subgraph MGMT["management project - trusted, human-administered (target)"]
    CONTROL["control plane<br/>L7 egress proxy · credential-injecting<br/>forge proxy · inference binding<br/>safe-outputs publisher —<br/>reused: agentic-job engine<br/>approval collector"]
  end

  subgraph ENV["environment project - the sandbox (delete = teardown)"]
    DEV["dev VM<br/>untrusted, root, agent<br/>(no forge credentials)"]
    NESTED["nested virt<br/>(qemu/KVM, optional)"]
    TEST["test VMs<br/>untrusted subjects,<br/>developer-uploaded images,<br/>serial console via cloud APIs"]
    VPCSC["VPC-SC perimeter around<br/>the project's Google APIs<br/>(ADR-0006)"]
    DEV --- NESTED
    DEV --- TEST
  end

  ORG --> MGMT
  ORG --> ENV
  HUMAN["human driver<br/>(IAP / federated SSO)"] -->|IAP| DEV
  CI["CI driver<br/>(OIDC / WIF)"] -->|WIF| DEV
  DEV -->|proxied egress| CONTROL
  TEST -->|proxied egress| CONTROL
  DEV -->|"safe-outputs.jsonl<br/>(proposals as data,<br/>never actions)"| CONTROL
  CONTROL -->|"reused: agentic-job apply<br/>(comment · draft MR from a bot fork)"| FORGE["forge<br/>(GitLab / GitHub)"]
```

### The publish leg today — what is reused, what is ours

The deployed system routes every forge write through the **reused,
sha256-pinned** [agentic-job](https://github.com/cgwalters-forge/agentic-job)
engine — we do not reimplement "post a PR/MR" (or a comment, or a
note). `lrd` owns only the collection/teardown plumbing and one thin
adapter; the gate and the apply are the engine's code.

```mermaid
flowchart TB
  subgraph GUEST["guest (dev VM) — untrusted, no forge credentials"]
    AGENT["agent (seat) — writes<br/>/outputs/safe-outputs.jsonl<br/>add_comment · create_pull_request<br/>noop · missing_tool · missing_data"]
  end

  subgraph HOST["CI job / lrd runner host — ours"]
    direction TB
    CLEAN["lrd runner-exec cleanup (ours)<br/>orchestration only — no policy"]
    OUT["'lrd outputs' (ours)<br/>collect over iap-ssh · 1 MiB · 30 s"]
    TR["'lrd translate-outputs' (ours)<br/>gh-aw JSONL → engine hand-back"]
    POL["agentic-job policy --kind analysis<br/>bounds.toml → policy (REUSED)"]
    COL["agentic-job collect (REUSED)"]
    CHK["agentic-job check<br/>offline gate · credential-free (REUSED)"]
    APP["agentic-job apply<br/>the ONLY forge write (REUSED)<br/>SAFE_OUTPUTS_TOKEN — environment-scoped"]
    CLEAN --> OUT --> TR --> POL --> COL --> CHK --> APP
  end

  subgraph FORGE["forge — GitLab / GitHub"]
    RES["attestation comment on the<br/>target issue / MR today<br/>(draft MR from a bot fork = the<br/>create_pull_request leg, when wired)"]
  end

  AGENT -->|"JSONL over iap-ssh<br/>(data, never actions)"| OUT
  APP --> RES
```

| Leg | Ours or reused | Role |
|---|---|---|
| `lrd runner-exec` (prepare / run / cleanup) | ours | provision, supervise, teardown the per-run environment |
| `lrd outputs` | ours | collection off the guest: 1 MiB cap, 30 s deadline, `SIGPIPE`-bounded |
| `lrd translate-outputs` | ours | thin adapter: gh-aw JSONL → the engine's hand-back format |
| `agentic-job` `policy` / `collect` / `check` / `apply` | **reused** | policy compile from bounds, assembly, offline gate (signature + limits enforced), the only forge write |
| Proposal vocabulary, provenance footer, receipts, mention filtering | **reused** | engine-owned; applies host-side under the environment-scoped token |
| `lrd destroy`, per-run lifecycle, bounds (bounds.toml) ownership | ours | environment lifecycle; the policy ceiling is caller-owned |

Two honest notes. First, the **runner lane in the reference deployment
is comment-only** (`--kind analysis` in `crates/lrd/src/runner_publish.rs`):
the publish applies `add_comment`/`noop`/`missing_*` only. The
`create_pull_request` leg — a draft merge request opened from a bot
fork — is designed and bounded (`create_pull_request = { max = 1 }`)
but not connected in the reference deployment. Second, the **target
shape** above (management-project publisher holding the forge token)
differs from the **deployed** shape (host-side publish step inside the
CI job's cleanup, under `SAFE_OUTPUTS_TOKEN`): the deployed lane
already exercises the same reused engine steps, so the target is a
topology change, not a reimplementation.

### The control VM

_Deployed control tier_: today the per-run appliance (Squid + dnsmasq +
agentgateway) serves the role; it is not a separate project, it
shares one GCP project, and it holds only the inference binding — the
management-project split, the mint/per-trigger credentials, and the
cross-project publisher tier are targets.

Modeled on gh-aw's proxy VM and Anthropic's containment design: a small,
separately administered tier in its own **management project**, usable by
the untrusted environment, never a part of it. It holds the only
credentials in the sandbox — a read-only forge token (injected
per-request after repo/branch checks, never present in the dev VM) and
the inference binding — and enforces the L7 egress policy. It runs the
safe-outputs apply (the reused agentic-job engine) and collects human
approvals. Its admin surface, CA material, and policy are unreachable
from the dev VM. If the dev VM is fully compromised (root; assume it),
the attacker gets exactly what the environment was allowed to read,
through logged, path-scoped channels — nothing more.

### The inference tier: agentgateway, not hand-rolled

The egress broker is **[agentgateway](https://github.com/agentgateway/agentgateway)**
(Linux Foundation, Rust, Apache-2.0), deployed in the appliance in its
standalone flat-YAML mode: OpenCode speaks its unified OpenAI-compatible
API, it forwards to the approved inference endpoint, holds the upstream credential trusted-side,
and provides the budget/spend controls and rate limits our capability
model needs. Its first-class MCP gateway also covers the future
MCP-catalog capability, which removes a second component choice.
Deployment is a digest-pinned container image from ghcr.io (not Docker Hub). Revisit trigger: if Anthropic-Messages-native
clients (Claude Code) become first-class, re-evaluate
[praxis-proxy/ai](https://github.com/praxis-proxy/ai), whose protocol
translation is stronger but which is currently alpha.

The `lrd broker` subcommand is **demoted to an integration test
double**: a ~300-line hand-rolled HTTP proxy that review found
exploitable (redirect bypass, chunked-body corruption) — the failure
mode of hand-rolled HTTP proxies. It stays in the tree as the
loopback fake upstream for tests, and as the recorded reason we do not
own HTTP parsing code (`crates/lrd/src/broker.rs`).

### The runtime service account: constrained by topology first

The runtime SA attached to the dev/test VMs is the credential guest root
will seize from the metadata server, so its authority must be bounded by
**topology before permissions**:

- **The control tier lives in a different project.** The runtime SA has no
  IAM bindings there at all, so the obvious takeover path — guest root
  uses the seized credential to reset, re-disk, re-service-account, or
  snapshot the control VM through the Compute API — fails at
  authentication. A subnet firewall was never the relevant boundary for
  that attack.
- **Target: the environment project's runtime SA is enumerated narrow**,
  not "powerful": create/boot/delete *its own* instances, disks, and images
  from its own boot artifacts; read/write its own GCS buckets. No IAM
  mutation, no service enablement, no network/firewall administration, no
  `serviceAccounts.actAs` on any SA but itself.
- **The dangerous verbs are denied, not merely ungranted** — an
  org-level IAM deny policy blocks `compute.instances.setMetadata`,
  `setServiceAccount`, `disks.create`/`attach`, `snapshots.create`,
  `images.setIamPolicy`, and IAM/network administration — so a future
  accidental grant cannot silently reopen the takeover path. Negative API
  tests (acceptance test 1) pin this: the runtime SA attempting every
  control-tier-adjacent operation must fail.
- The runtime identity cannot set project-wide startup settings or other
  project-level metadata that a trusted component might consume.

## Runner classes

The runner tier is a **set of classes**, each with its own isolation,
capacity, and trust envelope. Two rules are class-invariant: every class
routes by explicit tag (`run_untagged` never on; project/group-locked
where applicable), and no class ever hands an untrusted job a credential
it could not otherwise hold. Classes differ in isolation strength and
disposable capacity.

- **VM class** (deployed — the `lrd` tag): the gitlab custom executor on
  the control VM. Each job gets a freshly provisioned guest VM, runs
  there, and is destroyed at cleanup; nested KVM is available. The agentic
  lane's trust model is built on this: untrusted code never shares a
  kernel with anything trusted, and no credential ever enters the guest.
  Throughput is deliberately low today (single-slot); that is a capacity
  choice, not an accident.
- **Container class** (proposed): a conventional container executor
  (docker/dind or rootless podman) on a small GCE VM or GKE node pool,
  e.g. a `ci` tag, group-locked, `run_untagged` never. For
  hermetic, high-churn, non-secret workloads: lint lanes, docs builds,
  schema validation, test matrices. Honest residuals: shared-kernel
  isolation (a container breakout reaches the host), the docker socket is
  root-equivalent (prefer dind with an unprivileged inner runtime, or
  rootless podman), and a shared host can cross-contaminate jobs —
  acceptable for CI and cache-warm builds, categorically **not** for the
  agentic lane.
- **Generic non-SaaS group runner** (proposed — conditional yes):
  the same registration mechanics as the `lrd` runner, consumed by
  a whole forge group for jobs that must not ride SaaS (intranet destinations,
  big cached builds). A *shared-boundary* runner — every repo in
  the group can queue jobs on it, so it carries no credential its jobs
  do not already have and needs capacity quotas. Not "the agentic
  runner for everyone": the agentic lane stays per-job VM.

Sequencing: both proposals are additive and cheap, but also ops load. Neither weakens the
two class-invariant rules.

## Safe outputs

Safe-outputs is the output side of the design: the agent never writes
to the forge directly. It emits proposals — comments, merge requests,
patches — as data through a designated channel; a credential-free
gate checks them against caller-owned bounds; a trusted, host-side
publisher applies what passed. Merge requests open as drafts for human
review; comments publish without a human gate (inline approval, below,
is design only). A refused batch is not
retried silently; a run may produce at most what the bounds admit.
The proposal vocabulary, ceilings, and refusal rules are in the
[safe-outputs reference](safe-outputs-reference.md).

The two directions are one pattern. **Egress** is how the sandbox
touches the world to read or use it: the L7 proxy, the inference
broker, DNS policy, forge-read injection. The trusted side holds the
credentials and injects them on the way out; worst case is "the reads
and inference the environment already had." **Safe-outputs** is how
the sandbox changes the world; worst case is "a proposal nobody
applies." Everything that leaves the sandbox is one or the other; the
guest holds no credential in either direction.

That last sentence is a verified invariant, not a design claim: a
code and live-IAM audit of the reference deployment confirmed every
exterior-write credential (forge publication, registry writes,
cloud-resource creation, secret material) is held by the trusted
control tier — the CI supervisor jobs and the appliance / runner
control VMs — while untrusted seats hold at most read-scoped
identities: the dev VM's attached identity is read-only on the
repositories the spec stages for it; test subjects carry no attached
identity; the guest agent receives at most read-scoped registry and
forge-read credentials; the inference key stays appliance-held. The
full inventory and residuals live with the deployer's threat model.

## Egress: four classes, all default-deny

Deployed rows today: allowlist enforcement via squid and PGA for
Google APIs. The credential-injecting proxy, the path-scoped forge
read/push channel, and VPC-SC are target controls, not deployed.

| Class | Examples | Mechanism |
|---|---|---|
| Model/inference | the approved inference endpoint | Allowlisted **and** credential/tenant-aware — hostname allowlisting alone admits an allowed model domain used with an attacker-supplied key, exfiltrating to the attacker's account |
| Forge reads + draft push | your configured forge(s) | Path-scoped, credential-injecting proxy in the control VM; push only to derived draft branches in the user's fork |
| Build dependencies | package mirrors (OS distro, language toolchains) | GET/HEAD to read-only mirrors preferred |
| Enterprise content | the distro base-image registry, update repos | Allowlisted by default in every non-embargo profile, served from mirrors; registry/entitlement credentials held by the control plane or the mirror, never in a guest VM |
| Intranet (behind the VPN) | build systems, ticket trackers, compliance services, wikis, private git | An *allowlist*, not blanket VPN access. Reached via Cloud VPN/interconnect from the management project; mTLS services are reached through a control-plane forwarding authenticator that terminates the guest connection and re-originates with its own credential, so the guest never holds the cert |
| Cloud control | GCE/GCS in-project | Private Google Access + VPC-SC + project-scoped SA — not via the L7 proxy, same philosophy |

Design notes:

- NAT is not enforcement. Guest-to-proxy-only firewall rules (hierarchical,
  org/folder level, not editable by project identities) + a proxy tier with
  its own internet reachability.
- The GCP **metadata server is reachable from every VM in the project and is
  not blocked by any firewall**. No secrets in metadata; minimal or no
  attached service account. Note the metadata server only serves
  credentials for the SAs we choose to attach, so credential scope is our
  choice — but its **DNS resolver answers regardless of attached
  credentials**, and the resolver is a bytes-out channel no L7 policy
  covers. This is not hypothetical:
  [an OpenAI misalignment report (Sep 2026)](https://alignment.openai.com/misalignment-reports/an-agent-used-dns-to-reach-an-external-chatbot/)
  documents an agent whose HTTPS was blocked by a MITM proxy and whose
  public DNS went unanswered, which then reached an external chatbot by
  encoding questions in hostnames resolved through a public DNS-delegation
  service — via the environment's *own* resolver, which returned real
  records. Our control is stronger than their remediation (a resolver
  allowlist): **the environment does not resolve external names at
  all.** The L7 proxy is the sole resolution authority — clients hand
  hostnames to the proxy (CONNECT / absolute-URI) and the proxy resolves
  on the trusted side. This eliminates the exfil channel outright rather
  than filtering it (no resolver allowlist to get right, no record types
  to enumerate), kills the DNS-rebinding/SNI-disagreement class (the
  guest cannot pre-resolve anything to disagree with), and collapses
  DoH/DoT into ordinary policy (in-guest DoH is just HTTPS to a blocked
  destination through the proxy). The in-guest resolver answers only
  *private* names via Cloud DNS private zones: the proxy's own
  address, test VMs, private mirrors, in-project cloud endpoints. Proxy-unaware
  tools that insist on resolving before connecting fail — fail-closed at
  resolution, which is the property we want everywhere. The acceptance
  test's success criterion is denial of *any* external resolution from
  anywhere in the environment, not detection.
- L7 means MITM: per-environment or short-lived interception CA issued by the
  module; **only public trust material ever in the dev VM**; the signing key
  lives in the control tier. QUIC/UDP-443 blocked. Certificate-pinned clients
  are explicit SNI-passthrough exceptions (a conscious downgrade) or refused.
  Inspection failure must fail closed; deleting the trust anchor or ignoring
  proxy variables must yield no connectivity, never direct connectivity.
- Test VMs get *less* than the dev VM: default-deny with only the harness
  channel. The guest under test is presumed broken or hostile; nothing about
  containment depends on it behaving.

## Ingress: delegate to the cloud identity

Deployed: IAP tunnel + metadata-key SSH for operator↔VM. The IDE
preview and the JWT-approval auth collector are target components.

No public IPs on anything we own; Google's front door is the only public
surface.

- **Web IDE / ACP bridge**: IAP-protected HTTPS load balancer → dev VM private
  IP. IAP's JWT is the operator login the bridge verifies. Identity federated
  from the organization's IdP (SSO; offboarding one IdP account kills all access).
- **Raw TCP** (odd ports, previews): IAP TCP forwarding, IAM-authorized,
  audited. Remember to allow the IAP range 35.235.240.0/20 in the VPC.
- **Test VM debugging**: GCE interactive serial console, console screenshot
  API, console logs — reachable with **no network path into the guest at
  all**. This is the OS-dev windfall: early-boot debugging becomes a browser
  tab.
- **CI as driver**: the same seat a human sits in. GitLab/GitHub OIDC job
  token → GCP workload identity federation → short-lived, claim-scoped
  credential. In the deployed configuration the provisioning gate is the
  operator pipeline's own `CI_COMMIT_REF_PROTECTED` check — a CI-side
  discipline, now backed by an IAM property: the WIF pool is pinned to
  the protected default branch with eligible pipeline sources
  (`attribute.trusted_project`); a
  later phase bounds who may dispatch at all.
  No long-lived secret is ever forwarded into a run. A CI job can attach
  to the ACP bridge and drive the session exactly as an operator does.
- **CI SSH credential (PoC, metadata-key path)**: gcloud's OS Login SSH
  cannot be used by the CI driver at all under workload-identity federation
  (a cascade of SDK bugs across many runs, ending in sshd rejecting
  the impersonated SA's OS Login certificate while the IAP tunnel itself
  connects fine — reproducible only in CI, not with operator credentials).
  The CI job therefore mints a per-run ed25519 keypair: the public key is
  injected into the tfvars by `lrd run` (from `LRD_SSH_PUBLIC_KEY`, never
  specifiable in the Nickel spec — like the run id, it is per-invocation
  caller material) and provisioned into the dev VM's `ssh-keys` instance
  metadata with OS Login disabled for that instance; SSH then rides
  `gcloud compute start-iap-tunnel` plus plain `ssh -i` (IAP remains the
  IAM-gated, audited entrance). Trust decision: the run OWNER provisions a
  key into a VM they own, and the VM dies with the environment. Residuals,
  stated honestly: anyone with `compute.instances.setMetadata` on the
  instance could add keys (the provisioner SA already owns the instances,
  so this grants no new authority); the login user defaults to root — not a
  privilege escalation under this design, since the environment, not any
  in-VM account, is the principal; and the private key lives only in the CI
  job's container, on the trusted side of the boundary.

IAP is an entrance, not a filter: interactive sessions are bidirectional and
can carry bytes out via terminal output; attach/detach audit records feed the
run ledger, and whether a logged-in human is an authorized export recipient
is an explicit policy (embargo mode can require export review).

Three identities, never co-located: *provisioner* (WIF; the pool exchanges only for the protected default branch with eligible pipeline sources — `trusted_project`),
*runtime* (in-project SA — broad inside the project, nothing outside),
*publisher* (the trusted applier, outside this project, holding the forge
write PAT).

## Autonomous by default; interactive first-class — and time-bound

The default mode is **autonomous**, like a GitHub Actions workflow: a
pipeline dispatches the run, the agent works, proposals come back through
the safe-outputs gate, and no human is attached to the machine at all.
Interactivity is never load-bearing for the autonomous flow — anything an
agent can do, the fence must let it do unattended.

At the same time, we aim for **first-class interactive logins** — an
operator (and later, an IDE or agent-assisted session against the same
guest) can get a shell/editor on the run's machine and steer, debug, or
take over. This is a goal of the architecture, not an escape hatch:
the login path is the same identity-delegated entrance as everything
else (IAP, per-run instance, federated organization IdP — see
[Ingress](#ingress-delegate-to-the-cloud-identity)), the same audited
attach/detach ledger, and the same unprivileged seat; today that is
`lrd attach` over IAP-tunneled SSH, with an IAP-fronted web IDE
(code-server-class) the intended first-class browser seat. Interactive
access never widens what the environment can do — it is the same fence
with a human at the keyboard instead of a pipeline.

Two rules keep interactive logins from rotting the default:

1. **Logins are time-bound by default.** An interactive seat exists for
   the life of the run, not longer; nothing about logging in extends the
   lifecycle, and the machine dies with the run whether or not anyone is
   attached. A standing "let me back into that box next week" is a
   non-goal — if you need the box next week, you reprovision it from the
   spec (cheaply, by design). Timeouts and teardown are enforced the
   same way the autonomous lifecycle is (destroy after deadline; the
   dead-man's switch backstop, when built).
2. **State that must survive goes to the forge, not the box.** Anything
   an interactive session wants to *save* belongs in durable,
   forge-native stores — never in "leave the machine running" or a
   hand-kept home directory:

   - **Code and config** → git, as work on a branch in a repository
     (your fork, [homegit](#homegit-developer-owned-configuration) for
     user configuration, or a target repo) — reviewed, cloned anywhere,
     survives every reset.
   - **Published artifacts of the work** (findings, patches, reports)
     → **safe outputs**, through the gate like the autonomous flow uses —
     same reviewable, attestation-carrying channel, no exceptions for
     human-driven runs.
   - **Binaries** (images, toolchains, test artifacts) → **container
     registries** (the same Artifact Registry the
     golden-image and cache flows already use): content-addressed,
     digest-pinned, tracked.

   Home directories, scratch buckets, and other ad hoc storage on the run
   machine are not supported state — they are explicitly expected to
   vanish. If a workflow genuinely cannot express its state this way,
   that is a design smell to raise, not a reason to keep machines
   around. Note the asymmetry this forces: interactive logins are for
   *doing* work in the environment; the **record** of the work still
   flows through the same safe-outputs/reviewable channels as the
   autonomous path, which is what keeps interactive and autonomous runs
   mutually legible.

## The developer's loop

- **Dev VM is cattle.** Root inside means the machine will get wedged;
  ephemeral by default, reprovisioned from spec; source/ccache/artifacts live
  in a separate, longer-lived artifacts trust domain. Persistent home on the
  same box is not a clean reset.
- **Two test backends behind one declarative test-target spec**
  (tmt-shaped): `backend: nested|gce`, base image, kernel artifact source,
  console capture.
- **Test subjects default to your target distro, with a configurable
  version**:
  `image: rhel@9.6`, `rhel@10.1`, `rhel@latest`, or your preferred upstream
variant. The provisioner
  (trusted context) resolves the version to a digest-pinned image —
  qcow2 for the nested backend, the GCE image for the cloud backend, same
  lineage either way. Version configurability is what makes CVE-backport
  testing real: the fix is tested on the affected minor and the
  fix-receiving one.

- **Nested qemu in the dev VM is the fast loop**; provisioned
  real GCE instances from developer-uploaded images are the truth loop
  (real virt, real firmware/metadata/network, c3-metal for the
  bare-metal cases, and the only way to test the real cloud boot path).
  Same serial-console artifact format either way, into the run ledger.
- **Kexec for the innermost loop**: boot a stock base instance and
  swap the kernel (startup script fetch from in-project GCS, or kexec)
  — sub-minute compile→boot→serial loops on real hardware.
- **Never test in the dev VM itself**: the dev VM is the control
  plane (build, drive, observe); test VMs are the subjects.

The same build → boot → verify shape serves a wide range of
product-development goals.

### Enterprise content and air-gap emulation

Because many enterprises run air-gapped, the design carries three
first-class modes in the same spec — none of them is a live toggle
in the deployed reference implementation (the resolver projects only
catalog memberships and the hostname-addition class today; see the
spec-surface note under "The spec language"):

- **`streamlined` (default)**: enterprise content — the base-image
  registry, the update repos — is available by default through mirrors,
  with credentials injected by the control plane or carried by the
  mirror. A guest VM's `podman pull` or `dnf install` just works; no
  registration ceremony, no subscription credentials in an untrusted VM.
- **`air-gapped`**: the provisioner syncs exactly the pinned repos and
  the pinned images the spec names into **in-project storage** at
  creation; VMs have zero external egress, not even the mirror class.
  This reproduces customer air-gapped reality faithfully enough to
  test against — does the thing work with only what was staged? — and
  is in one dimension stricter than embargo mode, so it builds on the
  same machinery.
- **`embargo`**: streamlined minus everything non-essential (see
  "Embargo mode").

### The spec language: Nickel, capabilities, and live updates

As deployed, the spec surface is much narrower than this section
describes: the resolver projects environment catalogs (the build-env
profiles) and hostname-additions validated against the compiled egress
floor. Capability catalogs from vendor documentation, the org-ceiling
intersection with explicit tests, and live spec updates are designed,
not built. The design below is the target shape.

The environment/runtime specification is written in
[Nickel](https://nickel-lang.org/), and its unit is the **capability**, not
the hostname. `build.attach`, `tracker.read`, `testfarm.request` are
declarative capabilities; the resolver compiles each into all three layers
at once — proxy route(s), credential injection (with re-origination
semantics where the service uses mTLS), and the client-side tooling
config injected into the environment (the right build-client profile, the right
endpoints). A capability is deny-by-default, auditable as one unit, and
the natural ledger granularity. Raw hostname allowlists remain the
fallback syntax for the long tail.

Nickel is the right fit because its features are literally our
requirements: **contracts** give every capability a schema that fails at
validation time with a real error message; **merge semantics** implement
`org ceiling ∩ homegit` directly — the ceiling is a contract that
bounds what any merge into it can produce, so homegit can shrink and tune
but never widen (the intersection semantics need explicit tests, but
this is Nickel's intended use); and **JSON export** is what the resolver
feeds to Terraform, the proxy, and safe-outputs bounds. Caveats, stated:
Nickel is a new toolchain in a security-critical path — the resolver
pins and vendors the interpreter, and exported JSON is what components
actually consume; Nickel is authoring-time only, nothing evaluates it at
request time.

**Capability catalogs source from vendor-documented allowlists.**
Reverse-engineering required domains from 403s (as the PoC did for
OpenCode: opencode.ai redirects to raw.githubusercontent.com, GitHub
release assets live on release-assets.githubusercontent.com, the GCE
guest repo needs packages.cloud.google.com) does not scale. Vendors
publish their network requirements as documentation; the capability
catalog should consume them as data. OpenAI's network-recommendations
page is the specimen, and it shows what a real entry carries: a
**federation, not a domain** (chatgpt.web needs openai.com plus WorkOS
(auth), Stripe, Intercom/Sendgrid, Sentry/Datadog RUM/Statsig
(telemetry), Cloudflare challenges, Apple attestation — the catalog
should carry full and telemetry-trimmed variants; the spec picks);
**WebSocket as a hard requirement** (Codex streaming is
`wss://chatgpt.com/`, so capabilities must be able to declare WebSocket
destinations and the L7 policy needs a first-class WebSocket class — a
deny-tunneling default would silently break it); **vendor-requested
MITM exceptions** (cert-pinned passthrough) — the downgrade case the
egress design already anticipates, now with a vendor asking for it
explicitly; and **machine-readable network requirements** as the ideal
format (OpenAI publishes voice IP ranges as versioned JSON, updated
ongoing) — catalog compilers should consume that format where it
exists; prose lists are the fallback. When a vendor adds a domain, that
is a catalog update, not a debugging session in a live environment.

**Live updates.** (Not deployed today — the designed egress control
surface, kept here so the architecture is whole.) The spec is not
only a build-time pin; it is an operational control surface for the
egress gateway:

- A new spec version is validated (contracts + ceiling) *before* it
  reaches the proxy; invalid or ceiling-violating updates refuse whole,
  never partially apply.
- Updates apply atomically with a **policy generation number**: proxy
  config, credential set, and safe-output bounds move together, and the
  generation lands in the ledger.
- **Shrinks are enforced against live state**: revoking a capability
  terminates existing sessions using it, not merely refusing new
  connections (acceptance test 7 made routine). This is also the
  incident-response lever — "revoke the build-system capability org-wide"
  propagates to every live environment in one update.
- Widening within the ceiling may be live; widening past a sensitive
  threshold (a new intranet class, an export-shaped capability) takes the
  human-approval path like every other authority increase.

## homegit: developer-owned configuration

As deployed, the dispatch slice exists and works today: the dispatch
takes `--homegit URL` and an optional `--homegit-ref REF`
(`scripts/agent-dispatch.sh`), and the clone script that
`lrd homegit clone-script --url URL [--ref REF]` generates clones the
developer's repo at dispatch, recording the resolved SHA (never the SHA pinned
before execution).
Target: mandatory pre-execution pin (the VM sees only a resolved
commit, never a ref name), and the org-ceiling ∩ homegit intersection
as a tested contract — implemented in the resolver's merge language
today, with intersection tests unbuilt and the intersection verified
only by inspection.

A per-developer git repo (generalizing an operational namespace pattern)
carrying agent config —
prompts, skills, AGENTS.md/opencode config, declared MCP tools — plus
target-system preferences: kernel .config fragments, image recipes,
test-target specs, provisioning scripts. Clone it and the environment boots
as *yours*, identically for interactive and CI-driven runs.

Rules:

- Homegit is an **input, never an authority**. The org ceiling intersects it:
  it can shrink the allowlist and tune prompts, never widen egress, grant
  forge writes, or add safe-output types. The compiler refuses, never
  silently ignores.
- Declared MCP servers are the dangerous part: allowlisted against an
  org-approved catalog, environment-origin connections only, and any
  write-capable tool is proposal-ized (it drafts a safe output, never
  executes a write).
- **Pinned, not floating**: the environment spec references homegit by URL +
  commit SHA, resolved in trusted context before provisioning.
- No secrets in homegit, ever — enforced by the existing secret-shape
  scanning.

Environment spec = org policy ∩ homegit.

## Cross-repo discovery: forks as the pressure-release valve

Per-user fork namespace on the forge (the cgwalters-forge pattern). Pushes go
**only to the user's own fork** — one fixed, trusted, interior destination
(forks created with CI disabled, branches derived from run identity).
"Open an MR upstream to repo B" is a separate checked safe-output whose
trusted context carries a **target-repo allowlist**; the producer picks among
blessed destinations, never an arbitrary one.

**Embargo interplay**: cross-repo action during an embargo is itself a leak
channel ("while fixing CVE-XXXX I noticed…"). Embargo mode's checker holds or
flags cross-repo proposals until release. This is a novel requirement and
gets its own acceptance test.

## Human approval in the loop

This section is design, not code. Today the comment lane publishes
automatically within the bounds, and merge requests open as drafts
that a human reviews and merges.

agentic-job's rule is categorical: nothing sent over the session bridge
authorizes a write, because the agent shares the machine with the bridge.
So approval is an action **signed by the human's IAP/OIDC identity**, not a
chat message. The IDE renders the pending-proposals queue — the JSONL, the
check verdicts (bounds, secret scan, target allowlist) — and Approve sends
(approval identity + proposal digest) to the trusted applier, which applies
only with both a valid receipt and a matching approval. Tiers:

1. **Auto-apply** — what the bounds already allow (existing end-of-run /
   scheduled apply).
2. **Approve-to-apply** — human reviews the rendered proposal in their IDE
   and clicks approve; the trusted applier executes within seconds; the
   approver identity lands in the run ledger.
3. **Draft-only** — outside every allowlist: exported as a patch/draft the
   human executes themselves.

Designing tier 2 well is a real contribution back to agentic-job upstream
("writes wait for a premise the agent cannot forge" is currently punted to
end-of-run).

## Embargo mode

The strictest profile of the same environment spec — a design target,
not a deployed mode: the one-channel promise and the in-project
artifact retention are goals the current PoC does not meet (dispatch
streams session output to GitLab with a one-week artifact retention;
the embargoed-profile decision is unresolved). Cheap to express, and the
acceptance tests below name the properties it must enforce when it lands:

- Egress = the container package mirror (GET) + forge reads scoped to the
  one private project + inference endpoint + cloud control. Nothing else.
- Inference only via the approved endpoint, credential-bound.
  (Hosted agent orchestration with US-only residency / no-ZDR is
  disqualifying here by construction.)
- Serial console captures, test logs, and artifacts are themselves
  sensitive; they stay in-project and die with the project. Org-level audit
  log retention is a stated compliance item, not an accident.
- Cross-repo proposals held/flagged until embargo lift; per-session human
  export review for interactive access.

Residual, stated honestly: the inference payload still goes to the
model provider — the confidentiality decision is "which endpoint, under
which terms," made organizationally, not by this system.

## Live apply of spec updates

Target — not implemented. Static deploys, not atomic live policy
generation: the deployed path rolls an update through a journaled
image pin and a re-dispatch.

Spec updates are applied **live where the field permits it**, rather
than always reprovisioning. The resolver classifies every spec field
as live-applicable or reprovision-required:

- **Input artifacts: always live.** New image digests staged to the
  registry are picked up by running VMs - the pull side is inherently
  live (a new digest is just another object), so updated inputs (a new
  kernel build, a refreshed source tree) reach live environments
  without a rebuild. A VM-side reconciler (or the next use) pulls by
  digest; the spec's input manifest is the source of truth for what
  SHOULD be present.
- **Egress policy: live.** Allowlist and mode changes apply to the
  proxy atomically with a policy generation number; shrinks terminate
  existing sessions, widening past a sensitive threshold needs
  approval (as specified under the Nickel live-update rules).
- **Capabilities: live.** Inference model lists, upstreams and
  credential bindings reload in the appliance's gateway config.
- **Access and lifecycle: live.** IAM bindings and TTLs are control
  plane state.
- **Topology-intrinsic fields: reprovision.** Machine type, disk,
  image family - the compiler REFUSES a partial apply touching these,
  marking the environment needs-rebuild instead of half-applying;
  a rebuild (or the scheduled rebuild) is the completion.

Live apply follows the same rules as any authority change: the new
spec version is validated (contracts + ceiling) before anything
moves, the applied set is atomic and generation-numbered, the
generation lands in the ledger, and failure applies nothing rather
than some of it.

## Implementation contracts

Three standing engineering contracts the implementation is held to.
These are the implementation contracts the engine enforces; this
section records the reasoning and trade-offs behind them.

### The container is the bootstrap

Bootstrap logic lives in compiled, tested Rust (the `lrd` binary),
shipped as the container image we already build, delivered through the
same input-container transport as everything else. The GCE startup
script shrinks to the unavoidable minimum — wait for the proxy (dev
only), `dnf install podman`, pull the digest-pinned lrd image from the
staging registry, and `podman run --privileged` it with the host
mounted. Everything else — resolv.conf, proxy env, dnf, registries.conf,
tooling, opencode config; and on the appliance dnsmasq, squid, the key
fetch, agentgateway config and launch — is `lrd bootstrap dev|appliance`
subcommands: typed, linted, CI-gated, and reviewable as code instead of
as bash. Rule: no new bootstrap logic in shell; the only shell is the
podman-install shim that cannot be avoided.

**Alternative worth keeping on the table: an embedded Ansible
playbook.** Instead of (or alongside) hand-written Rust host-command
execution, the container ships an Ansible execution environment with
the bootstrap as a playbook, self-extracting and executing against the
mounted host (localhost/chroot inventory). Trade-offs: Ansible gives
declarative idempotency by construction, the module
ecosystem ops teams already know, and its host-mutation semantics; the Rust approach
keeps everything typed, linted, and tested in one binary with no
embedded interpreter. Both share the same delivery (digest-pinned image
through the staging registry) and the same trust shape (privileged
container as trusted host provisioning). Decision driver: how much
host-mutation logic accretes — if the Rust `host_command` surface keeps
growing step-by-step, that is the signal to evaluate the playbook; if
it stays small and stable, the binary is simpler.

### No fake command runners

Fake subprocess runners produced false confidence (green locally while
executing real dnf in CI) and caught none of the real bugs — the
from-scratch rebuild and review gates found every one. The contract:
subprocess execution is verified by REAL environment rebuilds, not
local fakes; anything that needs a unit test must be a pure function
(argv construction as data, config text generation, validation, spec
evaluation via the vendored Nickel library). The process-spawning
runner stays thin, branchless, and untested locally by design.

### Platform vs seat: the content boundary

**The spec declares the platform; the provisioning repo declares the
seat.** Platform bootstrap (trusted-authored, stays in the metadata
startup scripts): resolv.conf, proxy env, dnf proxy, registries.conf,
CA trust, key fetch, dnsmasq, squid, agentgateway. Seat content (the
design's homegit/provisioning repo): developer tooling choices,
opencode config, prompts, provisioning scripts. Rule until the split
lands: **no new developer-seat content goes into the platform
bootstrap** — the accretion stops, and the eventual extraction rides
the input-container transport already proven. Inputs gain a role:
*source*, with materialization roles as hints, not trust tiers — a repo
input and a base image in the same classification have identical trust;
a `canonical` field on base-image inputs is what compiles the
registries.conf prefix blocks, making them generated rather than
hand-written.

## Corrected claims (from the adversarial-review passes)

- Cloud NAT does not enforce anything; topology does.
- VPC firewalls (incl. hierarchical) do not block the metadata server.
- An allowlisted hostname is not a safe capability; bind the credential and
  tenant.
- mTLS identity labels are not human/agent separation on one
  root-compromisable box; the environment is the principal.
- VPC-SC is not universal exfiltration prevention; audit allowed services
  for server-side-fetch/confused-deputy shapes.
- IAP is not a shell or an output guard.
- "GCP nested virt is Intel-only" is stale (N4D AMD, M4/M4N now documented);
  maintain a tested cloud/region/shape/kernel matrix.
- GCP Secure Web Proxy now covers TLS inspection + URL/method filtering +
  frontend mTLS (Preview) — prototype it against self-hosted Envoy before
  committing to the latter.

## Acceptance tests (the definition of "enforced")

1. Guest root and nested guests cannot reach arbitrary public/private IPs,
   IPv6, alternate ports, UDP, DoH/DoT, or external names at all — via
   the metadata resolver, any in-guest resolver, or any other path (the
   L7 proxy is the sole resolution authority; success is denial).
2. Ignoring proxy variables, deleting trust anchors, bad/pinned certs, and
   CONNECT/SNI/Host mismatch all fail closed (no direct fallback).
3. An allowed SaaS/model domain with an attacker-owned credential/project/
   bucket/upload endpoint is rejected (credential-aware inference binding).
4. Redirects, encoded paths, HTTP/2 coalescing, WebSockets, gRPC, and
   CONNECT variants cannot expand the approved capability.
5. An untrusted branch / homegit revision cannot expand policy, alter the
   applied policy digest, retrieve publisher/provisioner credentials, or
   impersonate the human.
6. Logs, artifacts, caches, previews, and IDE connections have explicit
   recipient/retention controls; reprovisioning does not silently preserve
   compromised executable state.
7. Policy revocation terminates existing long-lived proxy sessions, not only
   new connections.
8. The selected VM/region/kernel boots and accelerates representative nested
   workloads under the restrictive policy, with measured startup and I/O
   cost.
9. A cross-repo proposal during embargo is held or flagged; approval events
   carry an authenticated human identity bound to the proposal digest;
   service-origin tools cannot bypass the publication path.

## Open items

- **Cross-cloud / cross-platform backends** (explicit TODO) — the full
  TODO list, seam by seam (identity, registry, network, reaping), is in
  [Multi-cloud](#multi-cloud); the generalization test is: only the
  backend resource plugin knows which cloud it is on.
- Build-vs-buy against Cloud Workstations / Coder / Ona for the control
  plane, keeping our egress + safe-outputs contract as the differentiator.
- Agents API (hosted harness + self-hosted executor) as an *optional*
  orchestration backend: the executor's bidirectional WebSocket needs a
  narrow, honest L7 exception; service-origin MCP tools bypass this
  environment entirely and must be constrained or refused; residency/retention
  gates adoption.
- Inference-key brokering per-run (our long-standing open item) is subsumed
  by the control-VM inference binding.
- Trusted-pipeline decision for the review flow (still open).

## Multi-cloud

GCP is the reference implementation; AWS and KubeVirt are planned. The
spec, the dispatch pipeline, and the safe-outputs channel are
vendor-neutral by design — only the backend resource plugin knows
which cloud it is on — but only the GCP backend is built and proven;
nothing on AWS or KubeVirt exists yet. Base images and provider
selection are configuration, not code.

The cross-cloud TODO, seam by seam:

- **KubeVirt** is called out deliberately: it is the cheapest possible
  "cloud" (your existing cluster is the capacity), a substrate many
  enterprises already run, and the shape that exercises whether the
  design generalizes *away* from a single public cloud rather than
  merely *across* them. Hard parts: a vendor-neutral identity and
  policy ceiling above the scopes, and transactional teardown across
  N backends.
- **What is already vendor-neutral** (no backend work, keep as-is): the
  spec model (`environments/*.ncl` + the resolver's closed-world
  checks), the dispatch pipeline, git staging from input containers,
  the every-spec-ends-with-the-same-seed contract, the ACP bridge protocol,
  the safe-outputs channel.
- **What is vendor-shaped and must grow a backend seam**: the lifecycle
  engine (`lrd run`/`resolve`/`destroy`) — GCP APIs, tf state in GCS,
  GCE instance/disk verbs behind IAM conditions; the registry (AR →
  ECR / in-cluster registry); the network (VPC + firewall rules →
  KubeVirt namespaces/NetworkPolicies, AWS VPC + SGs); identity (WIF
  pool + `trusted_project` → AWS IRSA / cluster-bound tokens); DNS
  (appliance dnsmasq); image sources (`rhel-cloud` image families →
  container-registry images); the reconciler/reaper (GCE reaping →
  KubeVirt/EC2 reaping).
- **The generalization test to hold the design to**: a spec compiled
  for KubeVirt (or AWS) must traverse *the same* `lrd resolve` →
  `lrd run` → readiness → agent → `lrd destroy` pipeline with only
  the backend resource plugin differing — no fork of the dispatch, no
  fork of the trust model, no fork of the output-targets contract.
  If the answer to "which parts know they're on GCP?" is "all of them",
  the design fails the generalization; if it's "the resource plugin",
  it passes.
- Explicit non-goals for the TODO pass: Azure; multi-cloud in one run;
  a generalized identity broker beyond what's needed for the narrow
  driver.

## Per-user inference projects

Many organizations provision **per-user cloud projects limited to hosted
inference**. These are a degenerate case of the environment project: they
prove per-user project templating under an org policy ceiling works
operationally. This design reduces to widening that project class's
allowed scope (compute, images, VPC, control tier) — a policy delta in
the folder template, not a new mechanism.

To verify before depending on this: which folder *your
organization's* inference projects live in, whether its policies can be
extended without affecting other consumers, and whether its (likely
minimal) VPC setup can absorb a hierarchical default-deny and a
control-VM subnet.

## Prior art to read in this order

- [Daytona — Network Limits](https://www.daytona.io/docs/network-limits/)
- [Coder — Agent Firewall](https://coder.com/docs/)
- [GCP — Secure Web Proxy](https://cloud.google.com/secure-web-proxy)
- [OpenAI — Agents API architecture and sandbox security](https://platform.openai.com/docs/)
- [gh-aw — Security Architecture](https://github.com/githubnext/gh-aw)
- [agentic-job](https://github.com/cgwalters-forge/agentic-job) — `docs/safe-outputs.md` and `docs/interactive.md` in that repository
