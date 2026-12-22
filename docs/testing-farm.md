---
title: Testing Farm and the fence
description: How Testing Farm works, where it differs from a fenced per-run environment, and what reusing tmt behind a fence would take
---

# Testing Farm and the fence: how it works, where it fits

Compiled from public sources (the `gitlab.com/testing-farm/*`
repositories and docs.testing-farm.io), not from private access. No
claim below rests on non-public information.

## What Testing Farm is

Testing Farm is a "testing system as a service": a caller POSTs a
**test request** (a tmt/fmf repository, a compose or image reference,
an architecture, optional artifacts) over a stable v0.1 HTTP API; a
dispatcher fires Nomad jobs onto worker ranches; each worker
installs the artifacts and runs `tmt run --how artemis`; results
rsync to an artifacts host and the caller is notified by webhook. It
is the test-execution backend for several large CI ecosystems.

The moving parts, as visible in the public source:

1. **Nucleus API** — the FastAPI service fronting the system:
   authentication, request lifecycle, webhooks, token management.
2. **Dispatcher** — a small process polling for new requests and
   emitting parameterized Nomad jobs. No cloud-API trust in the
   dispatcher; it is a scheduler, not a gate.
3. **Workers** — always-on hosts running one job per request; they
   hold the worker API token and the provisioning SSH key. Guest VMs
   are root shells by design (tests install packages).
4. **Provisioning** — an "Artemis"-style machine-provisioning
   service (pools across AWS/Beaker/OpenStack/Azure/IBM Cloud),
   with hardware-selection routing and failover.
5. **The pipeline engine** — a gluetool-style module that fetch
   request → guest setup (Ansible) → artifact install → tmt run →
   collect → notify.
6. **Artifacts and viewing** — per-request artifact hosts, a web
   results viewer (Oculus), tmt web, JUnit XML.

## The trust model, as documented publicly

Testing Farm's security posture is **gate by process**: guests are
root on fresh machines, the workers are shared long-lived hosts, and
what keeps arbitrary code from running on the wrong network is a
repository allowlist reviewed by humans (plus privileged tokens for
a small set of automation consumers). There is no per-run approval
gate in the product. This works because the population of test
requests is dominated by known CI consumers; the allowlist is the
product's authorization story.

## Where the fence differs — honestly

| Dimension | Testing Farm | forge-agent-infra |
|---|---|---|
| Unit of work | one test request (one CI trigger) | one dispatch (one agent task) |
| Output | artifacts + state via API + webhook (no forge write) | bounds-checked JSONL proposals → publisher applies (MRs as drafts for human review) |
| Fleet economics | high-volume fan-out, pools/bare metal, scheduling | deliberate low throughput, one VM per run, no scheduler |
| Trust posture | guest root shells; gate by process (allowlist MR review) | zero write credentials, appliance-only egress, no inbound, bounds-checked outputs |
| API ecosystem | v0.1 HTTP API, clients across forges | forge OIDC driver; no client ecosystem yet |

A test request *is* the same bounded-workload shape the fence serves:
known inputs, one run's lifetime, small outputs. What the fence does
not have: a scheduler, provisioning pools (bare metal, IBM Z, GPU,
confidential-compute), an artifacts pipeline, or a results viewer.
Those are API and process problems, not boundary problems.

And tmt is the separable contract: any fenced execution that keeps
`tmt run` keeps the test ecosystem. The fence question is only who
holds what, and what happens on the wire.

## If you wanted fenced test execution, the work decomposes

1. **API-compatible front door** — either a v0.1 reimplementation or
   a thin translator (test request → dispatch spec). Webhooks,
   retries, auth, token management are all small against the API
   surface that exists today.
2. **A tmt provision backend** — `how: forge`, or reuse `connect`
   against fence-provisioned machines; tmt (or the pipeline engine)
   absorbs the worker's duties.
3. **Artifact installation on the trusted side** — repository
   client credentials injected scoped at the proxy, or pre-staged
   OCI inputs; the artifact-install step never needs to run inside
   the guest's trust domain.
4. **The result pipeline** — artifacts storage, a viewer or
   `tmt web`, JUnit, retention semantics, restart handling, log
   redaction. This is the largest build-out; it is mostly
   engineering, not research.
5. **Capacity and fan-out** — the fleet question dominates. The
   fence economics (one VM per run, deliberately no scheduler) fit
   low-volume, high-value execution; they do not fit high-volume CI
   fan-out without a scheduling layer in front (which is a normal,
   buildable problem — but it is not free).
6. **The exception process** — the allowlist → bounds-as-data
   translation: privileged automation consumers become pre-approved
   automation bounds with an automation identity, recorded; the
   human-gate default does not scale to CI gating.

Two coherent extremes: **absorb** (keep the API, replace the worker
substrate with per-run fenced VMs — smallest blast radius, pays
appliance overhead per run) or **reimplement** (keep only tmt and an
API-compatibility shim — maximal cleanliness, years of ecosystem
work). Everything in between (one consumer class first, legacy
passthrough last) is also coherent.

Not decided here, and deliberately: which extreme is right depends
on workload mix and fleet cost, which this document does not
assess.
