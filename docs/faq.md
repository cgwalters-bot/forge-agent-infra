# FAQ

Short answers; the long ones live in
[architecture](architecture.md) and [usage](usage.md).

## Why per-job VMs?

Because untrusted code must never share a kernel with anything
trusted. A container gives you isolation until a kernel
vulnerability doesn't; a fresh VM per job gives you a boundary that
dies with the job — no state carryover, no cross-job contamination,
and a hard lifecycle: delete the environment and everything it
touched is gone. It is slower and lower-throughput than a container
pool. That is a deliberate trade: the agentic lane runs arbitrary
model-directed code against your cloud project, so the isolation
strength is the product. (A container class exists for hermetic,
non-secret CI lanes — lint, docs builds — where the trade runs the
other way.)

## Why safe-outputs?

Because an agent with a write credential is an agent that can be
tricked into writing. Instead of letting the session push branches
and open merge requests, it emits its intended writes as **data** —
a JSONL of proposals, bounded in size and destination — which a
credential-free gate checks against caller-owned bounds, and a
trusted host-side publisher applies. Worst case flips from "the agent
wrote something to your forge" to "a proposal nobody applied". The
agent also cannot pick its own destination: only repositories the
spec and bounds allow can receive anything, in the amounts allowed.

## Can I disable the publish gate?

No — it is the point. The whole trust model rests on writes leaving
the sandbox as checked data; handing the session a forge-write token
converts proposals back into actions and removes the one property
the design exists to guarantee. If you find yourself wanting this,
the supported shapes are: widen the *bounds* in review (what the
gate may auto-apply), add an *approval tier* (a human clicks apply
under their own identity), or take the exported patch and apply it
yourself. See [usage — the trust
boundary](usage.md#the-trust-boundary-a-deployer-must-uphold).

## What is the multi-cloud status?

GCP is the reference implementation and the only proven backend.
AWS and KubeVirt are **planned, not proven** — the design is written
so the spec, dispatch pipeline, and safe-outputs channel are
vendor-neutral and only the resource plugin knows which cloud it is
on, but no second backend is built. Base images and provider
selection are configuration, not code. See
[architecture — multi-cloud](architecture.md#multi-cloud).

## Which forges does it work with?

The trust model and dispatch machinery are written to be
forge-agnostic (REST APIs, OIDC federation, protected-ref
semantics, custom runners). The reference deployment was driven from
a forge CI pipeline; wiring your own GitLab or GitHub dispatch is a
deployer task described in [usage](usage.md#dispatch-a-run).

## What does this export NOT include?

The operational history and internal apparatus of the deployment it
grew out of: the proving-run records, the live infrastructure
audit, the internal research notes, and the CI pipeline
configuration of the reference deployment are not part of this
repository. What ships is the architecture, the `lrd` tooling, the
environment modules, and the docs you are reading.

## Is this production-ready?

No. It is a working, proven-on-its-reference-leg system, honest
about what is enforced and what is design. Read the status lines in
[architecture](architecture.md) before relying on any claim; the
acceptance tests are the definition of "enforced".

---

*This document was drafted with LLM assistance.*
