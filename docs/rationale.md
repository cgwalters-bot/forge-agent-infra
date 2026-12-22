---
title: Why the fence
description: The reasoning behind the per-run, no-write-credential, propose-then-apply design
---

# Why the fence: the reasoning behind forge-agent-infra

If you skim one page before [Architecture](architecture.md), make it
this one.

## The one-paragraph version

An agent works inside a VM that exists only for the task, holds no
credential that can write anywhere, and whose only way out is a small
JSONL of reviewable proposals — checked against caller-owned bounds
offline, applied by a trusted, host-side publisher (merge requests
open as drafts for human review).
The fence is not a sandbox wrapped around a powerful agent; it is a
system where the agent is *never granted the authority to need one*.

## The replacement-target pattern

Every candidate use of this machinery shares one shape; it is worth
stating because the next candidate will show up the same way.

**The shape:** an organization runs a service or class of work with
**ambient or blanket trust** — long-lived hosts with accounts, blanket
IAM, shared network position, shared credentials — where the workload
itself is bounded, the inputs are known, and the outputs should be
small. The service earns its trust by process (audits, SLAs, reviews)
instead of by construction.

**The fence replaces process with construction:** a per-workload
disposable VM, zero write credentials, egress only through the
allowlisting appliance, outputs only as bounds-checked proposals,
merge requests only as drafts for human review. If the workload is high-value,
the inputs are known, and the outputs are small, the fence wins — not
by being smarter, but by making the failure mode "this VM was
destroyed" instead of "this credential leaked".

**The evaluation checklist** for any candidate target:

1. **Bounded workload?** Can one run be described as "do X, return
   Y"? (Test a build? Reproduce a bug? Propose a patch?)
2. **Known inputs?** Are the inputs enumerable and packageable (an
   OCI artifact, a git snapshot, an attachment) with an authorization
   story attached?
3. **Small outputs?** Are the outputs a JSONL of proposals
   (comments/MRs/patches), never a firehose of data?
4. **What does the target already get right?** Usually scheduling,
   APIs, and human process — those should be kept, not rebuilt.
5. **What is genuinely missing?** Usually input authorization, a
   narrow output channel, or an approval flow.
6. **The honest residual?** What does the fence *not* solve —
   inference approval, insider abuse, toolset supply chain — and who
   signs for it?

If a candidate fails (1)–(3), it is not a fit for this machinery; if
it passes, the questions are (4)–(6) — and (6) is where most
evaluations stop too soon.

## What it replaces, and what it does not

The fence replaces a class of **shared, always-on agent hosts**: the
machine with the broad token, the shared runner that every job
trusts, the "just let it run and we'll watch the logs" posture. It
does not make agents trustworthy, and it does not make inference
safe to expose to untrusted input. What it removes is the
*ambient-authority failure mode*: there is no token to steal and no
shell to pivot to, because the environment never had either.

Honest residuals — the things no construction removes:

- **Inference content approval.** The agent reads what it reads; the
  egress fence bounds where bytes go, not what the model does with
  them internally.
- **Insider abuse.** A human who dispatches and merges their own
  draft MR defeats the human review; the review assumes the reviewer
  is not the author.
- **Toolset supply chain.** The image the agent runs is built from
  upstream sources; the fence contains a malicious payload, it does
  not vet it.
- **The bounds themselves.** The ceiling is caller-owned data; a
  wrong ceiling is a policy bug the fence will faithfully enforce.

## Where to go next

- [Architecture](architecture.md) — the design's source of truth
- [Usage](usage.md) — dispatch a run yourself
- [Safe-outputs reference](safe-outputs-reference.md) — the output
  contract in detail
- [ADRs](ADRs/) — the recorded decisions (inbound allowlisting,
  egress appliance, VPC-SC registry isolation)
- [Glossary](glossary.md) — the vocabulary
