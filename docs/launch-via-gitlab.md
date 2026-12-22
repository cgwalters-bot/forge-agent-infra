---
title: Launch via a forge issue
description: The issue-driven run — file an issue, a bounded agent run launches; the output-targets contract; the design's closed-world mechanics
---

> **Status: designed; built in stages.** Parts of this design run in
> the reference deployment (the trigger-token pipeline, the narrow
> lane, the poller); the launcher itself is deployment-specific glue.
> Commands here are design, not a runbook — see
> [Getting started](getting-started.md) for what works today.

# Launch via a forge issue: the issue-driven run

The goal: filing an issue in a repository you own is enough to launch
an agent run — no checkout, no CLI, no cloud console. The example
forge below is GitLab; the [portability](#portability) section names
the GitHub counterparts.

Two options are designed, sharing one machinery — the forge's
dispatch/trigger API path, the checked-in bounds/policy compile, and
a closed-world spec selection:

1. **Option A — freeform issue → launch.** You file an issue with
   freeform text; it launches the workflow.
2. **Option B — freeform issue → refinement → confirm → launch.** A
   low-privileged refinement agent operating in that issue restates
   your request as a **checked-in spec template plus filled
   parameters**, posts it for review, and launches only after you
   confirm.

Central to both is the **output-targets contract**: which
repositories can receive a run's output, and under what constraints.
The default is deliberately tiny: **at most 1 issue comment, or at
most 1 new merge request**. See the
[safe-outputs reference](safe-outputs-reference.md) for the full
contract.

## The walkthrough (Option A)

You open an issue — title "Digest the open items and propose what to
close", body freeform: what you want, any constraints, links. You
submit and walk away.

- Within a minute (webhook) or a few minutes (polling), a comment
  appears on the issue: *launched — run `<id>`, output will land here
  as at most one comment.*
- The run executes provision → session → teardown → apply, roughly
  an hour at the reference timings.
- The result is **one comment on the issue you filed**, footered
  with the run's link. The run's artifacts are the audit copy.

Option B inserts a refinement round before anything spends money:
the refinement agent posts a comment with the restated request —
spec template, repositories, build environment, output target — and
anything it could not resolve flagged as a question. You reply
`launch`; the launcher validates the confirm and dispatches. The
confirm comment is the last human gate: it shows exactly what will
run and exactly where the output will land.

## The mechanics

Everything routes through the engine's normal dispatch path. The
repository that owns the issues only ever *causes* the pipeline; the
pipeline itself is created in the repository that carries the
engine's configuration, with the variable set naming the issue to
answer. The dispatching repo never grants credentials to the run.

The **narrow lane** keeps the launch small. In this repository the
shape is checked in as a pair of example specs — see
[`environments/narrow.ncl`](../environments/narrow.ncl) (scratch-only,
pull-only identity, no staged input repo) and
[`environments/tracker-launch.ncl`](../environments/tracker-launch.ncl)
(the narrow shape plus the one-comment output target):

- Inputs are **closed-world**: a spec path chosen from checked-in,
  reviewed spec files — never authored at dispatch time. The spec
  path predicates are CI-tested; the parameter fields are the
  resolver's closed schema.
- The input text is carried with **no variable expansion**, so a
  task reading `$TOKEN` is literal text, never substitution against
  the job environment.
- A **pre-flight pin** verifies the handed-over environment is the
  one designed narrow path: task within its character cap, spec
  forced to the narrow shape, posting target forced to the launching
  issue, cloud/runner knobs either absent or carrying the checked-in
  job-level values. A convenience of the forge's input schema is not
  the gate — the pin is.
- The run attaches only a **pull-only identity** scoped to the
  toolchain registry; private images staged for other runs are
  unreachable from the seat, not merely unfetched.
- Output narrows to **one comment** on the launching issue, posted by
  a token scoped to that repository. No group-level or admin
  token ever appears in the run's environment, and no MR is possible
  on the narrow lane.
- The run provisions real cloud resources on purpose (that is the
  point), so the trigger token is a bounded verb — one verb at the
  API surface, independently revocable, and abuse is auditable (every
  launch is a pipeline plus a comment). A per-issuer spend ceiling
  is the natural follow-up hardening.

**Who receives the issue event.** Forge webhooks (issues, notes) can
only call a URL you run — there is no native webhook-to-pipeline
bridge. Two shapes:

- **A launcher service** — a small always-on receiver that verifies
  the webhook secret, maps the event to the variable set, creates
  the pipeline, and posts the launched comment.
- **A scheduled poller** — a CI job on a schedule that scans for
  unlaunched issues (the reconciliation-sweep pattern), dispatches,
  and records issue → run-id. Minutes of latency, no new always-on
  surface, reuses existing machinery — usually the first shape
  proven.

## Option B: the refinement bot

The refinement bot is an ordinary agent operating *in the issue*: it
reads the freeform text, selects a checked-in spec template, fills
parameters, and posts the refinement as a comment. It holds exactly
one credential: a **Reporter-role token scoped to that one
repository** — the forge has no notes-only token, so the bounding is
project (one repository), role (no settings, branches, or MRs), and
detection (every note is attributable and visible).

What a compromised bot can do: read and write issues in one
repository — annoyance and phishing-shaped comments — and attempt a
premature launch. What it categorically cannot do: hold or reach any
cloud credential, widen the spec beyond the checked-in templates,
retarget output, push code, or merge anything. On confirm, the
launcher itself re-validates (author identity + confirm phrase +
spec selection) — it does not take the bot's word for it; the
trigger, not the bot, holds the launch authority.

**The confirm signal** is a plain-language reply (`launch`) from the
issue author. Forge notes carry the author's authenticated identity —
the rule that approval must be an action signed by the human's
identity, not a message an agent can forge. Labels are a poor
substitute: authors without write access cannot label, and the
confirm should be fileable by exactly the person who filed the
issue.

**The residual:** the launcher/trigger token is launch authority.
Its abuse case is a bounded launch — one issue comment, roughly an
hour of environment spend — because the closed world makes "launch"
a bounded verb. Every launch is visible and the token is revocable; a
launch-rate cap per issuer per day is the recommended hardening.

## Template selection only — the door that stays closed

Letting a refinement (or the issue itself) carry *authored* spec text
would need its own validation story. Nickel contracts validate
**shape and types** at resolve time, not **authority** — an authored
spec could name a larger machine, extra egress entries, or a
higher-privilege shape, all within what field validation admits.
Until an authored-spec ceiling exists (an org-ceiling contract that
bounds what any authored spec can produce), the launch flow is
**template-selection only**.

## What a safe launch flow needs (checklist)

Exists / config-only / must-build, in order of prerequisite:

1. **The trigger/dispatch API path** with the narrow lane
   (checked-in templates + pre-flight pin) — exists upstream as the
   example specs; deployers configure their own.
2. **A trigger token** — single verb (pipeline creation), masked,
   revocable independently of everything else.
3. **A note-posting token** scoped to the target repository for the
   comment, distinct from any group-level or admin token.
4. **A confirmation path** — webhook receiver or scheduled poller,
   plus the author-identity check on the confirm note.
5. **The refinement wiring** (Option B only) — the agent job, the
   prompt, the parameter schema. The pieces exist; the prompt and
   schema are the work.
6. **Launch-rate caps** — per-issuer ceilings in the launcher.
   Hardening, not a blocker.
7. **The authored-spec ceiling** — out of scope until it lands.

## Portability

The contract is forge-neutral; the surfaces differ. On GitHub, the
counterparts are: `issues`/`issue_comment` webhook events (or a
scheduled Action), a `workflow_dispatch`- or
`repository_dispatch`-shaped trigger with the same variable set,
OIDC-minted cloud credentials scoped to one repository and the
default branch, and the same closed-world spec selection. The output
side — one comment or one draft PR from a fork — maps directly onto
`create_pull_request` / `add_comment` in the safe-outputs contract.
