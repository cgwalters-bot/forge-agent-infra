---
title: Safe-outputs reference
description: Proposal types, format limits, quotas, and refusal rules for current GitLab dispatches
---

> **Scope note.** Describes the safe-outputs contract as implemented
> (comment-only publish, proven end to end) and as designed (the
> draft-MR leg). Command snippets are illustrative, not a runbook —
> see [Getting started](getting-started.md) for what works today.

# Safe-outputs reference

If the `dispatch` job log says “too many items” or the run was refused
for being over quota, see [Quotas](#quotas). For a first dispatch, see
[Getting started](getting-started.md).

**The cast**, in pipeline order: the *worker* is the agent session on
the dev VM, which writes proposals and nothing else; the *translator*
(`lrd translate-outputs`) converts the worker's
JSONL to the engine's input format; the *gate* is the credential-free
check that runs against the checked-in bounds; the *engine* is the
release-pinned [agentic-job](https://github.com/cgwalters-forge/agentic-job)
binary that does the gating and applying; and the *applier* is the dispatch lane's host-side publish step, the
only forge-write path — it posts
the checked proposals. The [glossary](glossary.md) holds the full
vocabulary.

## Proposal format

Everything the agent proposes for publication leaves the sandbox as *data*:
one JSON object per non-empty line in `/outputs/safe-outputs.jsonl`.
The source of truth is `crates/lrd/src/safe_outputs.rs`,
`crates/lrd/src/resolve.rs` (the output-targets contract) and
`.gitlab/agentic-job/bounds.toml`. The dispatch script appends reporting
instructions to both `--task` and `--task-file` inputs.

The worker accepts these proposal types:

- `add_comment` — a note on the target: findings, summaries, proposed diffs.
  For example: `{"type":"add_comment","body":"The test suite passed."}`
- `noop` — an explicit “nothing to propose”, with a message in `body`.
- `missing_tool` / `missing_data` — part of the task could not be
  done because a tool or information is absent; `body` is the reason.
- `create_pull_request` — the merge-request proposal leg.
  Include a `title` and a `body`; see [Merge-request proposals](#merge-request-proposals).

The trusted translator maps `body` to `message` for `noop` and to
`reason` for `missing_tool` and `missing_data`. The agent cannot select
the destination.

`push_to_pull_request_branch`, the fix-run shape for a follow-up
against an earlier MR, is in the **bounds ceiling** but refused by
the worker vocabulary. No policy this loop generates can carry it;
the type returns with the fix-run policy that can carry it.

## Format ceilings

- Each JSONL line: at most **64 KiB**, including JSON syntax.
- Worker input: at most **1,000 non-empty lines**.
- `add_comment`, `noop` and `create_pull_request` bodies: at most
  **65,000 characters**; `missing_tool` and `missing_data` reasons:
  at most **256 characters**.
- `create_pull_request` title: at most **128 characters**.
- The upstream gate also caps the translated JSONL file at **1 MiB**.
  `lrd validate-outputs` checks the worker file in the guest; the
  engine gate rechecks the translated file against the policy.

## Quotas

Both caps apply to a batch:

- **At most 5 proposals of any one comment type** (`add_comment`,
  `noop`, `missing_tool`, `missing_data`): `MAX_PER_TYPE` in `lrd` and
  `max = 5` per type in the bounds.
- **At most 10 proposals in the whole batch** (`max_outputs`), including
  at most **one patch-carrying proposal**.

A sixth `add_comment` or an eleventh proposal refuses the batch. Consolidate
related findings into fewer, longer comments, or split the work across
dispatches. The run does not automatically retry.

In a recorded proving dispatch, the agent wrote seven `add_comment`
proposals. Validation passed and translation failed after teardown,
with no retry — costing the full pipeline.
Today the per-type cap is checked by `lrd validate-outputs` in the
guest session, before cleanup; the engine gate still enforces the
policy, including the whole-batch quota, before publication.

## Output targets

The quotas above are the ceiling. A spec can narrow them: the
environment spec's `outputs.targets` declares **which repositories
may receive a run's output, and under what constraints** — the
output-targets contract, which this section states in full.
Each entry is `{forge, repo, max_comments, max_merge_requests}`:

```nickel
outputs.targets = [
  {
    forge = "gitlab",
    repo = "example/group/tracker",
  }
]
```

- The constraint fields are optional; the default is the owner's
  ruling — **at most 1 comment, or at most 1 new merge request**
  (`max_comments = 1, max_merge_requests = 1`).
- Zero is legitimate narrowing: no output of that type.
- The repo must sit inside the bounds' `repos` ceiling and the forge
  inside `hosts` (`gitlab.com` and `github.com` in the checked-in
  bounds; the policy compile matches GitLab targets only today, so a
  declared GitHub target is refused at dispatch); a constraint above the
  bounds' per-type maximum is refused. Widening the ceiling is a
  reviewed change to `.gitlab/agentic-job/bounds.toml`, never a spec
  field or a dispatch variable.
- A spec that declares no targets narrows nothing: every quota
  above applies unchanged. Of the checked-in specs,
  `environments/narrow.ncl` and `environments/tracker-launch.ncl`
  declare a target; the others do not.

A declared spec narrows the run's whole batch to its largest
declared constraint — the default is a **one-item** run (one
comment, or one MR, or one status item). The write-nothing types
(`noop`, `missing_tool`, `missing_data`) stay admitted so a run
with nothing to propose can still report that honestly. The
dispatch must target a declared repository; anything else is
refused before provisioning, as is a `--propose-mr` dispatch of a
spec that narrows merge requests to zero.

The narrowing composes with the engine at policy compile (the
effective per-type maximum is the minimum of the bounds' and the
spec's); the composition argument is documented in `crates/lrd/src/resolve.rs`.

A spec declaring `max_comments = 3, max_merge_requests = 1` is
therefore a **three-item** run: at most 3 proposals in the whole
batch — three comments, or two comments and the merge request, or
two comments and a `missing_tool` — never three comments *plus* a
merge request (3 + 1). The largest declared constraint caps the
batch; the types share the cap, they do not add up.

To see the exact policy request a spec compiles to:

```console
$ lrd policy-limits environments/ssh-poc.ncl --run-id mr1-p2 \
    --target-repo example/group/repo
{"declared":false,"outputs":"all","max_outputs":"max"}
```

## Refusal and publication

The checks refuse malformed or over-limit batches rather than silently
truncating them. `lrd validate-outputs` checks the worker file, then the
pinned agentic-job engine checks the translated handback offline. The
trusted host-side publisher is the only forge-write path and revalidates the
checked report against policy before it writes. A refused batch is not
published; see the dispatch logs and artifacts for the job that failed.

## Merge-request proposals

A merge-request proposal requires an issue-targeted dispatch that opted
in with `--propose-mr` (the branch-kind policy). A comment-only dispatch
refuses the proposal. The run may still return comments on its issue.
The proposal is same-project only: the patch is against the
dispatching repository and the MR opens in it, so `--propose-mr`
cannot combine with `--project`, `--mr` or `--no-target`, and needs
`--provision`. The publisher needs the fork-push credentials
(`SAFE_OUTPUTS_PUSH_TOKEN` and `SAFE_OUTPUTS_PUSH_ACTOR_ID`,
environment-scoped to the dispatch job) and fails closed without
them. This path has been
verified offline; a live proving dispatch remains outstanding.

The trusted side derives the branch from the run ID, and the engine
opens a **draft** MR in the dispatching project from the bot fork
(the bot fork, named in the bounds). Leave changes
in the working tree (committed or not); the trusted collector makes the
patch after the run and squashes the changes into one commit under the
automation identity. The diff is capped at **1 MiB and 50 files**.
At check, the gate refuses patches that touch the boundary fence —
the bounds' `protected` globs (for this repository: `.gitlab-ci.yml`,
`.gitlab/**`, `.github/**`, the safe-outputs/bounds/trust sources and
launcher scripts, `docs/architecture.md`, `docs/ADRs/**`, `infra/**`),
plus engine-protected paths such as `.git*`, top-level dot-folders and
manifests. The set is the deployer's to own; a deployer editing their
bounds edits this fence.

The host-side publisher pushes the fork and opens the MR with a fork-scoped token
routed by the engine's role bindings. The credentials are scoped to
that job's environment so the supervisor job never holds them. No
credential in the loop merges anything.

MRs merge through human review. Boundary content merges only with
the owner's explicit approval; check the final SHA against the
deployer's trust policy. The path deny list refuses obvious fence-touching diffs; review
must still consider what an allowed diff does or asks the reviewer to
do. Draft status is a review state, not an execution control. Until
fork-CI settings are switched off (the parent's `ci_allow_fork_pipelines_to_run_in_parent_project` and
the fork's `builds_access_level`, documented with the deployer's
trust config),
allowed build/test files in a proposed patch can execute before review.

---

*Restructured with [LLM assistance](https://github.com/cgwalters/#llms).*
