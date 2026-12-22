---
title: Glossary
description: The project's vocabulary, defined once
---

# Glossary

The terms this project's docs use, in dependency order. Link here
on first use; keep definitions short and point at the real docs.

**dispatch** — one pipeline run of a task: provision → session →
teardown → apply. See [usage.md](usage.md).

**run ID** — the dispatch's name and the prefix of everything it
creates (`lrd-<run-id>-vm` …). One to sixteen characters, lowercase
letters/digits/hyphens, starting and ending with a letter or digit
(`first-run` is fine; `-run-` and `MyFirstRun` are refused).

**dev VM** — the run's workstation: a VM the agent works in, with
a build toolchain, unprivileged seat, and no in-seat secrets by
default. See [architecture](architecture.md#runner-classes).

**seat** — the unprivileged user the agent session runs as on the
dev VM (`agent` by default): the KVM and rootless-podman groups,
no sudo.

**appliance** — the run's trusted control tier (the design doc's
*control VM*): the only *secret* holder in the run's VMs (the
inference key), the egress proxy, the inference gateway. Not the
separate runner control VM `lrd-runner-vm`, which lives outside
the per-run environments. A trusted tier; trusts nothing in the
VMs.

**staged checkout** — the copy of the input repositories the
dispatch materializes on the dev VM (the stage-source step pulls
them into the seat's working tree), which the task tells the agent
to work in.

**WIF** — workload identity federation: a forge CI job's OIDC
token exchanged for short-lived cloud credentials. Pools are pinned
to the protected default branch with eligible pipeline sources.

**homegit** — a developer-owned config repo (prompts, skills,
tool preferences) a dispatch can stage onto the dev VM. An input,
never an authority: it cannot widen egress or grants.

**safe-outputs** — the write discipline: the agent never writes to
the forge. It emits a JSONL of *proposals* (comments, a draft MR);
a credential-free gate checks them against caller-owned bounds; a
trusted applier publishes what passed (comments directly, an MR as
a draft for human review). See
[safe-outputs reference](safe-outputs-reference.md).

**proving run** — a recorded end-to-end dispatch kept as evidence:
its trace, artifacts, and numbers become the instructions the next
run executes.

**the gate** — the credential-free check of the proposal JSONL
against the bounds (caps, target allowlists, patch size), run by
the pinned agentic-job binary.

**the engine** — that binary: [agentic-job](https://github.com/cgwalters-forge/agentic-job),
release-pinned and sha256-checked in CI. It gates and applies.

**bounds** — the checked-in per-repo policy file
(`.gitlab/agentic-job/bounds.toml`) the gate enforces: what may be
proposed, to where, how much.

**the fork** — the bot-owned fork a merge-request proposal pushes
its branch to (named in the bounds as `push_repo`); the draft MR
opens from there into the target repo.

**sol** — a standing adversarial-reviewer pass (an LLM agent
persona) used for architecture and security reviews; its findings are
recorded alongside the decisions they govern (see `docs/ADRs/`).

**reaper** — the teardown-side sweep that deletes the run's
agent-created cloud resources so they die with the run: the subject
namespace the vm-launcher role grants, which sits outside tf state
and which `tofu destroy` never touches.

---

*Drafted with [LLM assistance](https://github.com/cgwalters/#llms).*
