---
title: Getting started
description: What this repo is, and the honest paths to an environment today
---

# Getting started

This repository is forge-agent-infra, an open, fenced agent runtime.
See [architecture](architecture.md) for the design,
[usage](usage.md) for deploying and using it, and
[the story](architecture.md#the-story) for why it exists.

## Status, honestly

- The **CI gate** works: every push re-proves the engine
  (fmt/clippy/test).
- The **dispatch lane** (issue → pipeline → agent → gated publish)
  is proven end to end on the reference deployment the engine was
  generalized from; it is deployment wiring, not part of this
  repository. What you can verify yourself below is the engine build
  and the run lifecycle.

## What works today: build and run the engine yourself

If you only want the `lrd` CLI, run it in a container — the same
image the VM bootstrap uses:

```console
$ podman pull ghcr.io/cgwalters-forge/forge-agent-infra:latest
$ podman run --rm ghcr.io/cgwalters-forge/forge-agent-infra:latest version
```

or build from source with `cargo build --release` if you want the
exact revision you check out.

You need a checkout of this repo, and:

- a GCP project you control, with the compute / network / DNS /
  registry / secret APIs enabled and under an org policy ceiling
  you're allowed to use (the sandbox *is* the project — deleting it
  tears the run world down),
- an approved **inference endpoint** and its credential in the
  secret store the appliance can read (the guest never holds it),
- a **forge-scoped publisher token** (the publisher is the only thing
  holding forge write access; the agent never does),
- **OpenTofu** (or Terraform) and **git**.

The engine cycles the same three steps for any run: resolve the spec,
provision a disposable VM + appliance, tear it down cleanly:

```console
$ cargo build --release     # binary at target/release/lrd
$ target/release/lrd resolve environments/ssh-poc.ncl --run-id my-run
$ target/release/lrd policy-limits environments/ssh-poc.ncl --run-id my-run \
    --target-repo your-group/your-repo
$ target/release/lrd run environments/ssh-poc.ncl --run-id my-run
$ target/release/lrd attach my-run     # interactive SSH seat on the guest
$ target/release/lrd outputs my-run    # fetch + validate the safe-outputs JSONL
$ target/release/lrd destroy my-run    # tofu destroy + lock release
```

`resolve` validates the spec against the engine's contracts (the
resolver refuses what the bounds refuse); `policy-limits` prints the
policy your `outputs.targets` compile to. Run IDs: 1–16 lowercase
DNS-label characters, no leading/trailing hyphen; they prefix every
cloud resource.

From the moment the run starts, the agent works inside the fence and
**never writes to your forge**; it emits proposals, the credential-free
gate refuses bad batches, and a trusted publisher applies what passed:
comments publish directly, merge requests open as drafts for human
review. See [architecture](architecture.md) and the
[safe-outputs reference](safe-outputs-reference.md) for the mechanics
and the quotas.

## Where to go next

- [usage guide](usage.md) — deploying the engine: environment spec,
  dispatch, reading outputs, the deployer's trust boundary.
- [architecture](architecture.md) — the design, the two planes, the
  egress and safe-outputs machinery.
- [safe-outputs reference](safe-outputs-reference.md) — the proposal
  vocabulary, format limits, and refusal rules.
- [glossary](glossary.md) — the vocabulary used throughout.

This repository holds the engine (`crates/`), the design and its
contracts (`docs/`), and the reference infrastructure
implementation (`infra/`) — the wiring that runs it is deployment
configuration, not engine code.
