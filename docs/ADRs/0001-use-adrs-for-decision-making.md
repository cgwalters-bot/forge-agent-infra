---
title: "1. Use ADRs for decision-making"
status: Accepted
relates_to:
  - architecture
topics:
  - process
  - documentation
---

# 1. Use ADRs for decision-making

Date: 2026-12-02

## Status

Accepted

> Re-authored for the public export: references to the pre-export
> document set were genericized. The decision is unchanged.

## Context

The project's knowledge lives in the architecture document
([architecture.md](../architecture.md) — the design narrative) and in
the code and configuration it describes. What was missing is a place
for **point-in-time decisions with their context and consequences**:
the rulings an owner makes ("option A is permanent", "inbound is
strictly allowlisted") would otherwise land either in prose that later
rounds rewrite, or in comments next to the code they govern — both of
which bury the *why* and neither of which gives a reviewer a stable
artifact to check a change against. This ADR aims to give
architecture and security decisions a durable, addressable home with
a number.

## Decision

We adopt Architecture Decision Records, numbered sequentially in
`docs/ADRs/` (this file is 0001), following the MADR/Nygard shape as
practiced by
[fullsend](https://github.com/fullsend-ai/fullsend/tree/main/docs/ADRs):
Status, Context, Options (when genuine alternatives exist), Decision,
Consequences.

- An ADR records a decision **at a point in time**; it is annotated,
  never substantially rewritten — a changed decision gets a new ADR
  that supersedes the old one.
- The split of labor: **ADRs** are the decisions;
  **[architecture.md](../architecture.md)** is the living architecture
  narrative.
- Anything that would be stated as a baseline rule ("all X must be Y")
  about the system's architecture or security posture is an ADR;
  workflow conventions for agents working in this repository stay in
  `AGENTS.md`.

## Consequences

Decisions become addressable (`ADR-0002`) and reviewable — a change
that touches the thing an ADR governs can be checked against the ADR,
and an ADR's Consequences section is where the honest costs get
recorded once instead of rediscovered. The cost is one more place to
look: cold-start readers should read `AGENTS.md` (conventions) → this
ADR (decision process) → [architecture.md](../architecture.md) (the
architecture) in that order.
