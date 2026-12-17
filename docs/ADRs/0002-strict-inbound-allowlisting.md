---
title: "2. Strict inbound allowlisting"
status: Accepted
relates_to:
  - architecture
topics:
  - security
  - networking
  - gcp
---

# 2. Strict inbound allowlisting

Date: 2026-12-02

## Status

Accepted

> Re-authored for the public export: audit commit references and
> campaign annotations were genericized. The contract and the rule
> table's shape are unchanged; the names in the table are the
> reference deployment's.

## Context

The egress side of every environment is the design's celebrated
property: default-deny, L7-allowlisted through the appliance, DNS
fail-closed. The ingress side *complied in practice* — a 2026-12-02
audit found every inbound path in the project's infrastructure
configuration to be an explicitly source-scoped firewall rule, and no
`0.0.0.0/0` or `::/0` source range anywhere — but it complied as an
*implicit* property: nothing stated it as a baseline, so nothing would
catch a regression (a new open listener or a wide source range would
pass review silently). This ADR aims to make the inbound posture an
explicit, reviewable contract with the compliant state on record.

## Options

Recording the rule as a repository-conventions bullet — rejected:
this is an architecture/security decision with point-in-time context
and consequences, exactly what ADR-0001 exists for, not a
workflow convention.

## Decision

We require every inbound connection path in this project's
infrastructure to be an explicitly source-scoped firewall rule — an
identity-aware proxy range or a named network tag — never a
default-open listener, never a `0.0.0.0/0`/`::/0` source — and the
cloud's default-deny ingress stays the posture, so **the complete
inbound surface remains enumerable**: the set of allow rules IS the
inbound contract.

- A new ingress rule states its source and why.
- Port-scope wherever the protocol allows.
- The one deliberate exception is named here rather than left to be
  rediscovered: **dev→target allows all ports/protocols** (the
  kernel-test loop needs arbitrary ports — serial-over-TCP, kexec
  harness channels); it is source-scoped to the dev tag (same trust
  domain), and the subjects are identity-less and internet-dead, so
  the blast radius is the run's own test subject.

Audited compliant as of 2026-12-02 — the complete inbound surface is
three rules:

| Rule | Source | Ports |
|---|---|---|
| `iap_ssh` | the cloud's identity-aware-proxy TCP-forwarding range only | 22/tcp |
| `dev_to_appliance_proxy` | dev tag | 53, 3128, 4000/tcp + 53/udp |
| `dev_to_target` | dev tag | all (the named exception) |

Annotated 2026-12-03 (annotate, not rewrite; the audit date froze the
table above): the surface gains a fourth rule, **`dev_to_subject`** —
dev tag source, no target tag (the only shape an identity-less,
tag-less agent-created subject matches), destination-scoped to the
run's dev subnet, 22/tcp — the SSH path to subjects the in-guest
launcher creates without network tags (the launcher role deliberately
lacks `setTags`, and the tag-gated `dev_to_target` cannot match
them). It keeps this ADR's contract: source-scoped (the dev tag, same
trust domain as its siblings), port-scoped to the session port,
stated here with its why.

## Consequences

Easier: reviewing a firewall change becomes checking it against this
ADR (does it state a source? is it port-scoped if the protocol
allows?); regressions of the "just open it to 0.0.0.0/0" class have a
named document to be caught against; the dev→target exception is
owned, not a gap someone finds later. Harder/costs: every new ingress
need carries a justification obligation, and the audit is manual
today — a mechanical guard (a plan-time check refusing ingress rules
without a scoped source) is a natural follow-up this ADR legitimizes
but does not require. Scope note: this binds this repository's
infrastructure configuration; runner hosts provisioned by other
modules are governed by their own repositories.
