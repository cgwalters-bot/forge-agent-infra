---
title: "6. VPC-SC service perimeters and repository-scoped registry isolation"
status: Proposed
topics:
  - security
  - credentials
  - network
---

# 6. VPC-SC service perimeters and repository-scoped registry isolation

Date: 2026-12-14

## Status

Proposed.

## Context

The reference deployment's toolchain images and ephemeral build
caches lived in the project's Artifact Registry alongside the
environment images the fenced run produces. Two facts frame this
decision:

- The guest VMs must not be able to reach anything beyond what
  their egress allowlist names, and the registry is on that list
  for artifact pulls — so read access is required from the guest.
- The pull-only identity the guest uses is narrow by design; it
  must not be able to read content the environment never staged
  for it (the family's images, the ephemeral caches themselves).

A single registry forced one of two bad choices: grant the narrow
identity access to everything in it (too broad), or split into
multiple registries and grant per-repository (too much IAM detail
to track by hand).

## Options considered

1. **One registry, one pull-only identity, broad reader role.**
   Simple; violates the narrow-identity model the fence is built
   on.
2. **One registry per class of content**, with per-repository
   IAM bindings for the narrow identity. Isolates the pull-only
   path from the rest of the registry; the IAM details grow with
   every new registry, which is the size-of-the-problem creep the
   original isolation was meant to prevent.
3. **VPC-SC perimeter (service-scoped) + repository-scoped
   isolation**, Layer 1 + Layer 2:

   - Layer 1: split the registry: one for public/curated content
     (`lrd-bootstrap`), one for the environment's own build
     artifacts (`lrd-staging`). Bind the narrow pull-only identity
     to the bootstrap registry only; narrow the staging registry
     to the classes the run is staged for.
   - Layer 2: wrap the registry(ies) in a VPC-SC service perimeter
     so traffic across service boundaries is denied by
     default, with explicit ingress rules, overriding
     project-level IAM for the perimeter members.

   The perimeter's value is that it is an outer bound above IAM:
   even a buggy or overly-broad IAM binding cannot create a path
   out, because the perimeter refuses service-to-service calls
   across it. Its cost is the one VPC-SC test/audit flow and the
   operational ceiling it imposes on any future consumer in the
   same project.

## Decision

Adopt option 3. The isolation is staged: Layer 1 lands before the
perimeter (it carries real value on its own and is cheap to verify),
and Layer 2 lands once the deployment's custom-runner cutover has
proven out, so the migration's risk profile stays narrow. Layer 1
is in place: `infra/lrd-bootstrap/main.tf` declares the
toolchain-only `lrd-bootstrap` repository, split from the private
`lrd-staging`. Layer 2 is not yet implemented.

## Consequences

- Narrow pull-only identities gain read on `lrd-bootstrap` only —
  never on `lrd-staging`, `lrd-cache` or the project-wide registry
  (`no_staging_reader = true` in `environments/narrow.ncl`). Shapes
  that need staged input repos attach a separate staging-reader
  identity instead.
- The perimeter is a floor, not a ceiling: IAM still governs what
  within the perimeter is reachable, and the egress allowlist still
  governs what leaves the project. A breach must cross two of the
  three before it carries data.
- Operations retain a single remediation lever: the perimeter and
  the registry split are both declared in the environment's IaC, so
  widening is a reviewable change, not an emergency procedure.
- Residual: a project-wide IAM mistake outside the perimeter is
  still a mistake; perimeters bound the damage, they do not
  authorize the change. Reviewers of registry-related IAM bindings
  carry the control.
