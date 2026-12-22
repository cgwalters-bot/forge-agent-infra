---
title: "NUMBER. TITLE"
status: Accepted  # Valid values: Proposed, Accepted, Deprecated, Superseded
relates_to:
  - doc-name  # filename without .md, from docs/
topics:
  - topic-tag
---

# NUMBER. TITLE

Date: YYYY-MM-DD

## Status

{Proposed | Accepted | Deprecated | Superseded}

<!-- ADRs are point-in-time records, but not fully frozen after acceptance.
     Minor annotations are welcome: cross-references to related ADRs, short
     notes linking to newer decisions, or clarifying remarks. However, do not
     substantially rewrite the Context, Decision, or Consequences sections. If
     the decision itself needs to change, write a new ADR that supersedes this
     one. For evolving design narrative, use the design doc; for the current
     state, see the project's roadmap and status docs. -->

## Context

What is the issue that we're seeing that motivates this decision or change?

_Close the Context with one sentence stating what this ADR aims to achieve
(e.g., "This ADR aims to ..."). The reader needs it before the Options,
because Options are judged against it._

_When describing current behavior, verify it against the code at a commit SHA
(reading `main` is fine; record its SHA). Describe it here in plain language and
link the MR, issue, or ADR that introduced it; the file or function evidence
goes in the MR description, not as code permalinks (`blob/<sha>/…`).)_

## Options

_Optional. Include only when there are genuine alternatives worth documenting.
For Accepted ADRs, include only if the rejected alternatives add useful
context. If the decision is obvious, skip this section._

## Decision

What is the change that we're proposing and/or doing?

_Open with the choice and its purpose in one line ("We adopt X to do Y"),
before any mechanics._

## Consequences

What becomes easier or more difficult to do because of this change?
