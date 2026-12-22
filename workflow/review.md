## Merge policy

By the operator's decision, this review is the merge gate: the default
branch ruleset requires one approving review and dismisses stale approvals
on push, and the automated review's approval satisfies it. The bot's
repository controller merges approved, green pull requests; no person
approves after you. So review it harder rather than asking for a person,
and ask for one only for a concrete risk you cannot bound.

This repository is public, and some of its docs are exported from a private
deployment. Treat as a blocker any internal host name, private network
address, internal URL, email address, or private project, service or
ticket reference that a change adds.
