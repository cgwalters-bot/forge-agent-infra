---
title: "3. Strict egress via the appliance"
status: Accepted
relates_to:
  - architecture
  - 0002-strict-inbound-allowlisting
topics:
  - security
  - networking
  - gcp
---

# 3. Strict egress via the appliance

Date: 2026-12-03

## Status

Accepted

> Re-authored for the public export: internal audit narrative
> (commits, review rounds, issue numbers) and deployment-specific
> allowlist rows were removed; the contract, the entry discipline,
> and the honest residuals are unchanged.

## Context

ADR-0002 made the inbound posture an explicit contract because it
complied only implicitly. Egress is the mirror image with the
polarity reversed: the property is the design's headline —
default-deny, L7-allowlisted through the appliance, DNS fail-closed —
and it is genuinely enforced, but **scattered**: the allowlist and its
subdomain invariant live in the appliance bootstrap
(`crates/lrd/src/bootstrap/appliance.rs`), the NAT scope and
DNS-suppression policy in the infrastructure configuration
(`infra/ssh-poc/`), the client wiring in the dev bootstrap, and the
rationale in [architecture.md](../architecture.md). No single
statement exists that a change can be checked against — the exact
asymmetry ADR-0002 fixed for ingress. This ADR aims to state the
egress posture as an explicit, checkable contract — closing the
asymmetry with ADR-0002 — with the enforced state and the honest
residuals on record separately.

## Options

- Record one combined network contract later, together with the
  planned gateway-topology work — rejected: the per-run shape is
  enforced *today* and egress changes are reviewed against it now;
  the topology work gets its own ADR and supersedes what it must.
- A repository-conventions bullet — rejected for the same reason
  ADR-0002 rejected it: this is a point-in-time architecture and
  security decision, not a workflow convention.

## Decision

We adopt the egress contract: **untrusted seats reach the exterior
world only through the appliance's L7 proxy; everything else is dark
or fail-closed; every widening is an exact, justified hostname.**
Stated as checkable rules:

1. **Internet egress exists only through the appliance's L7 proxy.**
   The appliance subnet is the sole NAT user and no component has an
   external IP. The proxy (squid) enforces a destination allowlist,
   methods GET/HEAD/CONNECT only, ports 80/443 (CONNECT only to 443),
   refusals ordered before the single allow rule so nothing can
   shadow it, private/loopback/link-local destinations refused even
   for allowed names (an SSRF guard), and IP-literal destinations
   denied structurally (they cannot match a domain ACL). `via` off,
   `forwarded_for` deleted.
2. **DNS resolves only via the appliance, fail-closed.** The dev
   VM's `resolv.conf` points at the appliance; the appliance's
   resolver (dnsmasq) is `no-resolv` and refuses external recursion —
   unknown names return REFUSED/SERVFAIL, never a forwarded answer;
   and the VPC's outbound server policy (forwarding to a reserved
   dead address, query-logged) closes the cloud metadata resolver for
   every VM in the network, all record types and transports. That
   last piece is the enforcement that holds even for a compromised
   guest that rewrites its own `resolv.conf` — in-guest files are
   untrusted config by design. Accepted trade: the policy also
   disables private DNS zones in the run VPC; nothing there uses
   them (the appliance answers every internal name the environment
   needs). The acceptance criterion is denial of any external
   resolution from anywhere in the environment, not detection.
3. **The cloud-API channel is private access — the one documented
   exception, with its own scope.** The dev and appliance subnets
   reach the cloud provider's APIs through private access (Private
   Google Access on GCP); the appliance's resolver pins the
   API hostnames to the private VIP, and the dev VM's `no_proxy`
   keeps those names off the proxy, so the channel is: image and
   input pulls riding private access with the attached identity's
   reader-only token, and the appliance's secret fetches. The
   in-guest launcher's compute path is deliberately NOT part of
   this exception: the compute API is an exact hostname in the proxy
   allowlist — not a wildcard, not a `no_proxy` entry — so the
   legitimate tooling path rides the proxy and its audit.
4. **The subnets are dark by construction; subjects are dark by
   firewall.** The dev subnet has no NAT and no external IP; the
   test subject's darkness is additionally enforced by explicit
   EGRESS deny rules (all protocols, v4 and v6) — private API access
   is blocked by firewall, not just by lack of NAT. Test subjects
   get less than the dev VM: no identity, no proxy, no DNS, no
   inference. Annotated 2026-12-02 (a later hardening pass): the
   network's implied allow-egress was replaced by a network-wide
   deny-all-egress plus dev-tag carve-outs, so dev-to-appliance
   reachability is firewall-enforced, and any VM that is neither the
   dev VM nor the appliance is fully dark, tagged or not.
5. **New egress needs land as exact hostnames with a stated why.**
   The unit of grant is the narrowest name that serves the need — an
   exact hostname where one host serves it, a leading-dot wildcard
   only when the need genuinely spans subdomains — and every entry
   carries a comment stating why; class-wide domains (e.g.
   `.googleapis.com`) and subdomain overlaps are refused.
   Enforcement: an order-independent subdomain invariant validated
   at generation time before anything is written — on the MERGED set:
   the compiled floor plus the environment spec's `egress.allowlist`
   additions, which the resolver also refuses at the spec boundary
   when they overlap the floor (the proxy daemon treats overlapping
   domain entries as fatal) — and real-daemon config parse tests over
   the rendered configs, including a negative control re-introducing
   a known-overlapping pair.

The allowlist floor is maintainer-reviewed and ships in the appliance
bootstrap; additions are strictly additive and spec-sourced (a spec
can never narrow or replace floor entries). Illustrative floor
entries — the entry set is deployment configuration; a deployment
serving different base images or mirrors adjusts it in review:

| Entry | Why (as stated beside the entry) |
|---|---|
| `.gitlab.com`, `.github.com` | forge reads (git smart-HTTP) and public-data downloads for tooling |
| `.raw.githubusercontent.com`, `.objects.githubusercontent.com`, `.release-assets.githubusercontent.com` | GitHub raw content and release assets, same tooling class |
| `.registry.npmjs.org` | the npm registry for tool package installs |
| `.crates.io` | the Rust crates registry (sparse index + crate files) |
| `.pypi.org`, `.pythonhosted.org` | the Python package index and its payload hosts |
| `.golang.org` | the Go module proxy and checksum database |
| `.rubygems.org` | the RubyGems registry (API + gem payloads) |
| `repo.maven.apache.org` | Maven Central (exact hostname; its alias would be a second exact entry) |
| `.quay.io` | the public registry carrying base container images |
| `.curl.se` | upstream tarballs named by package specs |
| `compute.googleapis.com` | the in-guest launcher's API path — exact hostname by rule 3 |

### Comparables: how other agent sandboxes scope their allowlists

Each entry cites the live documentation it was read from (recorded
Dec 3, 2026).

- **OpenAI Codex** (CLI/desktop/IDE): network is OFF by default in
  the `workspace-write` sandbox — enabling it is a boolean
  (`sandbox_workspace_write.network_access`), and an opt-in
  `features.network_proxy` then constrains enabled traffic with an
  allowlist-first domain map (`domains = { "api.openai.com" =
  "allow", ... }`, deny wins) whose shapes are exact hosts,
  `*.example.com` (subdomains only) and `**.example.com` (apex +
  subdomains); local/private destinations stay blocked by default,
  with a DNS-rebinding check before a hostname is allowed.
  <https://learn.chatgpt.com/docs/agent-approvals-security#network-access>
- **Anthropic Claude Code**: sandboxed commands have "no direct
  route out" — a local proxy checks each host against the user's
  allowed domains, which START EMPTY (`sandbox.network.allowedDomains`,
  e.g. `["github.com", "*.npmjs.org"]` — leading `*.` wildcards,
  plus `deniedDomains`); credential masking is done at that proxy
  (TLS-terminating) rather than in the sandbox.
  <https://docs.anthropic.com/en/docs/claude-code/sandboxing>
- **Daytona**: every sandbox sits behind a firewall; defaults are
  tier-based (lower tiers restricted to an "essential services" set —
  package registries, git hosts, model providers, maintained openly
  in the `daytonaio/sandbox-network-whitelist` repo; higher tiers
  default to full internet), and per-sandbox `domainAllowList` (exact
  hostnames or `*.` wildcards, no essential-services bypass) is
  enforced by a TLS-terminating egress proxy.
  <https://www.daytona.io/docs/en/network-limits>

Where this design sits: the same default-deny, single-egress-proxy,
destination-allowlist shape as all three (entry forms and overlap
semantics are rule 5's), but with a maintainer-reviewed compiled
floor plus spec-sourced additions rather than the user-filled
(Claude Code) or approval-gated (Codex) defaults — the enterprise
posture Daytona's tier policy approximates with its maintained
essential-services list.

The inference channel (the appliance's model gateway, port 4000 from
the dev tag) is not internet egress and stays owned by the trust
model's inference-channel exception (see
[architecture.md](../architecture.md)). The appliance itself is the
trusted policy tier — its own NAT reachability and public-resolver
pin are the mechanism — so this contract binds the untrusted seats
(the dev VM, test subjects, and anything else that lands on a
non-appliance subnet).

## Consequences

Easier: reviewing an egress change becomes checking it against five
rules and a stated-why table (does the entry state why? is it the
narrowest form? does it overlap an existing entry?); the
ingress/egress asymmetry is closed — both directions of the boundary
now have a numbered contract; regressions of the "just add
`.googleapis.com`" or "give the dev subnet NAT" class have a named
document to be caught against; and the lesson that a config the real
daemons reject ships nothing is contract-level enforcement rather
than incident lore.

Harder/costs: every new hostname carries a justification obligation,
and the obligation is social until a mechanical guard exists — a
natural follow-up this ADR legitimizes but does not require, in the
spirit of ADR-0002's plan-time-guard note: a check that every
allowlist entry has a why-comment and none is a class-wide domain.
The compiled floor remains one shared constant every environment
renders beneath (additions are strictly additive — a spec cannot
narrow or replace maintainer-reviewed entries), and the spec's
`egress.allowlist` additions are validated as one merged set at both
boundaries (the resolver refuses an overlapping entry at the spec
boundary; the bootstrap re-checks the merge before the proxy config
is written). Honest residual: a spec entry's why lives in the spec
file that named it — spec comments do not survive the export to
JSON, so the rendered proxy config carries provenance, not
rationale. Full per-run policy routing (a spec narrowing the floor,
capability-catalog sourcing for entries) remains future work,
recorded here as a gap, not a decision.

**Enforced policy vs residuals.** Enforced: rules 1–5 above, each
with its named mechanism. Residuals, stated as residuals so no one
reads the design's direction as current enforcement:

1. **CONNECT is an opaque tunnel.** No TLS interception in this
   slice: destination policy is hostname-level only; once a tunnel
   to an allowed host:443 exists, any bytes can ride it, and the
   method restriction binds plain HTTP. The design's
   interception-CA and QUIC/UDP-443 blocking are direction, not
   enforcement.
2. **Private cloud-API access is anonymously reachable from any VM
   on a private-access-enabled subnet.** The L7 allowlist does not
   govern this channel — a compromised dev VM reaches the cloud
   APIs regardless of the proxy (the honest boundary already stated
   in the compute-API allowlist comment); the bounds are the
   attached identity's IAM bindings (reader-only) and, for
   subjects, the egress deny. A service-perimeter tightening is
   available in the provider but unadopted in the reference
   deployment.
3. **Subject darkness is tag-scoped, and agent-launched subjects
   choose their own tags at create time** (the launcher role
   carries no `setTags`; the design intends the subject tag,
   nothing enforces it): an agent-created VM inserted without the
   target tag does not inherit the tag-scoped egress deny. The
   network-wide deny-all-egress shape (rule 4's annotation) is the
   mitigation; verify it holds in your deployment.
4. **Generated listeners.** Cloud-managed surfaces create listeners
   and firewall rules outside this repository's configuration: e.g.
   a managed-cluster substrate auto-creates per-cluster ingress
   rules (one of which opens the whole node subnet to every pod on
   every port), and internal passthrough load balancers are
   subnet-IP listeners. New egress/ingress surfaces of this class
   need ADR-0002's review coverage; the planned gateway topology
   gets its own ADR first.
5. **Allowlist discipline gaps.** Some floor entries may carry no
   stated reason (including placeholders nothing in the repo
   consumes); rule 5 is the fix: give each its why-comment or
   remove it.

Scope: this binds this repository's infrastructure configuration and
appliance bootstrap — the per-run network shape as deployed today.
Anything that moves the proxy or DNS out of the per-run appliance,
or flips the DNS policy target off the dead address, supersedes this
ADR.

---

*Drafted with LLM assistance; the enforced state was read out of the
code cited beside each rule.*
