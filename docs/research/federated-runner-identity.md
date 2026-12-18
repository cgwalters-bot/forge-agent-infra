# Federated identity for a self-hosted CI runner

Status: research note (2026-12-18), public vendor sources only. Not a
design decision — see [ADRs](../ADRs/) for what the engine has decided.
This file summarizes how the pieces compose when a CI runner authenticates
to a cloud API with short-lived, job-scoped credentials, and it records
where the authorization decision lives. Read it together with the
[architecture](../architecture.md); its untrusted guest VM (the dev
seat) is the reference workload.

## The mechanism, end to end

A federated CI job is authenticated in four steps, from outside in:

1. **Issue.** The forge (GitHub Actions, GitLab CI) mints a short-lived
   OIDC/JWT for a job that asks for it. GitHub: `permissions: { id-token:
   write }`; GitLab: `id_tokens: { NAME: { aud: ... } }`. The token proves
   who ran the job
   (repo, ref, actor, workflow); it is not a cloud credential.

2. **Admit.** The cloud provider's *workload identity pool provider*
   exchanges the token for a federated token. The pool declares one IdP
   issuer; the provider carries an **attribute condition** — a CEL rule that
   must evaluate true for the credential to be accepted at all:

   > "An *attribute condition* is a CEL expression that can check assertion
   > attributes and target attributes. If the attribute condition evaluates
   > to `true` for a given credential, the credential is accepted.
   > Otherwise, the credential is rejected."

   This is the tenant gate — it exists to stop confused-deputy attacks, and
   both major vendors require (or at least strongly recommend) such a
   condition. GitHub: "you must define at least one condition". GCP: "Use
   the URL of the workload identity pool provider as the audience"; the
   default audience helps reduce confused-deputy risk.

3. **Map.** Attribute mapping renames and derives claims (`google.subject`
   and `attribute.*`) so that IAM can consume them. Mapping is CEL over the
   assertion; conditionals like `cond ? a : b` and `.startsWith()` are
   available. Anything needed for granting **must** be mapped — there is
   no AND across attributes at the binding layer, so conjunctions
   (branch + ref-type + pipeline source, or event + ref) are folded into
   a single derived attribute upstream in the mapping. See the GitLab
   tutorial's use of `assertion.namespace_id`, and the GitHub tutorial's
   `assertion.repository_owner`.

4. **Authorize.** With a federated token in hand, IAM decides everything.
   Three building blocks:

   - `principal://` / `principalSet://` members — with **exact match on
     one attribute** (the one-attribute limit)
   - a service-account **impersonation** binding (workloadIdentityUser on
     the SA), granting the CI job the SA's identity for one hour by default
     (an organization policy can extend that to 12 hours; tokens come
     without a refresh)
   - ordinary resource IAM binding the SA to read/write what it needs

   Direct resource access is preferred by Google where supported; see the
   "Federated identity supported services" page for the gaps (Cloud Run
   and Cloud Run functions do not support direct access and require
   impersonation; Artifact Registry has no known limitations). CI runners
   that deploy or build almost always land on impersonation.

Two operational notes recur across Google's guidance. Grant
`roles/iam.workloadIdentityUser` to a narrow `principalSet`, not to every
member of the pool ("avoid granting it to all members of the workload
identity pool"), and keep one provider per pool to avoid subject
collisions. Google's WIF overview also recommends one pool per external
environment rather than one pool for everything.

## Where the authorization decision lives

**At IAM, or nowhere.** GitHub does not ask the runner to re-validate
claims as the authorization boundary; it offers environments and branch
protection rules as the human-in-the-loop control, and says of
self-hosted runners only: they are not run in an isolated container.
GCP's confused-deputy guidance is entirely provider-side (audience +
condition). GitLab tells you to pin stable IDs in the condition. No
vendor requires the edge to make its own authorization decision; the
execution host is untrusted by design everywhere it touches cloud
credentials.

What a runner edge still does is *integrity and routing*, never
authorization: refuse a job whose claims do not match the seat it was
dispatched for (the right work for the right machine), fail fast with a
legible error when the caller asks for something the seat can never do,
and record what it decided. A buggy or malicious edge must not cause
cloud access; that is IAM's job.

## GitHub Actions vs GitLab CI, side by side

| Aspect | GitHub Actions | GitLab CI |
|---|---|---|
| Issuer | `https://token.actions.githubusercontent.com` | `https://gitlab.com` (or your instance domain) |
| Requesting scope | Job with `permissions: { id-token: write }` | Job with `id_tokens: { NAME: { aud: … } }` |
| Default audience | URL of repo owner/org (toolkit-customizable) | `aud` declared per token; instance domain if unspecified |
| Subject (`sub`) | `repo:OWNER/REPO[:ref:refs/heads/BRANCH]` \| `:pull_request` \| `:environment:NAME`; **immutable format for repos created after 2026-07-15**: `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:…` | `project_path:{group}/{project}:ref_type:{type}:ref:{branch}`; configurable via `ci_id_token_sub_claim_components` |
| Key custom claims | `repository`, `repository_id`, `repository_owner`, `repository_owner_id`, `ref`, `ref_type`, `event_name`, `actor`, `workflow_ref`, `job_workflow_ref`, `environment`, `runner_environment`, `repo_property_*` (opt-in org custom properties) | `project_id`, `project_path`, `namespace_id`, `namespace_path`, `pipeline_source`, `ref`, `ref_path`, `ref_type`, **`ref_protected`** (string `"true"/"false"`), `environment`, `environment_protected`, `deployment_tier`, `user_login`, `runner_environment`, `ci_config_ref_uri` |
| Human gate for deploy | **Environments**: required reviewers, wait timer, deployment branches ("Protected branches only"), custom protection rules (GitHub Apps), environment-scoped secrets | **Protected branches/tags** + protected environments (approval gates); `environment`/`environment_protected`/`deployment_tier` claims carry the gate |
| Branch protection visible to IAM? | No — `ref`/`ref_type` only; protection is GitHub-side metadata | Yes — the **`ref_protected`** claim exists |
| MR pipelines | `sub` carries `:pull_request` / `event_name == 'pull_request'` | `pipeline_source == 'merge_request_event'` |
| Reusable-workflow pinning | `job_workflow_ref` / `job_workflow_sha` | `ci_config_ref_uri` / `ci_config_sha` |
| Minimum cloud-side pin | condition on `repository_owner_id` (and usually `repository_id` + `ref`/`environment`); Google advises the numeric `*_id` claims over name claims, which can be reused | condition on `namespace_id` (and usually `environment`) |
| OIDC to GCP impersonation doc | google-github-actions/auth; role `roles/iam.workloadIdentityUser` | GitLab tutorial: `principalSet` + `roles/iam.workloadIdentityUser` |
| Audit attribution | `sub` + `jti` (+ `repo_property_*` for ABAC) | `user_login`, `pipeline_id`, `job_id`, `sub` |
| Self-hosted isolation note | "Workflows that run on self-hosted runners are not run in an isolated container" — treat env secrets as repo-secret grade | same reality — the runner executes job scripts with whatever the host exposes; isolate per job |

Minimum viable protected-main deploy lane:

- **GitHub**: provider condition pins `assertion.repository_owner_id ==
  'YOUR_ORG_ID' && assertion.event_name == 'push'`; the mapping sets
  `attribute.main` to `assertion.ref == 'refs/heads/main' ?
  assertion.repository_id : ''`; a
  `principalSet://…/attribute.main/<repository_id>` on the deploy SA.
  GitHub cannot express `ref_protected`; the residual is that repository
  admins can disable protection without IAM noticing — track it
  (periodic read of branch-protection settings) or use Environments.
- **GitLab**: `refs/heads/main` + `ref_protected == 'true'` +
  `pipeline_source ∈ {push, api, schedule, web}` folded into a derived
  attribute; provider condition pins the group/namespace root. The
  protected-ref claim is the reason the GitLab lane needs no drift
  monitor for the common case.

## Mapping onto a fenced runner

A fenced runner that executes agent workloads — disposable per-job VMs,
untrusted by default, outputs leaving only as reviewed proposals — uses
federated identity at three tiers:

| Tier | Caller | Credential it may hold |
|---|---|---|
| Agent seat (the per-job VM) | the agent process | **none.** No SA attached, no `id-token: write`, no cloud reach; outputs leave as bounds-checked proposals |
| Trusted CI lane (build, release) | the runner/CI job doing provisioning or artifact handling | short-lived SA token minted by impersonation, scoped (e.g. artifact-registry writer on one repo); admitted only on protected main/environment, folded into a derived attribute |
| Publisher (after the human gate) | the host-side step that applies reviewed proposals | same lane, narrower still; holds the forge-scoped apply token; if it needs cloud access, through the same environment-pinned principalSet, never broader |

No SA with any meaningful width of write permission ever exists for the
guest workload. The tiers are granted by separate bindings and folded
conjunctions; widening any lane is a reviewed change to the pool's
attribute mapping, not to the runner.

## Sources

Fetched 2026-12-18; page anchors change — treat them as orientation,
not permalinks.

- Google Cloud IAM, Workload Identity Federation:
  <https://docs.cloud.google.com/iam/docs/workload-identity-federation>
- GCP: Workload Identity Federation with deployment pipelines:
  <https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines>
- GCP: Best practices for Workload Identity Federation:
  <https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation>
- GCP: Federated identity supported services:
  <https://docs.cloud.google.com/iam/docs/federated-identity-supported-services>
- GCP: Creating short-lived service account credentials:
  <https://docs.cloud.google.com/iam/docs/creating-short-lived-service-account-credentials>
- GitHub Actions OIDC reference:
  <https://docs.github.com/en/actions/reference/security/oidc>
- GitHub: OpenID Connect and Google Cloud Platform:
  <https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-google-cloud-platform>
- GitHub: Deployments and environments:
  <https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments>
- GitLab: ID token authentication: <https://docs.gitlab.com/ci/secrets/id_token_authentication/>
- GitLab: Google Cloud (workload identity): <https://docs.gitlab.com/ci/cloud_services/google_cloud/>
- HashiCorp: Dynamic provider credentials:
  <https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens>
