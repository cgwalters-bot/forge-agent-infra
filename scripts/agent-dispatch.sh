#!/usr/bin/env bash
# agent-dispatch.sh — dispatch a remote worker (agent-run) on the
# forge-agent-infra pipeline.
#
# Shell is deliberate here: this is OPERATOR tooling that runs on the
# operator's machine against the GitLab API (the AGENTS.md exception to
# "no shell for provisioning" — it provisions nothing itself; the
# compiled, tested `lrd` inside the CI job does).
#
# Why this exists: dispatching via `glab api -f "variables[X]=y"` sends
# multipart form data, which GitLab SILENTLY DROPS — the pipeline is
# created with no variables, agent-run falls through to its `when:
# manual` rule, and the pipeline shows "success" while the worker never
# ran. This script always uses a JSON body, and verifies the variables
# landed by reading them back.
set -euo pipefail

# Pure, CI-tested guard predicates (run-id collision rule). Sourced,
# not executed; see dispatch-guards.sh for why the rule exists.
source "$(dirname "${BASH_SOURCE[0]}")/dispatch-guards.sh"

# Token: glab's gitlab.com entry, else GITLAB_COM_TOKEN. Never
PROJECT_ID=REPLACE_ME_PROJECT_ID
PROJECT_PATH="REPLACE_ME_GROUP/forge-agent-infra"
API=https://gitlab.com/api/v4/projects/$PROJECT_ID
REF=main

usage() {
    cat <<EOF
Usage: $0 RUN_ID (--task TASK | --task-file FILE) [--provision]
                   [--mr IID | --issue IID | --jira KEY] [--project PATH]
                   [--homegit URL] [--homegit-ref REF] [--ssh-key FILE]
                   [--repo PATH]... [--build-env PROFILE [--build-env-layer]] [--no-target]
                   [--spec PATH] [--model KEY] [--session-driver run|acp [--budget-min N]]
                   [--steering] [--container-auth FILE] [--propose-mr] [--gh-token]

Dispatch a remote agent worker (agent-run job) as an API pipeline.

  RUN_ID           lrd run id: lowercase RFC-1035 label, 1-16 chars,
                   no leading or trailing hyphen (must match
                   resolve.rs is_valid_run_id).
  --task TASK      The agent task text (AGENT_TASK).
  --task-file FILE Read the task text from FILE.

OUTPUT TARGET (the ruling: every dispatch posts somewhere — an MR,
an issue, or a Jira-keyed cross-reference; output that lives only in
an expiring job artifact is a defect):

  --mr IID         Post the run's proposals as comments on that MR
                   of the dispatching project (AGENT_MERGE_REQUEST_IID).
  --issue IID      Post as comments on that issue of the dispatching
                   project (AGENT_TARGET_ISSUE), or — with --project —
                   of that project (adds AGENT_TARGET_PROJECT): the
                   existing-issue twin of --jira's cross-project
                   shape. A cross-project issue target needs the
                   apply job's per-target note credential
                   (SAFE_OUTPUTS_TOKEN is scoped to this project's
                   namespace and cannot post to another project; see
                   the credential routing in .gitlab-ci.yml's
                   dispatch job's host-side publisher).
  --jira KEY       Create a NEW GitLab issue titled "[KEY] agent run
                   <run-id>" whose body links the Jira
                   (https://issues.example.com/browse/KEY) and post
                   there (AGENT_TARGET_ISSUE). The Jira itself is only
                   LINKED, not written — there is no Jira integration
                   yet; a human (or a future integration) carries the
                   link back. The issue is created in the dispatching
                   project unless --project names another one (e.g. a
                   midstream fork under users/<user>/...).
  (default)        Create an issue in the dispatching project titled
                   "agent run <run-id> <task-first-50-chars>" and post
                   there. Every dispatch lands somewhere by default.
  --no-target      Deliberate escape hatch for pure scratch/
                   experimental runs: dispatch with no posting target;
                   output lands ONLY in the 1-week job artifacts.
                   Named in the dispatch output, and AGENT_NO_TARGET=1
                   tells the job this was a deliberate choice.
  --propose-mr     Merge-request proposal mode (issue #15): sets
                   AGENT_PROPOSE_MR=1 — a branch-kind policy and the
                   patch producer, so a create_pull_request proposal
                   opens a DRAFT merge request from the bot fork the
                   bounds name (a human reviews and merges). Requires
                   --provision and an issue/default target (not --mr,
                   not --project, not --no-target): the patch is
                   against the dispatching repo and the MR opens in
                   it. The run still may post comments instead; the
                   proposal is the agent's choice within the bounds.
                   NOTE: the job's publisher (the dispatch job's host-side publisher)
                   requires the fork-push credentials
                   (SAFE_OUTPUTS_PUSH_TOKEN +
                   SAFE_OUTPUTS_PUSH_ACTOR_ID, set on the project,
                   environment-scoped to that job) and fails closed
                   without them; the offline proof is the
                   safe-outputs gate.
  --provision      Also set LRD_PROVISION=true (default: left off, so
                   the agent-run job stays manual — the dispatch
                   pipeline still gets created and is visible, but
                   nothing provisions until you opt in).
  --homegit URL    Materialize this developer-owned config repo
                   (AGENT_HOMEGIT_URL) on the dev VM before the agent
                   runs. Must be an https URL on an allowlisted forge
                   (gitlab.com or github.com — the squid-allowlisted
                   hosts). NO SECRETS in the repo, ever — the run
                   hard-fails on secret-shaped files (.env, *.pem,
                   id_rsa*, ...).
  --homegit-ref REF  Optional branch/tag/SHA (AGENT_HOMEGIT_REF);
                   default is the repo's default branch HEAD, and the
                   resolved commit SHA is recorded in the run
                   (pinned, not floating).
  --ssh-key FILE   Provision this PUBLIC key (a .pub file) into the
                   dev VM's ssh-keys metadata alongside the CI key
                   (AGENT_COORDINATOR_SSH_KEY), so \`lrd attach RUN_ID\`
                   from THIS machine works with the matching private
                   key. Trust: it grants root SSH on the run's VM to
                   whoever holds the private half — the same grant
                   the CI's own key makes, and a public key is not a
                   secret. Attach also needs IAP-capable gcloud
                   credentials on this machine (operator-grade
                   gcloud; see docs/dispatch-reference.md).

INPUT REPOS (staged working trees, the midstream-clones design):

  --repo PATH      Stage this repo's working tree onto the dev VM at
                   ~/src/<class>/<project> (AGENT_REPOS; repeatable).
                   PATH resolves to a full gitlab.com project path:
                   a relative path is resolved against the hub group
                   (upstream/example-project → REPLACE_ME_GROUP/
                   upstream/example-project); paths already rooted
                   resolve against the target namespace when
                   --project is given, else the hub group. The CI job
                   clones each repo on the trusted side (job token),
                   pushes it as a digest-pinned OCI image to the
                   staging registry, and the VM materializes it with
                   its own staging-reader SA — no forge credential
                   reaches the guest. Without --repo, exactly today's
                   behavior: only this repo's checkout is staged (at
                   ~/forge-agent-infra). Anything NOT declared is
                   fetch-only for the worker (appliance proxy, no
                   build toolchain guarantee).

ENVIRONMENT SPEC (which .ncl the run provisions):

  --spec PATH      Select the environment spec for this run
                   (AGENT_SPEC): a repo-relative .ncl path that must
                   EXIST on origin/main (checked here, before the
                   pipeline exists — the dispatch pipeline checks out
                   main, so a branch-only spec would fail the job
                   after creation). The job re-validates shape and
                   existence against its checkout. Default (no flag):
                   the checked-in environments/ssh-poc.ncl — the
                   capability stays spec-authoritative, so e.g. the
                   vm-launch proving spec
                   (environments/vm-launch.ncl) is only ever selected
                   per dispatched run, never flipped as the repo
                   default.

BUILD ENVIRONMENT (cached toolchain layers, capability-components §2):

  --build-env PROFILE
                   Materialize this toolchain profile on the dev VM
                   before the agent runs. PROFILE must name an entry
                   in the checked-in catalog
                   (environments/build-envs.toml) — closed-world,
                   operator-owned: an uncatalogued profile is
                   refused HERE, and again in the CI job. Seeded
                   profiles: c-basic, c-bubblewrap, c-example.
                   DEFAULT (VM-native): the profile's package list
                   is forwarded as the AGENT_TOOLS variable and the
                   VM installs it with its OWN dnf from RHUI
                   (rhui.googlecloud.com) — the repos are the VM's
                   own, so the distro is correct by construction;
                   no OCI layer, no digest, no distro skew. The
                   trade-off is the per-run dnf cost (~2 min with
                   warm RHUI metadata) — acceptable for proving
                   runs; the layer path below exists to cache it
                   away later.
  --build-env-layer
                   OPT-IN optimization (requires --build-env):
                   realize the profile as the cached OCI layer
                   (content-keyed; the CI build-env-push job builds
                   it once per package-list change) and have the VM
                   install the carried RPMs locally. The cold-dnf
                   cost is paid once per content key — but the
                   closure is resolved in CI against a base image,
                   which is where the distro-skew risk lives
                   (a past run). Until a layer proving run is
                   recorded, VM-native is the default.

SESSION DRIVER (how the CI job drives the opencode session —
transparent to the agent: same seat, same task, same outputs):

  --session-driver run|acp
                    Select the dispatch job's driver
                    (AGENT_SESSION_DRIVER; a closed set, refused
                    here before any network call — the --build-env
                    closed-world discipline). "run" (the default)
                    is today's one-shot \`opencode run\` over
                    iap-ssh; "acp" drives \`opencode acp\` through
                    \`lrd acp-session\` — the deadline-aware ACP
                    client that wraps the session up (wrap-up
                    notice, hand-back prompt, hard stop) instead
                    of letting the CI timeout kill the line
                    mid-flight and lose the collection. The run
                    default forwards NOTHING — the job's own
                    checked-in default applies, keeping the
                    variable set minimal; only an explicit "acp"
                    rides the dispatch as a pipeline variable.
  --budget-min N
                    The ACP driver's accelerated clock
                    (AGENT_SESSION_BUDGET_MIN): the session's
                    budget in minutes from start, replacing the
                    job-clock deadline. Requires --session-driver
                    acp (the run arm has no budget — the job's own
                    clock applies). The hand-back lead is a fixed
                    10 minutes, so a budget of 10 or less fires
                    the cancel rung at session start — the whole
                    deadline choreography at once, the canary
                    shape, with NO work window for the task turn;
                    and a budget above the job's 3h timeout is
                    pointless (the CI timeout wins first). The
                    closing sequence stays on the job's own clock
                    either way: the override accelerates the
                    session, never the collection.
  --steering       Opt the ACP session into the steering relay
                    (AGENT_SESSION_STEERING=1; attach.md §5.4): the
                    the ACP driver polls the run's issue and
                    delivers operator notes as untrusted prompt data
                    into the running turn (at most 10 notes, 8 000
                    characters each, refused whole otherwise).
                    Requires --session-driver acp (the run arm has no
                    session to steer) and an issue-shaped target (the
                    default, --issue, or --jira — not --mr/--no-target:
                    the relay polls the run's issue). Off when unset.

CONTAINER PULL CREDENTIALS (registry.redhat.io and other authed
registries):

  --container-auth FILE
                    Install this podman auth.json on the dev VM as
                    /root/.config/containers/auth.json (mode 0600)
                    BEFORE the build-env layer and the agent run, so
                    \`podman pull registry.redhat.io/...\` works. The
                    file must be the podman authfile shape
                    ({"auths": {"registry.redhat.io": {...}}}); it is
                    validated here and refused if not. Forwarded as
                    the AGENT_CONTAINER_AUTH_JSON pipeline variable
                    and delivered over the iap-ssh stdin channel —
                    never in argv or logs. This is a NEW credential
                    class (a REGISTRY credential, not a forge
                    credential): anything on the VM can read the
                    value, so scope it pull-only (a registry service
                    account token, not your Red Hat account password)
                    and prefer short-lived tokens. Alternatively, a
                    masked project CI variable CONTAINER_AUTH_JSON
                    applies to every dispatch.

GITHUB API ACCESS (public data, quota only):

  --gh-token        Forward the project's GH_TOKEN CI variable
                    (masked + protected, set at project level) onto
                    the dev VM, so the agent's login-shell
                    environment carries \$GH_TOKEN for its own curl
                    calls (AGENT_FORWARD_GH_TOKEN=1 — a MODE flag:
                    the token VALUE never rides the dispatch, never
                    touches argv; the job reads it from the project
                    variable it already sees). Inside the fence the
                    token is usable against the egress-allowlisted
                    GitHub endpoints (the compiled squid floor
                    admits .github.com and the githubusercontent
                    domains — api.github.com included): it exists
                    for API QUOTA on public data (unauthenticated
                    GitHub is 60 req/hr; a paginated enumeration
                    needs more) and for GET-only reads. It is NOT a
                    private-read credential — private GitHub
                    material (draft advisories, private forks) is
                    not visible to it. This is the Option-A
                    fenced-credential pattern (a scoped credential
                    delivered inside the fence rather than brokered
                    per use): the opt-in keeps it out of every
                    other run. Honest residual: the file is
                    readable by the seat (that is its purpose) and
                    by root on the VM; no other principal exists
                    on the single-run VM, the root-owned 0640 mode
                    gives the seat read but never write (a
                    seat-writable profile.d file would execute in
                    every later login shell, an operator attach
                    session included), and teardown destroys the
                    file with the VM — scope the project's token
                    least-privilege, prefer short-lived tokens,
                    rotate on suspicion. Requires --provision (the
                    drop happens in the provisioned session path;
                    the phase jobs fail closed, pre-provision, if
                    the project variable is missing or malformed).

A private homegit also needs AGENT_HOMEGIT_TOKEN exported in your
environment when dispatching (a short-lived read-only PAT for the
forge) — it is forwarded as a per-dispatch pipeline variable and
rides the iap-ssh stdin channel only on the VM side, never touching
the VM's filesystem beyond the git process's environment. Note it
IS present in the dispatch process's argv-adjacent data (the JSON
body passed to curl), like any dispatch variable — the "env only"
guarantee applies to the GUEST, not the dispatching host. Honest
exposure: pipeline variables are readable by project members via
the API — use a short-lived token. Public repos
need no token.

The script refuses to dispatch if a pipeline with the same
AGENT_RUN_ID is already running or pending (checks recent pipelines'
variables). Prints the pipeline URL on success.
EOF
}

die() { echo "agent-dispatch: error: $*" >&2; exit 1; }

TASK="" TASK_FILE="" PROVISION=false PROPOSE_MR=false HOMEGIT_URL="" HOMEGIT_REF="" SSH_KEY_FILE=""
MR_IID="" ISSUE_IID="" JIRA_KEY="" TARGET_PROJECT="" NO_TARGET=false BUILD_ENV=""
BUILD_ENV_LAYER=false SPEC="" SESSION_MODEL="" SESSION_DRIVER="run" BUDGET_MIN="" STEERING=false
CONTAINER_AUTH_FILE="" REPOS=() FORWARD_GH_TOKEN=false
while [ $# -gt 0 ]; do
    case "$1" in
        --task) TASK="${2:-}"; shift 2 ;;
        --task-file) TASK_FILE="${2:-}"; shift 2 ;;
        --provision) PROVISION=true; shift ;;
        --propose-mr) PROPOSE_MR=true; shift ;;
        --homegit) HOMEGIT_URL="${2:-}"; shift 2 ;;
        --homegit-ref) HOMEGIT_REF="${2:-}"; shift 2 ;;
        --ssh-key) SSH_KEY_FILE="${2:-}"; shift 2 ;;
        --repo) REPOS+=("${2:-}"); shift 2 ;;
        --build-env) BUILD_ENV="${2:-}"; shift 2 ;;
        --build-env-layer) BUILD_ENV_LAYER=true; shift ;;
        --spec) SPEC="${2:-}"; shift 2 ;;
        --model) SESSION_MODEL="${2:-}"; shift 2 ;;
        --session-driver) SESSION_DRIVER="${2:-}"; shift 2 ;;
        --steering) STEERING=true; shift ;;
        --budget-min) BUDGET_MIN="${2:-}"; shift 2 ;;
        --container-auth) CONTAINER_AUTH_FILE="${2:-}"; shift 2 ;;
        --gh-token) FORWARD_GH_TOKEN=true; shift ;;
        --mr) MR_IID="${2:-}"; shift 2 ;;
        --issue) ISSUE_IID="${2:-}"; shift 2 ;;
        --jira) JIRA_KEY="${2:-}"; shift 2 ;;
        --project) TARGET_PROJECT="${2:-}"; shift 2 ;;
        --no-target) NO_TARGET=true; shift ;;
        --help|-h) usage; exit 0 ;;
        -*) die "unknown option $1 (see --help)" ;;
        *) if [ -z "${RUN_ID:-}" ]; then RUN_ID="$1"; shift; else die "unexpected argument $1"; fi ;;
    esac
done
[ -n "${RUN_ID:-}" ] || { usage >&2; exit 1; }
if [ -z "$TASK" ] && [ -n "$TASK_FILE" ]; then
    [ -f "$TASK_FILE" ] || die "--task-file not found: $TASK_FILE"
    TASK=$(cat "$TASK_FILE")
fi
[ -n "$TASK" ] || die "a task is required (--task or --task-file)"

# The publication contract, appended to EVERY dispatched task. The
# MR-pipeline template (.gitlab/agent-task.md) carries this inline,
# but a --task-file dispatch goes verbatim — a past run's agent
# completed the whole technical arc (build, 93 tests passing) and
# then wrote plain files to /outputs because nothing told it the
# JSONL convention exists, so the verdict never reached the target
# issue. The contract is part of the dispatch, not the task author's
# responsibility.
TASK="${TASK}

## How your work is published (required reading)

Everything else you write is EPHEMERAL — the VM, your opencode
session store, and all files under /outputs except the JSONL below
are destroyed when the run ends. The ONLY channel back to the
dispatch target (a GitLab issue or MR) is:

    /outputs/safe-outputs.jsonl

Write one JSON object per line using the gh-aw proposal vocabulary.
For reporting findings, verdicts, and summaries use add_comment:

    {"type": "add_comment", "body": "..."}

Guidelines: one proposal per distinct finding; quote specific
commands and outputs over describing them; if you found nothing
worth reporting, write a single add_comment summarizing what you
checked. There is a HARD CAP of 5 proposals per type (e.g. at most
5 add_comment lines) — consolidate related findings into fewer,
longer comments; a 6th line of a type fails the whole run at
publication. Do NOT attempt to push, write to any repository, or call
any forge API — the JSONL is validated and applied by trusted
components holding credentials you never see. Your full session
streams to the job log and is kept as an artifact, but the
publication target only receives your proposals."

# The merge-request proposal contract, appended ONLY to --propose-mr
# dispatches (issue #15): without it the agent has no way to know
# the proposal type exists — the same a past run's lesson as the block
# above (an agent that completed the work but reported it the only
# way it knew).
if [ "$PROPOSE_MR" = true ]; then
    TASK="${TASK}

## Proposing your change as a merge request (this dispatch)

This dispatch CAN publish your diff as a DRAFT merge request. If
you changed files in ~/forge-agent-infra and want that diff
reviewed and merged, add ONE line of this type to the SAME
/outputs/safe-outputs.jsonl:

    {\"type\": \"create_pull_request\", \"title\": \"...\", \"body\": \"...\"}

Rules: at most ONE create_pull_request per run (a second line of
the type fails the whole run — squash your work into one proposal);
the title is at most 128 characters and the body at most 65,000;
leave your changes in the working tree (uncommitted is fine, and
any commits you made are squashed into one) — a trusted component
makes the patch from the tree AFTER you finish, so NEVER write
patch files or try to commit-and-push yourself; the branch, the
target repository and the draft flag are NOT yours to choose — the
trusted side derives them and the merge request opens as a DRAFT a
human reviews; paths under the boundary fence (AGENTS.md,
.gitlab-ci.yml, .gitlab/, crates/lrd/src/trust.rs,
docs/architecture.md, infra/, and anything under .git* or a
top-level dot-folder) are REFUSED at validation — propose such a
change as an add_comment with the diff in the body instead, for a
human to apply; the CI workspace files (.dockerignore,
Containerfile.repo) are excluded from the patch — a change to them
never rides, so restate it as a comment if it matters; and
push_to_pull_request_branch does not exist in this loop — do not
emit it. Comments (add_comment) are still
published alongside the merge request; use them for findings the
reviewer should read first."
fi


# The coordinator SSH key: a public key file, validated single-line
# (mirrors lrd's validate_dev_ssh_public_key shape check — a newline
# could smuggle extra metadata entries). It is forwarded as the
# AGENT_COORDINATOR_SSH_KEY pipeline variable, never a secret.
SSH_KEY=""
if [ -n "$SSH_KEY_FILE" ]; then
    [ -f "$SSH_KEY_FILE" ] || die "--ssh-key not found: $SSH_KEY_FILE"
    SSH_KEY=$(cat "$SSH_KEY_FILE")
    [ -n "$SSH_KEY" ] || die "--ssh-key file is empty: $SSH_KEY_FILE"
    case "$SSH_KEY" in
        *$'\n'*|*$'\r'*|*$'\t'*) die "--ssh-key file must be a single-line OpenSSH public key (.pub file): $SSH_KEY_FILE" ;;
    esac
    echo "$SSH_KEY" | grep -Eq '^ssh-[A-Za-z0-9@.\-]+ [A-Za-z0-9+/=]+( .*)?$' \
        || die "--ssh-key file does not look like an OpenSSH public key (ssh-<type> <base64> [comment]): $SSH_KEY_FILE"
fi

# Container pull credentials (--container-auth →
# AGENT_CONTAINER_AUTH_JSON): a podman auth.json whose entries ride
# to the CI job and then onto the VM's
# /root/.config/containers/auth.json (BEFORE the build-env layer, so
# registry.redhat.io pulls work). Validated HERE — mirroring `lrd
# container-auth`'s validate_auth_json (shape: a JSON object whose
# "auths" is a non-empty object keyed by bare registry hostnames) —
# so a mangled file dies before the pipeline exists; the job side
# re-validates in Rust, closed-world on both sides of the dispatch
# boundary like --build-env. NEVER echoed: the content is a
# credential (a NEW class — a registry pull credential, not a forge
# credential; see docs/dispatch-reference.md for the honest residual).
CONTAINER_AUTH=""
if [ -n "$CONTAINER_AUTH_FILE" ]; then
    [ -f "$CONTAINER_AUTH_FILE" ] || die "--container-auth not found: $CONTAINER_AUTH_FILE"
    CONTAINER_AUTH=$(cat "$CONTAINER_AUTH_FILE")
    [ -n "$CONTAINER_AUTH" ] || die "--container-auth file is empty: $CONTAINER_AUTH_FILE"
    AUTH_REGISTRIES=$(AUTH_JSON="$CONTAINER_AUTH" python3 - <<'PYEOF'
import json, os, sys
try:
    doc = json.loads(os.environ["AUTH_JSON"])
    auths = doc.get("auths") if isinstance(doc, dict) else None
    if not isinstance(auths, dict) or not auths:
        raise ValueError('"auths" must be a non-empty object')
    for reg, entry in auths.items():
        if reg != reg.strip() or not reg or "://" in reg or any(c.isspace() for c in reg):
            raise ValueError(f"registry key {reg!r} is not a bare hostname")
        if not isinstance(entry, dict):
            raise ValueError(f"entry for {reg!r} must be an object")
    print(" ".join(sorted(auths)))
except Exception as e:
    print(f"no: {e}", file=sys.stderr)
    sys.exit(1)
PYEOF
    ) || die "--container-auth is not a podman auth.json (expected the shape {\"auths\": {\"registry.redhat.io\": {...}}}): $CONTAINER_AUTH_FILE"
    echo "agent-dispatch: container auth for: $AUTH_REGISTRIES (value never printed)" >&2
fi

# RFC-1035 label, 1-16 chars, lowercase, no leading/trailing hyphen —
# the shared predicate (scripts/dispatch-guards.sh::run_id_valid,
# mirroring lrd's is_valid_run_id in resolve.rs; the CI asserts it).
run_id_valid "$RUN_ID" \
    || die "RUN_ID '$RUN_ID' must be 1-16 chars, lowercase [a-z0-9-], not starting or ending with a hyphen"

# --- Output target (the ruling) ---
# Every dispatch must land somewhere durable — an MR, an issue, or a
# Jira-keyed cross-reference issue. A run whose output lives only in
# the 1-week job artifact is a defect; --no-target is the deliberate,
# named exception. Validated BEFORE any network call so a bad target
# costs nothing.
NFLAGS=0
[ -n "$MR_IID" ] && NFLAGS=$((NFLAGS+1))
[ -n "$ISSUE_IID" ] && NFLAGS=$((NFLAGS+1))
[ -n "$JIRA_KEY" ] && NFLAGS=$((NFLAGS+1))
[ "$NO_TARGET" = true ] && NFLAGS=$((NFLAGS+1))
[ "$NFLAGS" -le 1 ] || die "pick one output target: --mr, --issue, --jira, or --no-target (not several)"
if [ -n "$MR_IID" ]; then
    echo "$MR_IID" | grep -Eq '^[0-9]+$' || die "--mr wants an MR iid (digits only)"
fi
if [ -n "$ISSUE_IID" ]; then
    echo "$ISSUE_IID" | grep -Eq '^[0-9]+$' || die "--issue wants an issue iid (digits only)"
fi
if [ -n "$JIRA_KEY" ]; then
    # Jira project key shape: UPPERCASE letters/digits, hyphen, number
    # (e.g. PROJ-123). It becomes a CROSS-REFERENCE — the GitLab
    # issue body links https://issues.example.com/browse/KEY — not a
    # write to Jira (no Jira integration exists yet).
    echo "$JIRA_KEY" | grep -Eq '^[A-Z][A-Z0-9]*-[0-9]+$' \
        || die "--jira wants a Jira issue key like PROJ-123 (UPPERCASE-nnn)"
fi
if [ -n "$TARGET_PROJECT" ]; then
    if [ -z "$JIRA_KEY" ] && [ -z "$ISSUE_IID" ]; then
        die "--project only applies to --jira (where the cross-reference issue is created) or --issue (the target issue's project)"
    fi
    echo "$TARGET_PROJECT" | grep -Eq '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$' \
        || die "--project wants a GitLab project path like users/example-user/upstream/example-project"
    # A cross-project target must be in the note-token map (a past review
    # 4/4): an unmapped target falls to SAFE_OUTPUTS_TOKEN, which
    # cannot post cross-project — the run would spend provision and
    # session (~an hour) before dying at the first write. The map is
    # the same reviewed YAML the jobs route by; check it here, in
    # seconds. Case-folded, matching the jobs' matcher.
    if ! grep -q "NOTE_TOKEN_MAP=" .gitlab-ci.yml 2>/dev/null; then
        die "cannot read .gitlab-ci.yml from here — run the dispatch from a checkout (the note-token map check needs it)"
    fi
    MAP=$(sed -n 's/^ *NOTE_TOKEN_MAP="\(.*\)"$/\1/p' .gitlab-ci.yml | head -1)
    LOWTARGET=$(printf '%s' "$TARGET_PROJECT" | tr 'A-Z' 'a-z')
    IN_MAP=false
    for entry in $MAP; do
        [ "${entry%%=*}" = "$LOWTARGET" ] && IN_MAP=true
    done
    [ "$IN_MAP" = true ] \
        || die "--project $TARGET_PROJECT is not in the note-token map (.gitlab-ci.yml NOTE_TOKEN_MAP) — the run's notes cannot post there; add the target's entry (and its token variable) or drop --project"
fi
# The --propose-mr constraints the usage text states, enforced here
# so a confused dispatch dies in seconds, not after the run: the
# proposal is against the dispatching repo (same-project,
# issue-targeted — the dogfood issue→MR flow) and needs a real tree.
if [ "$PROPOSE_MR" = true ]; then
    [ -n "$MR_IID" ] && die "--propose-mr targets an issue (the issue→MR dogfood flow), not an MR — drop --mr or --propose-mr"
    [ "$NO_TARGET" = true ] && die "--propose-mr needs a posting target (the run issue the draft MR links back to) — drop --no-target or --propose-mr"
    [ -n "$TARGET_PROJECT" ] && die "--propose-mr is same-project only (the patch is against the dispatching repo) — drop --project or --propose-mr"
    [ "$PROVISION" = true ] || die "--propose-mr needs --provision (the sample path has no tree to patch)"
fi

# The --gh-token constraint (the --propose-mr precedent: a confused
# dispatch dies in seconds, not after a run): the token drop happens
# in the dispatch job's provisioned path only, so an opt-in
# without --provision would be a silent no-op — the flag would ride
# the pipeline and nothing would reach the seat. The acceptance line
# below is the positive-leg marker the CI flag-validation test greps
# (the dispatch dies later at the gitlab-token gate on a tokenless
# runner, PAST this check — the --container-auth test pattern).
if [ "$FORWARD_GH_TOKEN" = true ]; then
    [ "$PROVISION" = true ] || die "--gh-token needs --provision (the token drop happens in the provisioned session path; without it the opt-in would silently do nothing)"
    echo "agent-dispatch: gh-token: the project GH_TOKEN rides this dispatch (quota for public data, GET-only; Option-A fenced credential)" >&2
fi

# --- Environment spec shape (--spec → AGENT_SPEC) ---
# The shape half of the proving-run selection mechanism (work item #7
# phase 1): the capability (e.g. vm_launch) stays spec-authoritative —
# repo-reviewed .ncl content on main — and the dispatch selects AMONG
# those files, never past them. The pure predicate is shared with the
# CI job's AGENT_SPEC guard (closed-world on both sides of the
# dispatch boundary, like --build-env) and CI-tested in rust-lint;
# validating HERE, before any network call, follows the
# --container-auth precedent (a bad value dies in seconds, and the
# runner-side negative test can prove the refusal before the token
# gate). The existence-on-main check below needs the API token and
# runs later, with the --repo existence checks.
if [ -n "$SPEC" ]; then
    spec_path_valid "$SPEC" \
        || die "--spec wants a repo-relative .ncl path like environments/vm-launch.ncl, without . or .. segments (got: $SPEC)"
fi

# --- Session driver (--session-driver → AGENT_SESSION_DRIVER) ---
# Sol's LOW on the ACP canary: the driver could only be set by a
# hand-rolled pipeline API request, because this script's variable
# set was closed — the driver is a normal dispatch selection now.
# Closed-world like --build-env (the dispatch job has exactly
# two arms; a typo'd value would ride the pipeline variable and
# silently take the job's else (run) arm), but validated HERE,
# before any network call (the --spec/--container-auth precedent),
# so the refusal costs seconds. The run default forwards NOTHING:
# the job's own checked-in default (AGENT_SESSION_DRIVER: "run")
# applies — only an explicit acp selection rides the dispatch.
session_driver_valid "$SESSION_DRIVER" \
    || die "--session-driver wants run or acp (the dispatch job's closed driver set; got: $SESSION_DRIVER)"
# --model (→ AGENT_SESSION_MODEL): the session's model key.
# Closed world {glm, sol} — see dispatch-guards.sh. Unset forwards
# nothing; the job's own default (example/example/glm) applies.
if [ -n "$SESSION_MODEL" ]; then
    session_model_valid "$SESSION_MODEL" \
        || die "--model wants glm or sol (the appliance's route set; got: $SESSION_MODEL)"
fi
# --steering (→ AGENT_SESSION_STEERING): the relay's opt-in
# (attach.md §5.4). A mode knob like the driver/budget — the
# the dispatch job execs acp-session from the job's own shell,
# so the pipeline variable arrives as an environment variable with
# no .gitlab-ci.yml change; unset sends nothing and the relay is
# off (the run behaves exactly as before). acp-only and
# issue-target-only by construction — the run arm has no session
# to steer and there is no issue to poll without a target issue —
# refused here, the --budget-min precedent. Honest caveat for the
# runner-exec pivot: the shared SaaS runners pass pipeline
# variables through today; the designed runner_exec path forwards
# only an allowlist of identity facts into the guest, so the
# pivot's trust review must add this variable to its allowlist or
# the opt-in dies silently at that boundary.
if [ "$STEERING" = true ]; then
    [ "$SESSION_DRIVER" = "acp" ] \
        || die "--steering needs --session-driver acp (the run arm has no session to steer)"
    [ -z "$MR_IID" ] \
        || die "--steering with --mr has no issue to poll (the relay polls the run's issue — drop --mr or --steering)"
    [ "$NO_TARGET" != true ] \
        || die "--steering with --no-target has no issue to poll (the relay polls the run's issue — drop --no-target or --steering)"
    echo "agent-dispatch: steering relay: opt-in (AGENT_SESSION_STEERING=1; polls the run's issue, 45s cadence)" >&2
fi
# --budget-min (→ AGENT_SESSION_BUDGET_MIN): the ACP driver's
# accelerated clock, minutes from session start. acp-only by
# construction — the run arm has no budget concept, so a budget on
# a run dispatch would be a silent no-op (refused here, the same
# precedent as --build-env-layer requiring --build-env).
if [ -n "$BUDGET_MIN" ]; then
    budget_minutes_valid "$BUDGET_MIN" \
        || die "--budget-min wants a positive integer number of minutes (got: $BUDGET_MIN)"
    [ "$SESSION_DRIVER" = "acp" ] \
        || die "--budget-min needs --session-driver acp (the run arm has no session budget — the job's own clock applies)"
fi

# --- Input repos (--repo, repeatable → AGENT_REPOS) ---
# Resolved HERE, caller-side, before any network call: the job
# receives only full project paths. Relative paths resolve against
# the hub group (or the --project namespace when given). The
# resolution rule and its exists-check are the same on the caller
# side as in the job.
# Token: glab's gitlab.com entry, else GITLAB_COM_TOKEN. Never
# printed. Defined AFTER the container-auth check (which must print
# its acceptance line before any token lookup — the runner has no
# glab config and this ordering is pinned by the lint self-test)
# and before the pre-flight checks that query the API.
TOKEN="${GITLAB_COM_TOKEN:-$(awk '/gitlab\.com:/{f=1} f&&/token:/{print $2; exit}' "$HOME/Library/Application Support/glab-cli/config.yml")}"
[ -n "$TOKEN" ] || die "no gitlab.com token (glab config or GITLAB_COM_TOKEN)"
AUTH="PRIVATE-TOKEN: $TOKEN"
api() { curl -sSf -g -H "$AUTH" "$@"; }
api_json() { curl -sS -g -H "$AUTH" -H "Content-Type: application/json" "$@"; }

    # The publisher credential, confirmed here (a past review's
    # fallout): SAFE_OUTPUTS_TOKEN is environment-scoped to the
    # note-posting jobs, so the phase jobs cannot see it — the old
    # job-side presence check would always fire. This script's
    # credential CAN see it: confirm the variable exists (any scope)
    # and carry the verdict as the AGENT_PUBLISHER_TOKEN mode flag,
    # which check-propose-mr (retired) and the session's policy derivation
    # read instead of ambient visibility.
    if [ "$PROPOSE_MR" = "true" ] && ! api "https://gitlab.com/api/v4/projects/$PROJECT_ID/variables/SAFE_OUTPUTS_TOKEN" >/dev/null 2>&1 \
       && ! api "https://gitlab.com/api/v4/projects/$PROJECT_ID/variables/SAFE_OUTPUTS_TOKEN?filter[environment_scope]=agentic-job-apply" >/dev/null 2>&1; then
        die "--propose-mr needs SAFE_OUTPUTS_TOKEN on this project (the notes credential) — not found via the API; set it (scoped to agentic-job-apply and agentic-job-notes) and re-dispatch"
    fi
    if [ "$PROPOSE_MR" = "true" ]; then
        PUBLISHER_TOKEN_FLAG=1
        export PUBLISHER_TOKEN_FLAG
    fi

# --- The runner-expansion guard (issue #37's credential rung) ---
# GitLab's runner EXPANDS $VAR references inside pipeline-variable
# VALUES when it builds the job environment: a task that says
# "$GH_TOKEN" in prose delivers the RAW token into the agent's
# prompt, its process table via ps, and the unmasked agent.log —
# the trace masks the value, the tee'd log does not. bwrap-ghsa-1
# leaked exactly this way (the ps snapshot carried the raw token
# twice), and the mechanism is retroactive: a past audit's briefing
# carried the same reference, so its 1-week artifacts hold the same
# exposure. The stored AGENT_TASK is verbatim-literal (verified via
# the API) — the substitution happens at env-build, so no shell
# quoting fix can help; the task text itself must not carry the
# reference. The predicate is dispatch-guards.sh's
# task_masked_var_refs (pure, CI-tested in rust-lint); the
# sanctioned forms: name the variable BARE in prose (the GH_TOKEN in
# your login shell) and $(printenv VAR) in command examples — no
# variable-name expansion pattern matches those. The check reads
# the project's MASKED variables (Maintainer token, the same
# authority every other pre-flight here uses) so future secrets are
# covered without touching a list. FAIL-CLOSED by construction:
# an unreadable variable list, a list that exceeds one page, or an
# implausibly EMPTY masked set all die here — a credential guard's
# silence is the failure mode it exists to prevent. (Scope, stated
# honestly: project-level masked variables are the ceiling this
# list can see; the deliberately-scanned publication contracts
# contain no $-references today, and a future $-example added to
# one would refuse every dispatch until rewritten — fail-closed,
# by design.)
# One line, TWO fields: "<total-count> <masked names...>" — a single
# command substitution, so the empty-masked case cannot be eaten by
# trailing-newline stripping (a review of the night batch: the
# two-line form let the count leak into the names field and the
# nonempty check pass when the masked set was empty).
MASKED_LINE=$(api "$API/variables?per_page=100" | python3 -c '
import json, sys
try:
    vs = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(vs, list):
    sys.exit(1)
print(len(vs), " ".join(v["key"] for v in vs if v.get("masked")))
') || die "agent-dispatch: could not read the project variables for the runner-expansion guard"
MASKED_COUNT=${MASKED_LINE%% *}
MASKED_VARS=${MASKED_LINE#* }
[ "$MASKED_COUNT" -lt 100 ] \
    || die "agent-dispatch: the project carries $MASKED_COUNT pipeline variables — the guard reads one page (per_page=100); paginate the read before dispatching"
[ -n "$MASKED_VARS" ] \
    || die "agent-dispatch: the project variable list carries NO masked variables — implausible for this project (the guard would be inert); refusing rather than trusting a broken view (glab api projects/$PROJECT_ID/variables is the authoritative list)"
TASK_LEAKS=$(task_masked_var_refs "$TASK" $MASKED_VARS) \
    || true
if [ -n "${TASK_LEAKS:-}" ]; then
    die "the task text references masked CI variables by \$-name: $TASK_LEAKS — the runner \
expands those references into the raw values when it builds the job environment (issue #37's \
credential rung; the authoritative list is glab api projects/$PROJECT_ID/variables). Write the \
variable NAME without the dollar sign (e.g. the \`GH_TOKEN\` in your login shell), and use \
\$(printenv VAR) in command examples; then re-dispatch."
fi

# gitlab.com paths and pass through. The encoding is newline-
# separated (path-shaped values contain no commas, but the job side
# splits on both separators defensively).
HUB_GROUP="REPLACE_ME_GROUP"
RESOLVED_REPOS=""
# The base for relative --repo paths: the TARGET project's namespace
# when a --project is given (the midstream forks), else the hub
# group. Derived BEFORE the repo loop; the target flags are parsed
# earlier (--project at line ~161).
if [ -n "$TARGET_PROJECT" ]; then
    # Strip the class+name components: a --project of
    # .../users/example-user/upstream/example-project gives the USER namespace
    # (.../users/example-user) as the base, so `--repo upstream/example-project`
    # resolves to .../users/example-user/upstream/example-project.
    REPO_BASE="${TARGET_PROJECT%/*/*}"
else
    REPO_BASE="$HUB_GROUP"
fi
# ${REPOS[@]+...}: bash 3.2 (macOS /bin/bash) treats an empty array
# under set -u as unbound; the guard is a no-op on bash >= 4.4.
for repo in ${REPOS[@]+"${REPOS[@]}"}; do
    echo "$repo" | grep -Eq '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$' \
        || die "--repo wants a project path like upstream/example-project or example-org/rpms/example-project (got: $repo)"
    # No traversal or self segments (the shape regex admits '..' and
    # '.'; a resolved redhat/../... path must never reach the job).
    case "$repo" in
        /*|*"/../"*|*"/./"*|../*|./*|*/..|*/.) die "--repo must be a relative project path without . or .. segments (got: $repo)" ;;
    esac
    case "$repo" in
        # users/... is the hub-group-relative midstream namespace
        # (users/<user>/rpms/<name>) — there is no top-level users
        # group on gitlab.com, so it resolves against the hub group.
        # This branch was previously a verbatim pass-through that
        # produced a nonexistent top-level path; the new
        # exists-validation caught it on a past run's dispatch.
        users/*) full="$HUB_GROUP/$repo" ;;
        # Relative paths resolve against the TARGET's namespace when
        # a --project is given (the midstream forks live under
        # users/<user>/upstream/<name>, so `--repo upstream/example-project`
        # with `--project .../users/example-user/upstream/example-project` resolves
        # to users/example-user/upstream/example-project — a past run's failure was
        # resolving against the hub group where the fork doesn't
        # exist); otherwise the hub group.
        *)
            if [ -n "$REPO_BASE" ]; then
                full="$REPO_BASE/$repo"
            else
                full="$HUB_GROUP/$repo"
            fi
            ;;
    esac
    # Validate the resolved path EXISTS before dispatching: a wrong
    # --repo spelling (a past run resolved relative rpms/curl
    # against the hub group instead of users/example-user/rpms/example-project) fails
    # the CI-side ls-remote with an opaque 404 AFTER the pipeline is
    # created — failing here, in seconds, with the resolved path
    # printed, turns that into a caller-side fix.
    api_json "https://gitlab.com/api/v4/projects/$(printf '%s' "$full" | sed 's|/|%2F|g')" >/dev/null 2>&1 \
      || die "--repo resolved to $full which gitlab.com cannot see — use the absolute spelling (e.g. users/example-user/rpms/example-project) or pass --project so relative paths resolve against its namespace"
    # Dedupe: a repeated repo stages one image, not two. Line-exact
    # match (grep -Fx) — a case-pattern alternative list cannot match
    # a trailing duplicate and its */ arm false-matches suffixes.
    if printf '%s\n' "$RESOLVED_REPOS" | grep -Fxq -- "$full"; then
      continue
    fi
    RESOLVED_REPOS="${RESOLVED_REPOS:+$RESOLVED_REPOS$'\n'}$full"
done
if [ -n "$RESOLVED_REPOS" ]; then
    printf '%s\n' "$RESOLVED_REPOS" | sed 's/^/  /' >&2
fi

# --- Environment spec existence (--spec → AGENT_SPEC) ---
# The shape was validated before any network call (spec_path_valid,
# above); what remains is EXISTENCE ON origin/main, checked here
# because it needs the API token (the --repo existence-check
# precedent): the dispatch pipeline checks out main, so a branch-only
# or misspelled spec file would otherwise fail the job's own checkout
# existence check AFTER the pipeline exists — the exact failure class
# the --repo validation front-runs.
if [ -n "$SPEC" ]; then
    # The repository-files API (?ref=main — the ref the pipeline will
    # check out); a 404 means a typo or an unmerged spec file.
    api "$API/repository/files/$(printf '%s' "$SPEC" | sed 's|/|%2F|g')?ref=$REF" >/dev/null 2>&1 \
      || die "--spec '$SPEC' does not exist on $REF of $PROJECT_PATH — the dispatch pipeline checks out $REF, so merge the spec file first (or fix the spelling)"
    echo "agent-dispatch: environment spec: $SPEC" >&2
fi

# --- Build environment (--build-env, VM-native by default) ---
# Closed-world, validated caller-side against the CHECKED-IN catalog
# (the same file the CI job validates against): an uncatalogued
# profile must fail HERE, before the pipeline exists, not after a
# multi-minute build. tomllib is stdlib (python3.11+, the operator
# tooling floor).
#
# Two realization modes for the same catalog resolution:
#
# - VM-NATIVE (default): the profile's flattened, sorted package
#   list is forwarded as AGENT_TOOLS (comma-separated), and the VM
#   installs it with its OWN dnf from RHUI. The distro is correct
#   by construction because the VM resolves against its own repos —
#   no closure built in CI, no OCI layer, no digest. The cost is a
#   per-run dnf (~2 min with warm RHUI metadata).
# - LAYER (--build-env-layer, opt-in optimization): the profile is
#   realized as a cached OCI layer (AGENT_BUILD_ENV, the pre-VM-
#   native flow) — the cold-dnf cost is paid once per content key,
#   but the closure is resolved against a base image in CI, which
#   is where the distro-skew risk lives.
#
# The flattening here (extends chain, dedup, sort) mirrors lrd's
# Catalog::resolve / tools_variable; the CI job cross-checks the
# transported list against `lrd build-env packages` and refuses a
# mismatch, so the python never silently disagrees with the Rust.
AGENT_TOOLS=""
if [ "$BUILD_ENV_LAYER" = true ] && [ -z "$BUILD_ENV" ]; then
    die "--build-env-layer requires --build-env (it selects HOW the profile is realized)"
fi
if [ -n "$BUILD_ENV" ]; then
    CATALOG="$(dirname "$0")/../environments/build-envs.toml"
    [ -f "$CATALOG" ] || die "cannot find the build-env catalog at $CATALOG (run from a checkout)"
    BUILD_ENV_OK=$(CATALOG="$CATALOG" PROFILE="$BUILD_ENV" python3 - <<'PYEOF'
import os, sys, tomllib
profile = os.environ["PROFILE"]
with open(os.environ["CATALOG"], "rb") as f:
    catalog = tomllib.load(f)
profiles = catalog.get("profiles", {})
if profile in profiles:
    print("yes")
else:
    print("no: " + ", ".join(sorted(profiles)), file=sys.stderr)
    sys.exit(1)
PYEOF
    ) || die "--build-env '$BUILD_ENV' is not in the catalog $CATALOG — profiles are closed-world; add it there in a reviewed change (valid: see the error above)"
    if [ "$BUILD_ENV_LAYER" = true ]; then
        echo "agent-dispatch: build-env profile: $BUILD_ENV (cached OCI layer)" >&2
    else
        # Flatten the extends chain here (dedup + sort + comma join,
        # the same resolution lrd's tools_variable performs); the CI
        # job re-derives it from the catalog and refuses a mismatch.
        AGENT_TOOLS=$(CATALOG="$CATALOG" PROFILE="$BUILD_ENV" python3 - <<'PYEOF'
import os, sys, tomllib
profile = os.environ["PROFILE"]
with open(os.environ["CATALOG"], "rb") as f:
    profiles = tomllib.load(f)["profiles"]
packages, cursor, seen = set(), profile, set()
while cursor is not None:
    if cursor in seen:
        sys.exit(f"extends cycle through profile '{cursor}'")
    seen.add(cursor)
    entry = profiles[cursor]
    packages.update(entry["packages"])
    cursor = entry.get("extends")
print(",".join(sorted(packages)))
PYEOF
        ) || die "--build-env '$BUILD_ENV': could not flatten the profile's package list (extends cycle?)"
        # The shell-safety contract (lrd buildenv is_valid_tools_
        # variable): comma-separated [A-Za-z0-9._+-] names only —
        # this string is word-split into a `dnf install` line on the
        # VM, so anything else must fail HERE.
        echo "$AGENT_TOOLS" | grep -Eq '^[A-Za-z0-9._+-]+(,[A-Za-z0-9._+-]+)*$' \
            || die "the flattened package list for '$BUILD_ENV' is not a shell-safe AGENT_TOOLS value: $AGENT_TOOLS"
        echo "agent-dispatch: build-env profile: $BUILD_ENV (VM-native dnf from RHUI, $(echo "$AGENT_TOOLS" | tr ',' '\n' | wc -l | tr -d ' ') packages)" >&2
    fi
fi


# Refuse a run id that collides with any LIVE dispatched run: the
# exact duplicate (two dispatches of one run id), and — the reaper's
# cross-run-deletion blocker — the hyphen-prefix relation in EITHER
# direction (foo vs a live foo-2: the reaper's lrd-<run-id>- sweep
# prefix cannot tell the two runs' resources apart, so either run's
# teardown could delete the other's environment). The live scan is
# the API walk below (fail-closed: a failed scan refuses the
# dispatch blind rather than skipping the guard); the collision
# decision is the tested predicate in dispatch-guards.sh.
check_dupe() {
    local live_ids live_id
    if ! live_ids=$(TOKEN="$TOKEN" API="$API" REF="$REF" python3 - <<'PYEOF'
import json, os, sys, urllib.request

token, api, ref = (os.environ[k] for k in ("TOKEN", "API", "REF"))

def get(path):
    req = urllib.request.Request(f"{api}{path}", headers={"PRIVATE-TOKEN": token})
    with urllib.request.urlopen(req) as r:
        return json.load(r)

# Liveness is the TERMINAL-set complement, exactly like the reaper's
# pipeline_is_live (crates/lrd/src/gitlab.rs): everything outside
# {success, failed, canceled, skipped} is live — including
# `scheduled` and `manual`, which a duplicated live list would drop
# and let a colliding dispatch slip past the guard against. Keep
# this set and that function in lockstep; the comment is the
# cross-reference.
TERMINAL = ("success", "failed", "canceled", "skipped")
# The list response carries each pipeline's status (the same single
# fetch the reaper's scan trusts), so terminal pipelines are skipped
# before any variables call — the same fetch discipline as the
# reaper's live_run_ids_from.
for p in get(f"/pipelines?ref={ref}&per_page=30"):
    if p["status"] in TERMINAL:
        continue
    try:
        v = {x["key"]: x["value"] for x in get(f"/pipelines/{p['id']}/variables")}
    except Exception as e:
        # Fail-closed, matching the reaper: a live pipeline whose
        # variables cannot be read means the live-run set would be
        # INCOMPLETE — silently dropping the run id is how a
        # colliding dispatch slips through. The bash wrapper's die
        # adds the remedy.
        print(f"agent-dispatch: error: cannot read the variables of live pipeline {p['id']} ({e}) — the live-run set would be incomplete", file=sys.stderr)
        sys.exit(1)
    if v.get("AGENT_RUN_ID") and v.get("AGENT_TASK"):
        print(v["AGENT_RUN_ID"])
PYEOF
    ); then
        die "the live-run scan for the duplicate/prefix-collision guard failed — refusing to dispatch blind (check the token and network, then retry)"
    fi
    while IFS= read -r live_id; do
        [ -n "$live_id" ] || continue
        if [ "$RUN_ID" = "$live_id" ]; then
            die "a pipeline with AGENT_RUN_ID=$RUN_ID is already live — cancel it or pick a new run id (see scripts/agent-status.sh)"
        fi
        if run_ids_collide "$RUN_ID" "$live_id"; then
            die "run id '$RUN_ID' collides with the live run '$live_id' (hyphen-prefix relation: the reaper's lrd-<run-id>- sweep prefix cannot tell the runs apart, so either run's teardown could delete the other's resources) — cancel the live run, or pick an id that neither hyphen-extends nor is hyphen-extended by a live run id (append a letter, e.g. ${RUN_ID}x, if the 16-char limit allows)"
        fi
    done <<<"$live_ids"
}
check_dupe

# Placeholder-digest guard: refuse to dispatch while the appliance
# services image is still pinned to the all-zeros placeholder (the
# state between a merge and image-build's pin commit landing — the
# dispatched job would fail at the services pull). The dispatch
# checks out nothing; it reads the pin from the repo's default
# branch via the API.
PLACEHOLDER=$(curl -sS -H "$AUTH" \
  "$API/repository/files/infra%2Fssh-poc%2Fvariables.tf/raw?ref=$REF" \
  | grep -o 'lrd-appliance@sha256:[a-f0-9]*' | head -1 || true)
case "$PLACEHOLDER" in
  *sha256:0000000000000000000000000000000000000000000000000000000000000000)
    die "the appliance services image is still pinned to the placeholder digest on $REF — image-build has not landed its pin commit yet (merge pipeline must finish, or run just image-appliance-push + re-pin). Re-dispatch after the pin lands." ;;
esac

# Homegit URL validation, mirroring lrd's validate_homegit_url
# (crates/lrd/src/homegit.rs): https only, one of the squid-
# allowlisted forges, no userinfo/query/fragment. Failing here beats
# failing inside the CI job after the pipeline was created.
if [ -n "$HOMEGIT_URL" ]; then
    case "$HOMEGIT_URL" in
        https://gitlab.com/*|https://github.com/*) ;;
        *) die "--homegit URL must be https://gitlab.com/... or https://github.com/... (the squid-allowlisted forges)" ;;
    esac
    echo "$HOMEGIT_URL" | grep -Eq "[?#@[:space:]]" \
        && die "--homegit URL must not carry userinfo, query, fragment, or whitespace"
fi
# Ref validation, mirroring validate_homegit_ref: [A-Za-z0-9._/-]
# only, no leading '-' or '/'.
if [ -n "$HOMEGIT_REF" ]; then
    echo "$HOMEGIT_REF" | grep -Eq '^[A-Za-z0-9._/-]+$' \
        || die "--homegit-ref may contain only [A-Za-z0-9._/-] (branch, tag, or commit SHA)"
    case "$HOMEGIT_REF" in -*) die "--homegit-ref must not start with '-'";; esac
fi

# JSON body — the ONLY correct dispatch form (multipart drops vars).
# AGENT_HOMEGIT_TOKEN forwards from the operator's environment when
# set (never argv, never echoed): this IS the per-dispatch secret
# channel. Honest exposure note: pipeline variables are readable by
# project members via the API — use a short-lived read-only PAT and
# clear it after the dispatch.

# --- Resolve the output target (after the dupe check, so a refused
# duplicate dispatch does not leave an orphan issue behind) ---
# Sets TARGET_VARS (pipeline-variable key/value pairs for the JSON
# body below) and prints where the run will post. The default and the
# --jira paths CREATE an issue here, at dispatch time, so the target
# exists before the pipeline runs and its URL is printed immediately.

# Append AGENT_TARGET_PROJECT to a TARGET_VARS_JSON list: the
# pipeline variable every phase job's TARGET_PROJECT derivation
# reads (the target issue's project, when it is not the dispatching
# project). Pure JSON list surgery; the value is the already
# charset-validated --project argument.
append_target_project() {
    echo "$1" | python3 -c 'import json,sys; v=json.load(sys.stdin); v.append({"key":"AGENT_TARGET_PROJECT","value":sys.argv[1]}); print(json.dumps(v))' "$2"
}

TARGET_VARS_JSON="[]"
TARGET_DESC=""
if [ "$NO_TARGET" = true ]; then
    TARGET_DESC="none (--no-target: artifacts only, deliberate)"
    echo "agent-dispatch: --no-target: output will land ONLY in the 1-week job artifacts — deliberate scratch run" >&2
    TARGET_VARS_JSON='[{"key": "AGENT_NO_TARGET", "value": "1"}]'
elif [ -n "$MR_IID" ]; then
    TARGET_DESC="MR $MR_IID of $PROJECT_PATH"
    echo "agent-dispatch: posting to MR $MR_IID of $PROJECT_PATH"
    TARGET_VARS_JSON="[{\"key\": \"AGENT_MERGE_REQUEST_IID\", \"value\": \"$MR_IID\"}]"
elif [ -n "$ISSUE_IID" ]; then
    # --issue, optionally cross-project via --project: the EXISTING
    # issue is the target (unlike --jira, nothing is created here).
    # A --project rides as AGENT_TARGET_PROJECT so every phase job's
    # TARGET_PROJECT derivation lands on the target's project — the
    # same variable the jira path sets — and the apply job's
    # per-target credential routing picks the note token that can
    # actually post there (SAFE_OUTPUTS_TOKEN cannot reach another
    # project's namespace).
    ISSUE_PROJECT="${TARGET_PROJECT:-$PROJECT_PATH}"
    TARGET_DESC="issue $ISSUE_IID of $ISSUE_PROJECT"
    echo "agent-dispatch: posting to issue $ISSUE_IID of $ISSUE_PROJECT"
    TARGET_VARS_JSON="[{\"key\": \"AGENT_TARGET_ISSUE\", \"value\": \"$ISSUE_IID\"}]"
    if [ "$ISSUE_PROJECT" != "$PROJECT_PATH" ]; then
        TARGET_VARS_JSON=$(append_target_project "$TARGET_VARS_JSON" "$ISSUE_PROJECT")
    fi
else
    # --jira or the default: create the cross-reference/run issue.
    # Issue creation shape: POST /projects/:id/issues with title and
    # description (GitLab API v4 docs, "New issue").
    if [ -n "$JIRA_KEY" ]; then
        TITLE="[$JIRA_KEY] agent run $RUN_ID"
        JIRA_URL="https://issues.example.com/browse/$JIRA_KEY"
        DESC="Cross-reference for Jira $JIRA_KEY ($JIRA_URL), agent run \`$RUN_ID\` on $PROJECT_PATH.

This issue is the publication target for the run's safe-outputs proposals; the Jira is only LINKED here, not written — no Jira integration exists yet, so carrying the link back to the Jira is a human step (or a future integration)."
        ISSUE_PROJECT="${TARGET_PROJECT:-$PROJECT_PATH}"
        echo "agent-dispatch: creating cross-reference issue for $JIRA_KEY in $ISSUE_PROJECT"
    else
        TITLE=""
        DESC="Publication target for agent run \`$RUN_ID\` on $PROJECT_PATH — every dispatch posts somewhere by default."
        ISSUE_PROJECT="$PROJECT_PATH"
        echo "agent-dispatch: no target given; creating a run issue in $ISSUE_PROJECT"
    fi
    # The title (which embeds the task's first 50 chars for the
    # default path) is computed in python so multi-byte characters
    # and JSON escaping are handled correctly.
    ISSUE_JSON=$(TITLE="$TITLE" DESC="$DESC" TASK="$TASK" RUN_ID="$RUN_ID" python3 - <<'PYEOF' || die "could not build the issue body"
import json, os
title = os.environ.get("TITLE")
if not title:
    task = " ".join(os.environ["TASK"].split())
    title = f"agent run {os.environ.get('RUN_ID', '')} {task[:50]}".strip()
print(json.dumps({"title": title, "description": os.environ["DESC"]}))
PYEOF
    )
    # URL-encode the project path for the API (:id accepts the
    # path with / as %2F).
    ISSUE_PROJECT_ENC=$(printf '%s' "$ISSUE_PROJECT" | sed 's|/|%2F|g')
    ISSUE_RESP=$(api_json -X POST -d "$ISSUE_JSON" \
      "https://gitlab.com/api/v4/projects/$ISSUE_PROJECT_ENC/issues") \
      || die "issue creation in $ISSUE_PROJECT failed — refusing to dispatch without a posting target (the run's output would live only in an expiring artifact); pass --mr/--issue/--jira, fix the token's access to the project, or pass --no-target deliberately"
    ISSUE_IID=$(echo "$ISSUE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("iid") or d)' 2>/dev/null) \
      || die "issue creation response was not an issue: $ISSUE_RESP"
    case "$ISSUE_IID" in *[!0-9]*) die "issue creation failed: $ISSUE_RESP";; esac
    ISSUE_URL=$(echo "$ISSUE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["web_url"])' 2>/dev/null) \
      || die "issue creation response lacked a web_url: $ISSUE_RESP"
    echo "agent-dispatch: created issue $ISSUE_URL"
    TARGET_DESC="issue $ISSUE_URL"
    TARGET_VARS_JSON="[{\"key\": \"AGENT_TARGET_ISSUE\", \"value\": \"$ISSUE_IID\"}]"
    if [ "$ISSUE_PROJECT" != "$PROJECT_PATH" ]; then
        TARGET_VARS_JSON=$(append_target_project "$TARGET_VARS_JSON" "$ISSUE_PROJECT")
    fi
fi

# --- Appliance pin-lag gate (curl-boot-1's systemic finding) ---
# The dispatch runs at main HEAD, but the appliance image the
# environment boots is the DIGEST-PINNED one in
# infra/ssh-poc/variables.tf, rebuilt and re-pinned by image-build
# minutes after each merge. A dispatch in that window gets the
# PREVIOUS generation appliance while the tofu (from the checkout)
# is current — one MR applied half: curl-boot-1's VM had the
# nested-virt flag (terraform) but not the .quay.io squid entry
# (image), and the base-image pull 403'd for a reason that was
# already fixed on main. Gate here: find the newest pin commit,
# extract the SHA it was built from, and refuse to dispatch if any
# bootstrap-affecting change (the appliance's own source) sits
# between that SHA and HEAD. Non-bootstrap changes are safe to run
# against the older image.
PIN_SHA=$(git log origin/main --format="%s %H" --grep="^build: Pin the lrd" -1 2>/dev/null | sed -n 's/.*digests for \([0-9a-f]\{7,40\}\) .*/\1/p')
if [ -n "$PIN_SHA" ]; then
    PIN_FULL=$(git rev-parse --verify -q "$PIN_SHA^{commit}" 2>/dev/null || true)
    if [ -n "$PIN_FULL" ] && git merge-base --is-ancestor "$PIN_FULL" origin/main 2>/dev/null; then
        if git diff --name-only "$PIN_FULL"..origin/main -- crates/lrd/src/bootstrap/ | grep -q .; then
            die "the appliance image pin lags main: bootstrap changes exist after the pin's build commit $PIN_SHA — wait for the image-build pin commit to land (usually minutes) and re-dispatch"
        fi
    else
        echo "agent-dispatch: WARNING: could not verify the appliance pin commit $PIN_SHA against origin/main; dispatching anyway" >&2
    fi
else
    echo "agent-dispatch: WARNING: no appliance pin commit found on origin/main; dispatching with whatever the pinned digest is" >&2
fi

BODY=$(RUN_ID="$RUN_ID" TASK="$TASK" PROVISION="$PROVISION" PROPOSE_MR="$PROPOSE_MR" HOMEGIT_URL="$HOMEGIT_URL" HOMEGIT_REF="$HOMEGIT_REF" HOMEGIT_TOKEN="${AGENT_HOMEGIT_TOKEN:-}" SSH_KEY="$SSH_KEY" REPOS="$RESOLVED_REPOS" BUILD_ENV="$BUILD_ENV" BUILD_ENV_LAYER="$BUILD_ENV_LAYER" AGENT_TOOLS="$AGENT_TOOLS" SPEC="$SPEC" CONTAINER_AUTH="$CONTAINER_AUTH" TARGET_VARS_JSON="$TARGET_VARS_JSON" SESSION_MODEL="$SESSION_MODEL" SESSION_DRIVER="$SESSION_DRIVER" BUDGET_MIN="$BUDGET_MIN" FORWARD_GH_TOKEN="$FORWARD_GH_TOKEN" STEERING="$STEERING" python3 - <<'PYEOF'
import json, os
variables = [
    {"key": "AGENT_RUN_ID", "value": os.environ["RUN_ID"]},
    {"key": "AGENT_TASK", "value": os.environ["TASK"]},
]
# The target variables resolved above (AGENT_MERGE_REQUEST_IID /
# AGENT_TARGET_ISSUE [+ AGENT_TARGET_PROJECT] / AGENT_NO_TARGET).
variables.extend(json.loads(os.environ["TARGET_VARS_JSON"]))
if os.environ["PROVISION"] == "true":
    variables.append({"key": "LRD_PROVISION", "value": "true"})
# AGENT_PROPOSE_MR (--propose-mr): the merge-request proposal leg.
# Not secret: a mode flag, maintainer-gated like every pipeline
# variable, and held to the checked-in bounds by the job.
# AGENT_PUBLISHER_TOKEN rides with it: the dispatch confirmed the
# notes credential exists via the API (the variable is scoped to the
# note-posting jobs, invisible to the phase jobs) — the mode-flag
# pattern of AGENT_FORWARD_GH_TOKEN.
if os.environ["PROPOSE_MR"] == "true":
    variables.append({"key": "AGENT_PROPOSE_MR", "value": "1"})
    if os.environ.get("PUBLISHER_TOKEN_FLAG") == "1":
        variables.append({"key": "AGENT_PUBLISHER_TOKEN", "value": "1"})
if os.environ["HOMEGIT_URL"]:
    variables.append({"key": "AGENT_HOMEGIT_URL", "value": os.environ["HOMEGIT_URL"]})
    if os.environ["HOMEGIT_REF"]:
        variables.append({"key": "AGENT_HOMEGIT_REF", "value": os.environ["HOMEGIT_REF"]})
    if os.environ["HOMEGIT_TOKEN"]:
        variables.append({"key": "AGENT_HOMEGIT_TOKEN", "value": os.environ["HOMEGIT_TOKEN"]})
if os.environ["SSH_KEY"]:
    variables.append({"key": "AGENT_COORDINATOR_SSH_KEY", "value": os.environ["SSH_KEY"]})
# AGENT_REPOS: newline-separated FULL project paths, resolved by the
# --repo loop above (empty when no --repo was given — today's
# single-repo behavior).
if os.environ["REPOS"]:
    variables.append({"key": "AGENT_REPOS", "value": os.environ["REPOS"]})
# AGENT_SPEC: the dispatch-selected environment spec (--spec; empty
# when no flag was given — the job keeps its checked-in default,
# environments/ssh-poc.ncl). Not secret: a repo-relative .ncl path,
# shape- and existence-validated above.
if os.environ["SPEC"]:
    variables.append({"key": "AGENT_SPEC", "value": os.environ["SPEC"]})
# AGENT_SESSION_DRIVER (--session-driver acp): the dispatch
# job's driver toggle. Forwarded ONLY for an explicit acp
# selection — the run default sends nothing and the job's own
# checked-in default (AGENT_SESSION_DRIVER: "run" in
# .gitlab-ci.yml) applies, keeping the variable set minimal. Not
# secret: a mode flag, maintainer-gated like every pipeline
# variable.
# AGENT_SESSION_STEERING (--steering): the relay's opt-in. Off
# sends nothing (the job's ACP client leaves the relay disabled —
# the run is bit-identical to a pre-relay run); "1" opts in. Not
# secret: a mode knob, maintainer-gated like every pipeline
# variable.
# --model (→ AGENT_SESSION_MODEL, the composed provider/key the
# job passes to opencode): unset sends nothing.
if os.environ["SESSION_MODEL"]:
    variables.append({"key": "AGENT_SESSION_MODEL", "value": "example/example/" + os.environ["SESSION_MODEL"]})
if os.environ["SESSION_DRIVER"] == "acp":
    variables.append({"key": "AGENT_SESSION_DRIVER", "value": "acp"})
if os.environ["STEERING"] == "true":
    variables.append({"key": "AGENT_SESSION_STEERING", "value": "1"})
# AGENT_SESSION_BUDGET_MIN (--budget-min, acp-only — the dispatch
# refuses the run+budget combination before any network call): the
# session's budget in minutes, replacing the job-clock deadline
# (the accelerated-clock canary path). Also a mode knob, not a
# secret.
if os.environ["BUDGET_MIN"]:
    variables.append({"key": "AGENT_SESSION_BUDGET_MIN", "value": os.environ["BUDGET_MIN"]})
# AGENT_BUILD_ENV (layer mode only) / AGENT_TOOLS (VM-native mode):
# the two realization modes of the same closed-world catalog, never
# both at once (the CI job refuses the combination). AGENT_TOOLS
# carries the flattened package list the VM dnf-installs from its
# own RHUI; AGENT_BUILD_ENV names the profile for the cached-OCI-
# layer flow (--build-env-layer).
if os.environ["BUILD_ENV_LAYER"] == "true" and os.environ["BUILD_ENV"]:
    variables.append({"key": "AGENT_BUILD_ENV", "value": os.environ["BUILD_ENV"]})
if os.environ["AGENT_TOOLS"]:
    variables.append({"key": "AGENT_TOOLS", "value": os.environ["AGENT_TOOLS"]})
# AGENT_CONTAINER_AUTH_JSON: the podman auth.json content (validated
# above). Secret-bearing, like AGENT_HOMEGIT_TOKEN: per-dispatch
# pipeline variable, honest exposure — readable by project members
# via the API, so use a scoped/short-lived registry credential.
if os.environ["CONTAINER_AUTH"]:
    variables.append({"key": "AGENT_CONTAINER_AUTH_JSON", "value": os.environ["CONTAINER_AUTH"]})
# AGENT_FORWARD_GH_TOKEN (--gh-token): the per-dispatch opt-in for
# the project's GH_TOKEN CI variable. A MODE flag, not a secret —
# the VALUE never rides the dispatch (the job reads it from the
# project variable; the token exists for API quota on public data,
# GET-only reads). Maintainer-gated like every pipeline variable;
# the phase jobs fail closed when the project variable is missing.
if os.environ["FORWARD_GH_TOKEN"] == "true":
    variables.append({"key": "AGENT_FORWARD_GH_TOKEN", "value": "1"})
print(json.dumps({"ref": "main", "variables": variables}))
PYEOF
)

RESP=$(api_json -X POST -d "$BODY" "$API/pipeline") \
  || { [ -n "${ISSUE_IID:-}" ] && [ -n "${ISSUE_PROJECT_ENC:-}" ] && \
       curl -s -X PUT -H "PRIVATE-TOKEN: $GITLAB_TOKEN" \
         "https://gitlab.com/api/v4/projects/$ISSUE_PROJECT_ENC/issues/$ISSUE_IID?state_event=close" >/dev/null; \
       die "pipeline creation failed (the target issue $ISSUE_URL was closed)"; }
PID=$(echo "$RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d)' 2>/dev/null) || die "pipeline creation failed: $RESP"
case "$PID" in *[!0-9]*) die "pipeline creation failed: $RESP";; esac

# Verify the variables actually landed (silent-drop detector).
sleep 3
VARS=$(api "$API/pipelines/$PID/variables" || true)
N=$(echo "$VARS" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)
if [ "$N" -lt 2 ]; then
    echo "agent-dispatch: WARNING: pipeline $PID was created but shows $N variables —" >&2
    echo "the dispatch may have been dropped; check $API/pipelines/$PID/variables" >&2
    exit 1
fi
echo "dispatched RUN_ID=$RUN_ID pipeline $PID"
echo "output target: $TARGET_DESC"
if [ -n "$SPEC" ]; then
    echo "spec: $SPEC"
fi
if [ "$SESSION_DRIVER" = "acp" ]; then
    echo "session driver: acp (the deadline-aware ACP client)"
    if [ -n "$BUDGET_MIN" ]; then
        echo "session budget: ${BUDGET_MIN}m (accelerated clock)"
    fi
fi
if [ "$STEERING" = true ]; then
    echo "steering: relay opted in (AGENT_SESSION_STEERING=1)"
fi
if [ -n "$RESOLVED_REPOS" ]; then
    echo "staged repos:"
    printf '%s\n' "$RESOLVED_REPOS" | sed 's/^/  /'
fi
if [ -n "$BUILD_ENV" ]; then
    if [ "$BUILD_ENV_LAYER" = true ]; then
        echo "build-env: $BUILD_ENV (cached OCI layer)"
    else
        echo "build-env: $BUILD_ENV (VM-native dnf from RHUI)"
    fi
fi
if [ -n "$CONTAINER_AUTH_FILE" ]; then
    echo "container-auth: $AUTH_REGISTRIES"
fi
if [ "$FORWARD_GH_TOKEN" = true ]; then
    echo "gh-token: the project GH_TOKEN reaches the seat (quota for public data, GET-only)"
fi
echo "https://gitlab.com/REPLACE_ME_GROUP/forge-agent-infra/-/pipelines/$PID"
