#!/usr/bin/env bash
# dispatch-guards.sh — pure, unit-tested predicates for
# scripts/agent-dispatch.sh. SOURCED, never executed: no side
# effects, so it composes with the caller's `set -euo pipefail` and
# is testable directly from CI (the rust-lint job asserts its
# behavior; bash -n checks its syntax).
#
# Why this exists: the reaper (crates/lrd/src/reap.rs) sweeps a
# run's agent-created cloud resources by the lrd-<run-id>- name
# prefix, and run ids may contain hyphens — so a run id that
# hyphen-extends a live run (foo vs a live foo-2), or is
# hyphen-extended by one (foo-2 vs a live foo), makes the two runs'
# resource names ambiguous: either run's teardown could delete the
# other's environment. The reaper guards the teardown side; this
# predicate guards the CREATION side — the dispatch script refuses
# to mint a colliding run id in the first place.

# Whether a run id is well-formed at all: an RFC-1035 label, 1-16
# chars, lowercase, not starting or ending with a hyphen — mirrors
# lrd's is_valid_run_id (resolve.rs). One predicate, sourced by the
# callers that need it (agent-dispatch.sh's pre-flight, agent-go.sh's
# --run-id), so the copies cannot drift. No-newline guard first:
# grep's ^/$ anchor per line, and a multi-line value must not match
# any of its lines.
run_id_valid() {
    case "$1" in
        *$'\n'*|*$'\r'*) return 1 ;;
    esac
    printf '%s' "$1" | grep -Eq '^[a-z]([a-z0-9-]{0,14}[a-z0-9])?$'
}

# Whether two run ids collide under the reaper's prefix discipline:
# equal, or one is a hyphen-prefix of the other (foo vs foo-2 — the
# sweep prefix lrd-foo- matches both runs' resource names).
# Siblings (foo-2 vs foo-3), hyphen-less extensions (foo vs foo2),
# and unrelated ids do not collide: the hyphen boundary is what the
# prefix discipline cannot disambiguate.
run_ids_collide() {
    local a="$1" b="$2"
    if [ "$a" = "$b" ]; then
        return 0
    fi
    case "$b" in
        "$a"-*) return 0 ;;
    esac
    case "$a" in
        "$b"-*) return 0 ;;
    esac
    return 1
}

# The names a task text $-references among the given (masked) CI
# variable names — the runner-expansion guard's predicate (issue
# #37's credential rung). GitLab's runner expands $VAR / ${VAR}
# references inside pipeline-variable VALUES at env-build, so a task
# saying "$GH_TOKEN" delivers the raw secret into the agent's prompt
# and the unmasked agent.log; the dispatch refuses such tasks before
# the pipeline exists. Matching is name-exact: a LONGER variable
# ($GH_TOKENS) or a differently-prefixed one ($XGH_TOKEN) is a
# different variable and must not match; $(printenv GH_TOKEN) and a
# bare GH_TOKEN are the sanctioned escape hatches and must not
# match. Printed on stdout (one line, space-separated) when any
# match; silent (and rc 1) when none. Pure: no I/O, no globals.
task_masked_var_refs() {
    local task="$1"; shift
    local name hits=""
    for name in "$@"; do
        # ERE, bash-3.2-safe (no \b): "$NAME" or "${NAME}" not
        # followed by a word character — a longer name is a
        # different variable. The name itself is [A-Z0-9_] (CI
        # variable charset) so it needs no regex escaping.
        if [[ "$task" =~ \$\{?"$name"\}?([^A-Za-z0-9_]|$) ]]; then
            hits="${hits:+$hits }$name"
        fi
    done
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits"
        return 0
    fi
    return 1
}

# Whether a --spec / AGENT_SPEC value names a SELECTABLE environment
# spec: repo-relative, traversal- and self-segment-free, at least one
# directory component (spec files live under environments/), and a
# .ncl extension. Enforced on BOTH sides of the dispatch boundary —
# scripts/agent-dispatch.sh --spec (before any network call) and the
# agent-run job's AGENT_SPEC guard — so the capability stays
# SPEC-AUTHORITATIVE (work item #7 phase 1): the variable can only
# SELECT among repo-reviewed .ncl files, never point outside the tree
# or smuggle a path shape. Sourced, pure, and CI-tested like
# run_ids_collide above.
spec_path_valid() {
    local path="$1"
    # Empty is "no selection" — callers keep their checked-in default.
    [ -n "$path" ] || return 1
    # Embedded newlines/carriage returns: grep is LINE-based, so a
    # multi-line value whose LAST line matches would pass the regex
    # below — refuse the shape outright (a path is one line by
    # definition; anything else is injection, not spelling).
    case "$path" in
        *$'\n'*|*$'\r'*) return 1 ;;
    esac
    # Absolute, traversal, and self segments: refused outright (the
    # charset regex below admits '..' and '.', so the shape must be
    # refused by structure, not by the regex alone).
    case "$path" in
        /*|../*|./*|*/../*|*/./*|*/..|*/.) return 1 ;;
    esac
    # [A-Za-z0-9_.-] segments, at least one '/', .ncl extension.
    echo "$path" | grep -Eq '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+\.ncl$'
}

# Whether a --session-driver value names a driver the dispatch
# job knows: the closed set {run, acp}, exactly the job's two arms
# (the dispatch lane's AGENT_SESSION_DRIVER). The job has no third arm
# and no validation of its own — an unknown value rides the pipeline
# variable and silently takes the else (run) arm — so the closed
# world is enforced HERE, at the dispatch, the --build-env
# discipline. Exact string match (a case arm, not a regex), so
# there is no line-based bypass shape to guard against.
session_driver_valid() {
    case "$1" in
        run|acp) return 0 ;;
        *) return 1 ;;
    esac
}

# Whether a --model value names a gateway-facing model key the
# appliance's agentgateway serves: the closed set {glm, sol}, exactly
# the routes the checked-in appliance config carries and the seat's
# opencode provider maps (.gitlab-ci.yml, appliance.rs, dev.rs). A
# typo'd key rides AGENT_SESSION_MODEL into the job and fails the
# readiness probe remotely instead of here — the closed-world
# discipline of --build-env and --session-driver, same refusion.
session_model_valid() {
    case "$1" in
        glm|sol) return 0 ;;
        *) return 1 ;;
    esac
}

# Whether a --budget-min value is a positive integer minute count:
# no sign, no units, no leading zeros. The value is forwarded
# verbatim as AGENT_SESSION_BUDGET_MIN and lands in the ACP client's
# --budget-minutes, so anything else must die at the dispatch, not
# inside the job an hour in. The newline/carriage-return case arm
# precedes the grep for the spec_path_valid reason: grep is
# line-based, so a multi-line value whose LAST line is a number
# would pass the regex.
budget_minutes_valid() {
    case "$1" in
        *$'\n'*|*$'\r'*) return 1 ;;
    esac
    echo "$1" | grep -Eq '^[1-9][0-9]*$'
}

# Whether a GH_TOKEN value is a deliverable GitHub token shape: one
# line, no carriage return, and [A-Za-z0-9_]+ only — the alphabet of
# every GitHub token form (classic ghp_…/gho_…/ghs_…, fine-grained
# github_pat_…) and, by design, nothing that could escape the
# single-quoted profile.d line the dispatch job writes the
# value into, smuggle a second shell line, or ride a header
# injection. Unlike the other predicates this one is used by the
# retired phase jobs (the check-gh-token guard), not the dispatch
# script: --gh-token is a pure opt-in and the dispatch never sees
# the VALUE — the token lives in the project's masked+protected
# GH_TOKEN CI variable, so the job is the only side that can
# validate it. The newline/carriage-return case arm precedes the
# grep for the spec_path_valid reason: grep is line-based, so a
# multi-line value whose LAST line matches would pass the regex.
# printf (not echo) so a value that happens to start with a dash
# can never be eaten as a shell flag.
gh_token_shape_valid() {
    case "$1" in
        *$'\n'*|*$'\r'*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9_]+$'
}
