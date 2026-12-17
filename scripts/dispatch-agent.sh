#!/usr/bin/env bash
# dispatch-agent.sh — the guest-side agent session for the runner
# dispatch lane (docs/research/runner-dispatch.md §3, the D2 shape).
#
# The lrd custom executor's driver (lrd runner-exec) provisions a
# per-job guest VM and ships THIS script's bytes there as the job's
# build_script; the guest carries the appliance model proxy
# (inference.example), opencode, and an unprivileged `agent` seat
# user. The driver ALSO staged the dispatch's task text at
# /tmp/lrd-task over the same SSH channel (base64-wrapped,
# quoting-proof) before this script ran — the task is job data,
# never a guest environment variable, and /tmp/lrd-task is the
# path the driver's GUEST_TASK_PATH constant names (the two must
# move together).
#
# Contract, in order:
#   1. the staged repo tree (the job's before_script stage-source
#      step pulled repo-<sha7> into the cwd) is the session's
#      workspace: the seat runs opencode FROM it, so the repo's
#      AGENTS.md and .opencode/skills apply exactly as they do on
#      the SaaS lane's ~/forge-agent-infra;
#   2. the publication contract is appended to the task text (the
#      SAME text scripts/agent-dispatch.sh appends on the SaaS lane
#      — KEEP THE TWO IN SYNC), so the agent knows the JSONL
#      channel and its caps;
#   3. the AGENT writes /outputs/safe-outputs.jsonl itself — this
#      script never hand-crafts a proposal line (dispatch-spike's
#      fallback shape is retired: a fabricated result must not mask
#      the session's real outcome);
#   4. an empty outputs file is a loud failure: the job goes red
#      and the host-side publish gate publishes nothing;
#   5. the session has NO internal deadline — the job timeout is
#      the only clock; the driver's cleanup still collects,
#      destroys, and publishes whatever the gate accepts.
set -euo pipefail

TASK_FILE=/tmp/lrd-task
FULL_TASK=/tmp/lrd-task-full
SEAT=agent
OUT=/outputs/safe-outputs.jsonl
MODEL=example/example/glm

if [ ! -f "$TASK_FILE" ] || [ ! -s "$TASK_FILE" ]; then
  echo "dispatch-agent: FATAL: $TASK_FILE is missing or empty — the driver stages the dispatch task there before the job script runs (was AGENT_TASK set on the dispatch?)" >&2
  exit 1
fi

# The staged tree: stage-source (the job's before_script) pulled
# this commit's repo image into the cwd. Missing tree means the
# pull failed (repo-image-build never pushed repo-<sha7> for this
# commit, or the step was skipped).
test -f Cargo.toml || {
  echo "dispatch-agent: FATAL: the staged tree is not at the job cwd — did the stage-source step run? repo-image-build must have pushed repo-<sha7> for this commit" >&2
  exit 1
}
REPO_DIR="$PWD"
case "$REPO_DIR" in
  *\'*) echo "dispatch-agent: FATAL: the job cwd carries a quote — refusing to splice it into the seat command" >&2; exit 1 ;;
esac

# /outputs: the dev-VM bootstrap creates it for the seat; re-assert
# the mode idempotently (the dispatch-spike shape).
sudo install -d -m 0777 /outputs

cat "$TASK_FILE" > "$FULL_TASK"
cat >> "$FULL_TASK" <<'CONTRACT_EOF'

## How your work is published (required reading)

Everything else you write is EPHEMERAL — the VM, your opencode
session store, and all files under /outputs except the JSONL below
are destroyed when the run ends. The ONLY channel back to the
dispatch target (a GitLab issue) is:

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
streams to the job log, but the publication target only receives
your proposals.
CONTRACT_EOF
chmod 0644 "$FULL_TASK"

# The seat owns the staged tree (the SaaS materializer's shape), so
# opencode's file tools work in their cwd.
sudo chown -R "$SEAT:$SEAT" "$REPO_DIR"

# Drop to the unprivileged seat and run the session against the
# appliance proxy. The task rides a file: $(cat …) inside double
# quotes hands opencode ONE argv element carrying the file's bytes
# verbatim (command-substitution output is never re-evaluated), so
# quotes, newlines and $ in the task text cannot become shell
# syntax. The session's stdout streams live to the job trace.
set +e
sudo runuser -l "$SEAT" -c "cd '$REPO_DIR' && opencode run --model '$MODEL' \"\$(cat '$FULL_TASK')\""
SESSION_RC=$?
set -e

# Collect-and-fail-loud, never hand-craft: an empty outputs file
# means the session broke its contract — the job goes red and the
# trusted publish gate publishes nothing. A NONEMPTY file with a
# failed session still gets collected and gated (the publish is
# evidence-based, not color-based — the SaaS apply's when:always
# philosophy), while the job itself reports the session's exit.
if [ ! -s "$OUT" ]; then
  echo "dispatch-agent: FATAL: $OUT is empty after the session (exit $SESSION_RC) — the contract requires at least one proposal line; nothing will be published" >&2
  exit 1
fi
echo "dispatch-agent: session exit $SESSION_RC; $OUT carries $(wc -l < "$OUT") proposal line(s) for the host-side publish gate"
exit "$SESSION_RC"
