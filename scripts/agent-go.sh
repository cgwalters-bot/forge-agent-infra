#!/bin/bash
# One-shot dispatch: from "I want a remote agent on this" to watching it.
#
#   scripts/agent-go.sh "the task, in plain words" [extra dispatch flags]
#   scripts/agent-go.sh "the task, in plain words" -- --model sol   # -- works as a separator too
#   scripts/agent-go.sh --run-id myrun "..." --model sol --issue 17 --project path/to/proj
#
# Defaults layered under any flags you pass (later flags win in the
# dispatch parser): --provision and --session-driver acp (the
# deadline-aware driver, so a stuck agent cannot burn the budget
# forever). Everything else — the target issue, model, build-env,
# spec, budget — passes straight through to
# scripts/agent-dispatch.sh (see --help there).
#
# The task text rides verbatim into the pipeline's AGENT_TASK variable
# (plus the publication contract the dispatch script appends), so do
# not inline CI-variable references in it — the dispatch guard refuses
# them by design.

set -eu
set -o pipefail

# Shared predicates with agent-dispatch.sh (run_id_valid et al.).
# Absolute, so a caller outside the repo root (or PATH-resolved
# invocation) still finds the guards next to this script.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/dispatch-guards.sh"

usage() {
    cat <<'EOF'
Usage: agent-go.sh [--run-id ID] "task text" [extra dispatch flags]

  --run-id ID   pin the run id (default: g + local timestamp)
  Everything after the task text passes through to agent-dispatch.sh
  (a bare -- right after the task is consumed as a separator and dropped).
  Run from the repo root: relative file flags (e.g. --ssh-key ./key.pub)
  resolve against it.

Watch the run afterwards:
  lrd attach <run-id> --trace     # live ACP session stream (gitlab.com token only)
  lrd attach <run-id>             # SSH seat on the agent's VM (IAP + your run key)
  lrd attach <run-id> --serial    # the VM's serial console
  lrd status <run-id>             # lease facts, one line
EOF
}

RUN_ID=""
if [ "${1:-}" = "--run-id" ]; then
    RUN_ID="${2:-}"
    run_id_valid "$RUN_ID" \
        || { echo "agent-go: --run-id '$RUN_ID' must be 1-16 chars, lowercase [a-z0-9-], not starting or ending with a hyphen" >&2; exit 1; }
    shift 2
fi
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi
TASK="${1:-}"
if [ -z "$TASK" ]; then
    usage >&2
    exit 1
fi
shift
[ "${1:-}" = "--" ] && shift

cd "$SCRIPT_DIR/.."

if [ -z "$RUN_ID" ]; then
    # RFC-1035 label: g + a 12-digit local timestamp, 13 chars.
    RUN_ID="g$(date +%y%m%d%H%M%S)"
fi

TASK_FILE="$(mktemp "${TMPDIR:-/tmp}/agent-go-task.XXXXXX")"
trap 'rm -f "$TASK_FILE"' EXIT
printf '%s\n' "$TASK" > "$TASK_FILE"

# Defaults FIRST so an explicit flag later on the command line wins.
scripts/agent-dispatch.sh "$RUN_ID" --provision --session-driver acp --task-file "$TASK_FILE" "$@"

cat <<EOF

Dispatched: run-id $RUN_ID
Watch it with:
  lrd attach $RUN_ID --trace     # live ACP session stream (pure API; needs a gitlab.com token)
  lrd attach $RUN_ID             # SSH into the agent's VM (IAP; your ADC + run key)
  lrd attach $RUN_ID --serial    # serial console
  lrd status $RUN_ID             # lease facts at a glance

EOF
