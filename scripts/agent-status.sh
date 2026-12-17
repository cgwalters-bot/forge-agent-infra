#!/usr/bin/env bash
# agent-status.sh — inspect remote agent worker (agent-run) dispatches.
#
# Shell is deliberate: OPERATOR tooling running on the operator's
# machine against the GitLab API (the AGENTS.md exception; it
# provisions nothing).
#
# Includes the silent-variable-drop detector: an api-source pipeline
# with zero variables means the dispatch was broken (multipart-form
# `glab api -f` dispatch drops them silently) and the agent phase jobs
# fell through to their manual rule — the pipeline shows "success"
# while the worker never ran.
#
# Machine-readable mode: --json emits one JSON value (an array for
# the listing, an object for the per-run view) with stable fields
# (status, pipeline, job id, run id, variables present, age), and
# --wait polls the per-run view to a terminal state with an
# exit-code contract (0 success / 1 failure / 2 timeout) so
# coordinator loops stop hand-rolling `while sleep 60` polling.
set -euo pipefail

PROJECT_ID=REPLACE_ME_PROJECT_ID
API=https://gitlab.com/api/v4/projects/$PROJECT_ID
REF=main
# A dispatched run is 25 minutes to 3 hours end to end depending on
# model load and task length — the recorded arcs: ~24-47 min for the
# early campaign runs, 2h42m for bwrap-ghsa-1's build-and-experiment
# session against the dispatch job's 3h timeout. The default
# now covers the common maximal arc (a 3h session plus ~30 min of
# provision headroom); teardown and apply run after the session and
# are never waited on. A slow-day watch may still exit 2 mid-run
# (the safe failure: a clear message and a re-invocation) — an
# unwatchably long wait should be an explicit choice, not the
# default's failure mode (bwrap-ghsa-1 needed three watcher
# restarts at the old 3600s).
DEFAULT_WAIT_TIMEOUT=12600
POLL_INTERVAL=30

usage() {
    cat <<EOF
Usage: $0 [RUN_ID] [--tail N] [--artifact] [--pipeline PID]
              [--json] [--wait [TIMEOUT]]

  (no RUN_ID)      Table of recent dispatch pipelines: id, run id,
                   status, variables landed, age.
  RUN_ID           Full status of that run's most recent pipeline:
                   pipeline + per-job statuses, variables, and the
                   dispatch trace tail (last 40 lines by default).
  --tail N         Print the last N lines of the dispatch trace.
  --artifact       Fetch the <run-id>-safe-outputs.jsonl artifact
                   into \$AGENT_MONITOR_DIR (default: current dir).
  --pipeline PID   Inspect this pipeline id instead of resolving
                   RUN_ID's most recent one.
  --json           Machine-readable output: the listing prints a
                   JSON array and the per-run view one JSON object,
                   each item carrying status, pipeline, job id,
                   run id, variables-present count, and age
                   (seconds). No human preamble.
  --wait [TIMEOUT] Per-run view only: poll until the dispatch
                   job reaches a terminal state, then exit with the
                   outcome: 0 success, 1 failure (failed/canceled/
                   skipped, or a terminal pipeline with no dispatch
                   job — the broken-dispatch shape), 2 still not
                   terminal after TIMEOUT seconds (default
                   $DEFAULT_WAIT_TIMEOUT, covering a maximal ~3.5h
                   run; short waits are the explicit choice -
                   the poll lines carry the trace's last line so you
                    can tell working from stuck).
                   An dispatch left "manual" counts as failure:
                   it only happens when the dispatch dropped its
                   variables or did not set LRD_PROVISION.

Token: glab's gitlab.com entry, or GITLAB_COM_TOKEN. Never printed.
EOF
}

die() { echo "agent-status: error: $*" >&2; exit 1; }

RUN_ID="" TAIL=0 ARTIFACT=false PIPELINE="" JSON=false WAIT=0
while [ $# -gt 0 ]; do
    case "$1" in
        --tail) TAIL="${2:-}"; [ "$TAIL" -gt 0 ] 2>/dev/null || die "--tail needs a positive N"; shift 2 ;;
        --artifact) ARTIFACT=true; shift ;;
        --pipeline) PIPELINE="${2:-}"; shift 2 ;;
        --json) JSON=true; shift ;;
        --wait)
            WAIT=$DEFAULT_WAIT_TIMEOUT
            # An optional positive-integer value: consume it only if
            # present (anything else is the next flag or RUN_ID).
            if [ "${2:-}" -gt 0 ] 2>/dev/null; then WAIT="$2"; shift; fi
            shift ;;
        --help|-h) usage; exit 0 ;;
        -*) die "unknown option $1 (see --help)" ;;
        *) if [ -z "$RUN_ID" ]; then RUN_ID="$1"; shift; else die "unexpected argument $1"; fi ;;
    esac
done

[ "$WAIT" = 0 ] || { [ -n "$RUN_ID" ] || [ -n "$PIPELINE" ]; } \
    || die "--wait needs a per-run view: give RUN_ID (or --pipeline PID)"

TOKEN="${GITLAB_COM_TOKEN:-$(awk '/gitlab\.com:/{f=1} f&&/token:/{print $2; exit}' "$HOME/Library/Application Support/glab-cli/config.yml")}"
[ -n "$TOKEN" ] || die "no gitlab.com token (glab config or GITLAB_COM_TOKEN)"

# --- --wait: poll the dispatch job to a terminal state -----------
# Exit contract: 0 success / 1 failure / 2 timeout. Progress lines go
# to stderr so stdout stays parseable (one line, or one JSON object
# with --json).
if [ "$WAIT" != 0 ]; then
    export TOKEN API REF RUN_ID PIPELINE WAIT POLL_INTERVAL JSON_MODE="$([ "$JSON" = true ] && echo 1 || echo 0)"
    set +e
    python3 - <<'PYEOF'
import json, os, sys, time, urllib.request, urllib.error

TOKEN, API = os.environ["TOKEN"], os.environ["API"]
TIMEOUT, INTERVAL = int(os.environ["WAIT"]), int(os.environ["POLL_INTERVAL"])
JSON_MODE = os.environ["JSON_MODE"] == "1"

def get(path):
    req = urllib.request.Request(f"{API}{path}", headers={"PRIVATE-TOKEN": TOKEN})
    try:
        with urllib.request.urlopen(req) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404: return None
        print(f"agent-status: error: API {path} -> HTTP {e.code}", file=sys.stderr); sys.exit(1)

def resolve():
    pid = os.environ.get("PIPELINE") or ""
    if not pid:
        run_id = os.environ["RUN_ID"]
        for p in get(f"/pipelines?ref={os.environ['REF']}&per_page=30&source=api") or []:
            v = {x["key"]: x["value"] for x in (get(f"/pipelines/{p['id']}/variables") or [])}
            if v.get("AGENT_RUN_ID") == run_id:
                return str(p["id"]), v
        print(f"agent-status: error: no dispatch pipeline found for RUN_ID={run_id}", file=sys.stderr)
        sys.exit(1)
    v = {x["key"]: x["value"] for x in (get(f"/pipelines/{pid}/variables") or [])}
    return pid, v

# Terminal for the wait: a finished dispatch job, or a finished
# pipeline with no dispatch job (broken dispatch), or a job left
# manual (variables dropped / not provisioned). The session job is
# the outcome-bearing phase of the three (provision/session/
# teardown): like the old agent-run job, its terminal state means the
# worker's output is decided (the teardown and apply phases may
# still be finishing).
JOB_TERMINAL = {"success", "failed", "canceled", "skipped"}
PIPELINE_TERMINAL = {"success", "failed", "canceled", "skipped"}

def snapshot():
    p = get(f"/pipelines/{PID}")
    jobs = get(f"/pipelines/{PID}/jobs") or []
    aj = next((j for j in jobs if j["name"] == "dispatch"), None)
    return p, aj

# The job trace is LIVE (the agent stream tees into it in real
# time — the traceability contract in .gitlab-ci.yml); waiting
# should therefore be watching. Fetch its final line so each poll
# shows what the worker is actually doing, not just "running".
# Best-effort: a missing/empty trace (job not started yet, or the
# API has no bytes) prints nothing rather than an error — the
# status line alone is still correct.
def trace_last_line(job):
    if not job: return None
    req = urllib.request.Request(f"{API}/jobs/{job['id']}/trace",
                                 headers={"PRIVATE-TOKEN": TOKEN})
    try:
        with urllib.request.urlopen(req) as r:
            text = r.read().decode("utf-8", "replace")
    except (urllib.error.HTTPError, urllib.error.URLError):
        return None
    lines = [l for l in text.splitlines() if l.strip()]
    return lines[-1] if lines else None

PID, variables = resolve()
p0, aj0 = snapshot()
if not JSON_MODE:
    # Printed ONCE, before the poll loop: where the live view is
    # and how to get more of it than one line per poll.
    run_arg = os.environ.get("RUN_ID") or "<run-id>"
    print(f"agent-status: waiting on pipeline {PID} — the job log is LIVE and streams the worker's output as it runs.", file=sys.stderr)
    print(f"agent-status: full view: {(p0 or {}).get('web_url', 'the pipeline page')} (the dispatch job's log), or re-run: scripts/agent-status.sh {run_arg} --tail 40", file=sys.stderr)
start = time.monotonic()
status, note = None, ""
while True:
    p, aj = snapshot()
    js = aj["status"] if aj else None
    if js in JOB_TERMINAL or js == "manual":
        status, note = js, ""
        break
    if p["status"] in PIPELINE_TERMINAL:
        # Pipeline done without a finished dispatch job. Always a
        # FAILURE per the documented exit contract: the no-dispatch
        # shape is the broken dispatch this flag exists to catch (a
        # green pipeline with the worker never having run), not a
        # success.
        status = js or p["status"]
        note = "pipeline is terminal with no dispatch job: the dispatch was broken (dropped variables?)" if aj is None else ""
        break
    if not JSON_MODE:
        line = f"agent-status: waiting: pipeline {PID} [{p['status']}] dispatch [{js or 'not created yet'}]"
        # The waiting IS the watching: append the trace's last line
        # each cycle so a growing log reassures and a frozen one
        # stands out (a trace still growing is working; frozen past
        # ~10 min is stuck — see docs/dispatch-reference.md).
        last = trace_last_line(aj) if aj and aj["status"] == "running" else None
        if last:
            line += f"\nagent-status: trace: {last[:200]}"
        print(line, file=sys.stderr)
    if time.monotonic() - start >= TIMEOUT:
        print(f"agent-status: timed out after {TIMEOUT}s (pipeline {PID} [{p['status']}], dispatch [{js or 'not created yet'}])", file=sys.stderr)
        result = {"status": js or p["status"], "result": "timeout", "pipeline": int(PID),
                  "job_id": aj["id"] if aj else None,
                  "run_id": variables.get("AGENT_RUN_ID"),
                  "variables_present": len(variables)}
        if JSON_MODE: print(json.dumps(result))
        sys.exit(2)
    time.sleep(INTERVAL)

result = {"status": status, "result": "success" if status == "success" else "failure",
          "pipeline": int(PID), "job_id": aj["id"] if aj else None,
          "run_id": variables.get("AGENT_RUN_ID"),
          "variables_present": len(variables)}
if note: result["note"] = note
if JSON_MODE:
    print(json.dumps(result))
else:
    line = f"agent-status: run {result['run_id'] or '?'} pipeline {PID}: dispatch {status}"
    if note: line += f" ({note})"
    print(line)
sys.exit(0 if status == "success" else 1)
PYEOF
    code=$?
    set -e
    exit "$code"
fi

export TOKEN API REF RUN_ID PIPELINE JSON_MODE="$([ "$JSON" = true ] && echo 1 || echo 0)"

# --- Phase 1: resolve + gather state (python, urllib) -----------------
# Prints either the listing (table, or a JSON array with --json) or a
# JSON detail blob.
if [ -z "$RUN_ID" ] && [ -z "$PIPELINE" ]; then LIST_ONLY=1; else LIST_ONLY=0; fi
STATE=$(LIST_ONLY="$LIST_ONLY" python3 - <<'PYEOF'
import json, os, sys, urllib.request, urllib.error
from datetime import datetime, timezone

TOKEN, API, REF = os.environ["TOKEN"], os.environ["API"], os.environ["REF"]
JSON_MODE = os.environ["JSON_MODE"] == "1"

def get(path):
    req = urllib.request.Request(f"{API}{path}", headers={"PRIVATE-TOKEN": TOKEN})
    try:
        with urllib.request.urlopen(req) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404: return None
        print(f"agent-status: error: API {path} -> HTTP {e.code}", file=sys.stderr); sys.exit(1)

def pipelines():
    return get(f"/pipelines?ref={REF}&per_page=30&source=api") or []

def variables(pid):
    return {x["key"]: x["value"] for x in (get(f"/pipelines/{pid}/variables") or [])}

def age(iso):
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return int((datetime.now(timezone.utc) - dt).total_seconds())
    except Exception:
        return None

def listing_item(p):
    v = variables(p["id"])
    return {"pipeline": p["id"], "run_id": v.get("AGENT_RUN_ID"),
            "status": p["status"], "variables_present": len(v),
            "age": age(p.get("created_at", ""))}

if os.environ["LIST_ONLY"] == "1":
    items = [listing_item(p) for p in pipelines()]
    # ALWAYS the JSON array into STATE — the shell renders the human
    # table from it (the old shape printed the table here, and the
    # display-stripping restructure then json.loads'd it: the no-arg
    # listing died with a traceback instead of printing).
    print(json.dumps(items))
    sys.exit(0)

pid = os.environ.get("PIPELINE") or ""
matches = []
if not pid:
    run_id = os.environ["RUN_ID"]
    for p in pipelines():
        v = variables(p["id"])
        if v.get("AGENT_RUN_ID") == run_id:
            jobs = get(f"/pipelines/{p['id']}/jobs") or []
            aj = next((j for j in jobs if j["name"] == "dispatch"), None)
            matches.append({"id": str(p["id"]), "status": p["status"],
                            "job": ({"id": aj["id"], "status": aj["status"]} if aj else None)})
    if not matches:
        print(f"agent-status: error: no dispatch pipeline found for RUN_ID={run_id}", file=sys.stderr); sys.exit(1)
    # Display the most recent, but artifact fetches want the newest
    # pipeline whose dispatch actually succeeded (a later
    # canceled dupe must not shadow a good run).
    pid = matches[0]["id"]
else:
    matches = [{"id": pid}]

p = get(f"/pipelines/{pid}")
if not p:
    print(f"agent-status: error: pipeline {pid} not found", file=sys.stderr); sys.exit(1)
v = variables(pid)
jobs = get(f"/pipelines/{pid}/jobs") or []
agent_jobs = [j for j in jobs if j["name"] == "dispatch"]
print(json.dumps({
    "run_id": v.get("AGENT_RUN_ID"),
    "pipeline": {"id": pid, "status": p["status"], "source": p.get("source"),
                 "web_url": p.get("web_url"), "age": age(p.get("created_at",""))},
    # Variable NAMES and value lengths only, never values: the
    # machine path is what a coordinator logs and relays, and
    # per-dispatch pipeline variables can carry credentials (e.g.
    # AGENT_HOMEGIT_TOKEN) — a bare length is enough to spot a
    # dropped-variable dispatch. Values appear ONLY in the
    # display-only field below, which the machine paths strip.
    "variables": {k: len(val) for k, val in v.items()},
    "variables_present": len(v),
    # Display-only, 80-char truncated, stripped from --json/--list
    # output by the machine paths; the human renderer's only source
    # of values.
    "_variables_display": {k: (val if len(val) <= 80 else val[:77] + "...") for k, val in v.items()},
    "jobs": [{"id": j["id"], "name": j["name"], "status": j["status"]} for j in jobs],
    "agent_session_job": ({"id": agent_jobs[0]["id"], "status": agent_jobs[0]["status"]} if agent_jobs else None),
    "matches": matches,
}))
PYEOF
)

# The machine paths must never carry values: strip the display-only
# field before echoing.
strip_display() { STATE="$STATE" python3 -c 'import json,os; d=json.loads(os.environ["STATE"]); d.pop("_variables_display", None); print(json.dumps(d))'; }

# --- Phase 2: render / fetch ------------------------------------------

if [ "$LIST_ONLY" = 1 ]; then
    if [ "$JSON" = true ]; then
        # STATE prints as-is: the listing's items carry no
        # display-only field (that is the per-run detail blob's
        # shape), and strip_display assumes an OBJECT (dict.pop
        # with a default) — the array would trip it.
        printf '%s\n' "$STATE"
    else
        # The human table, rendered from the JSON STATE (the
        # listing python emits only JSON now; the table is a
        # display, and displays render at the edge).
        STATE="$STATE" python3 - <<'PYEOF'
import json, os

items = json.loads(os.environ["STATE"])
print(f"{'pipeline':<12} {'run id':<16} {'status':<18} {'vars':<5} age")
for it in items:
    age = it.get("age")
    if age is None:
        human = "?"
    else:
        mins, secs = divmod(int(age), 60)
        hrs, mins = divmod(mins, 60)
        human = f"{hrs}h" if hrs else (f"{mins}m" if mins else f"{secs}s")
    print(f"{it['pipeline']:<12} {it['run_id'] or '-':<16} {it['status']:<18} "
          f"{it['variables_present']:<5} {human}")
PYEOF
    fi
    exit 0
fi

# Machine-readable mode: the detail blob IS the output; no preamble,
# no trace tail (fetch the trace via the API when needed).
if [ "$JSON" = true ]; then
    strip_display
    exit 0
fi

STATE="$STATE" python3 - <<'PYEOF'
import json, os, sys
d = json.loads(os.environ["STATE"])
p = d["pipeline"]
print(f"== pipeline {p['id']}  [{p['status']}]  source={p['source']}  age={p['age']}s")
print(f"   {p['web_url']}")
print("== jobs")
for j in d["jobs"]:
    print(f"  {j['id']:<12} {j['name']:<12} {j['status']}")
v = d["variables"]
print("== variables")
if not v:
    print("""  !! WARNING: this pipeline has ZERO variables.
  !! An api-source pipeline with no variables means the dispatch was
  !! broken (multipart-form dispatch drops them silently) and the
  !! agent phase jobs fell through to their manual rule: the pipeline
  !! can show success while the worker never ran. Re-dispatch with
  !! scripts/agent-dispatch.sh (JSON body).""")
else:
    # The display-only field carries truncated values for the human
    # path; the names+lengths field is for machines.
    for k, val in (d.get("_variables_display") or {}).items():
        print(f"  {k} = {val}")
PYEOF

JOBID=$(STATE="$STATE" python3 -c 'import json,os; d=json.loads(os.environ["STATE"]); print(d["agent_session_job"]["id"] if d["agent_session_job"] else "")')
JOBSTATUS=$(STATE="$STATE" python3 -c 'import json,os; d=json.loads(os.environ["STATE"]); print(d["agent_session_job"]["status"] if d["agent_session_job"] else "")')
if [ -z "$JOBID" ]; then
    echo "agent-status: no dispatch job in this pipeline" >&2
    exit 0
fi
echo "dispatch job: $JOBID [$JOBSTATUS]"

if [ "$TAIL" -gt 0 ]; then
    echo "== dispatch trace (last $TAIL lines)"
    curl -sS -H "PRIVATE-TOKEN: $TOKEN" "$API/jobs/$JOBID/trace" | tail -n "$TAIL" || echo "  (no trace yet)"
fi

if [ "$ARTIFACT" = true ]; then
    RID=$(STATE="$STATE" python3 -c 'import json,os; print(json.loads(os.environ["STATE"]).get("run_id",""))')
    [ -n "$RID" ] || die "cannot resolve run id for artifact fetch"
    # Prefer the most recent pipeline whose dispatch SUCCEEDED;
    # the newest pipeline for the run id may be a canceled dupe with no
    # artifacts.
    ARTJOB=$(STATE="$STATE" python3 - <<'PYEOF'
import json, os
d = json.loads(os.environ["STATE"])
cands = [m for m in d.get("matches", []) if m.get("job", {}).get("status") == "success"]
if not cands:
    j = d.get("agent_session_job") or {}
    if j.get("status") == "success": cands = [{"job": j}]
print(f"{cands[0]['job']['id']}" if cands else "")
PYEOF
)
    if [ -z "$ARTJOB" ]; then
        die "no successful dispatch for this run id yet (newest dispatch status: $JOBSTATUS; artifacts are only exposed on success)"
    fi
    OUT="${AGENT_MONITOR_DIR:-.}/$RID-safe-outputs.jsonl"
    if curl -sSf -H "PRIVATE-TOKEN: $TOKEN" "$API/jobs/$ARTJOB/artifacts/$RID-safe-outputs.jsonl" -o "$OUT" 2>/dev/null && [ -s "$OUT" ]; then
        echo "fetched $OUT (dispatch job $ARTJOB)"
    else
        rm -f "$OUT"
        die "artifact $RID-safe-outputs.jsonl not available from job $ARTJOB"
    fi
fi
