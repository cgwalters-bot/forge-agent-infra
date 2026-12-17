#!/usr/bin/env bash
# job-script-lint.sh — parse-check every CI job's ASSEMBLED script
# (.gitlab-ci.yml): resolve !reference exactly as GitLab does
# (splice the referenced list into the job's script:) and hand the
# concatenated result to bash -n.
#
# Why this exists: rust-lint's bash -n legs cover scripts/*.sh,
# skill-sh-lint covers the fenced sh blocks in markdown, and
# the CI's own YAML schema validation covers the shape — but
# no check covered the SHELL SYNTAX of the assembled job scripts,
# the largest shell surface in this repo. The gap was real, not
# hypothetical: preparing a past audit dispatch (Dec 2026), a
# delivery block whose heredoc was nested inside a QUOTED
# "$( ... )" command substitution broke the assembled phase-job
# script's parse — a body comment carrying an apostrophe — while
# every existing check stayed green. Verified since: that exact
# break is bash 3.2-only (the macOS dev shell, where the offline
# assembly check runs); bash 5 (the CI image) accepts the form.
# The class is still worth gating for both interpreters: the
# offline gate runs on contributors' bash 3.2, and the assembled
# lint catches every class bash itself rejects — unbalanced
# quotes, unterminated heredocs, broken structure — before a
# runner spends a pipeline on them.
#
# HONESTY — what this is and is not:
# - PARSE check (bash -n), not execution: semantics and exit codes
#   still need the real jobs.
# - bash -n runs under the interpreter on PATH — the CI leg (UBI10,
#   bash 5) and a local dev-shell run (macOS bash 3.2) cover
#   different parser-quirk classes between them; the quoted-
#   "$( ... )"-heredoc apostrophe break is bash-3.2-only, caught
#   by the local run.
# - Each job's own `script:` and literal `before_script:` lists are
#   assembled. after_script and `extends:` are out of scope; the
#   runner's full assembly is GitLab behavior, deliberately not
#   reimplemented here. The narrow bridge's credential-surface gate
#   (the trigger-path "bridge-pin") lives in .agent-job's
#   before_script, which is exactly why before_script is in scope.
# - !reference is resolved recursively (bounded depth), not just one
#   level: phase jobs reference a template before_script that itself
#   references .agent-tools. Anything unresolvable, or deeper than
#   the cap, fails LOUDLY as an unsupported shape — fail-closed,
#   never a silent skip.
# - A template-defined variable must never appear in a presence-
#   based kill list (the AGENT_RUN_ID / AGENT_PROPOSE_MR self-trip:
#   the template default makes the presence check fire on every
#   narrow run); the lint disjoints the two.
# - A run that checks zero scripts FAILS: a moved key or a renamed
#   file must not pass vacuously (the skill-sh-lint rule).
#
# Usage: scripts/job-script-lint.sh [FILE...]
# With no arguments, checks the repo's .gitlab-ci.yml. Arguments
# are for the self-test legs: check those files instead.
#
# Requires python3 with the yaml module (CI installs it with dnf;
# on UBI10 the package name is versioned — python3.14-pyyaml — so
# the leg installs the 'python3*-pyyaml' glob).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ROOT
python3 - "$@" <<'PYEOF'
import os
import re
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    sys.exit(
        "job-script-lint: FAIL: the python3 yaml module is missing — "
        "CI installs it with dnf (on UBI10 the name is versioned: "
        "dnf install 'python3*-pyyaml')"
    )


class Loader(yaml.SafeLoader):
    pass


def ref(loader, node):
    # A !reference is carried as an opaque tuple so script items can
    # be distinguished from plain strings after loading.
    return ("!reference", loader.construct_sequence(node, deep=True))


Loader.add_constructor("!reference", ref)


def die(msg):
    sys.exit(f"job-script-lint: FAIL: {msg}")


MAX_REF_DEPTH = 8


def resolve_items(doc, script, job, depth=0):
    items = []
    for item in script:
        if isinstance(item, str):
            items.append(item)
        elif isinstance(item, tuple) and item[0] == "!reference":
            if depth >= MAX_REF_DEPTH:
                die(
                    f"job '{job}': !reference resolution exceeds {MAX_REF_DEPTH} "
                    "levels — cyclic or runaway references"
                )
            target = doc
            try:
                for key in item[1]:
                    target = target[key]
            except (KeyError, TypeError):
                die(f"job '{job}': !reference target {'.'.join(map(str, item[1]))} does not resolve")
            if not isinstance(target, list):
                die(f"job '{job}': !reference target {'.'.join(map(str, item[1]))} is not a list")
            items.extend(resolve_items(doc, target, job, depth + 1))
        else:
            die(f"job '{job}': unsupported script item {item!r}")
    return items


def assemble(doc, script, job):
    return "\n".join(resolve_items(doc, script, job))


def check_shell(text, label):
    """bash -n one assembled shell block; returns True on failure to parse."""
    fd, tmp = tempfile.mkstemp(suffix=".sh")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return subprocess.run(["bash", "-n", tmp], capture_output=True, text=True)
    finally:
        os.unlink(tmp)


files = sys.argv[1:] or [os.path.join(os.environ["ROOT"], ".gitlab-ci.yml")]
checked = 0
before_checked = 0
failures = 0
for path in files:
    try:
        with open(path) as f:
            docs = list(yaml.load_all(f, Loader=Loader))
    except OSError as e:
        die(f"cannot read {path}: {e}")
    except yaml.YAMLError as e:
        die(f"{path} is not valid YAML: {e}")
    # A spec:inputs header (separated by ---) is legal GitLab CI/CD:
    # it is the pipeline's declared inputs. We lint every document's
    # jobs; the header itself has no script blocks, so merge all
    # mapping documents (later docs win, matching how GitLab
    # resolves the file before pipeline creation).
    doc = {}
    for d in docs:
        if isinstance(d, dict):
            doc.update(d)
    if not doc:
        die(f"{path}: no YAML mapping found")
    for job, spec in doc.items():
        if not isinstance(spec, dict):
            continue
        script = spec.get("script")
        if script is not None:
            # A bare-string script is legal GitLab YAML: one item.
            if isinstance(script, str):
                script = [script]
            if not isinstance(script, list):
                die(f"{path}: job '{job}': script is neither a list nor a string")
            checked += 1
            r = check_shell(assemble(doc, script, job), f"job '{job}' script")
            if r.returncode != 0:
                failures += 1
                first = r.stderr.strip().split("\n")[0]
                print(
                    f"job-script-lint: FAIL: {path}: job '{job}': the assembled "
                    f"script does not parse (bash -n): {first}",
                    file=sys.stderr,
                )
        before = spec.get("before_script")
        if before is None:
            continue
        # A bare-string before_script is legal GitLab YAML too.
        if isinstance(before, str):
            before = [before]
        if not isinstance(before, list):
            die(f"{path}: job '{job}': before_script is neither a list nor a string")
        # Literal-only assembly for templates whose OWN before_script
        # references another YAML anchor (e.g. this file's
        # .agent-job -> .agent-tools): recursion handles one level of
        # that; phase jobs that !reference [.agent-job, before_script]
        # then two — the depth cap covers the real shapes.
        bs_assembled = assemble(doc, before, job)
        if bs_assembled.strip():
            before_checked += 1
            r = check_shell(bs_assembled, f"job '{job}' before_script")
            if r.returncode != 0:
                failures += 1
                first = r.stderr.strip().split("\n")[0]
                print(
                    f"job-script-lint: FAIL: {path}: job '{job}': the assembled "
                    f"before_script does not parse (bash -n): {first}",
                    file=sys.stderr,
                )

if checked == 0:
    die(f"no jobs with a script: list found across {len(files)} file(s) — the lint would pass vacuously")
# The narrow bridge's presence-based kill lists must never name a
# variable this file itself defines a value for: template defaults
# ride every job's environment, so the -n check would fatally fire on
# template-own knobs (the AGENT_RUN_ID/AGENT_PROPOSE_MR class). The
# value-aware pair list is exempt — it exists BECAUSE those names
# carry the checked-in values.
defined_vars = set()
for d in docs:
    if isinstance(d, dict):
        for spec in d.values():
            if isinstance(spec, dict) and isinstance(spec.get("variables"), dict):
                defined_vars.update(spec["variables"])
with open(path) as f:
    raw = f.read()
joined = re.sub(r"\\\n\s*", " ", raw)
for m in re.finditer(r"for knob in ([A-Za-z0-9_ ]+); do", joined):
    for name in m.group(1).split():
        if name in defined_vars:
            die(
                f"{path}: the narrow bridge's kill list names '{name}', which "
                "this file defines a value for — the -n refusal would kill "
                "every narrow run (see AGENT_PROPOSE_MR's self-trip, Dec 2026); "
                "use a value-aware check for it instead"
            )
if failures:
    die(f"{failures} assembled script/before_script block(s) across {len(files)} file(s) do not parse")
print(
    f"job-script-lint: OK — {checked} assembled job script(s) across "
    f"{len(files)} file(s) parse clean (bash -n; parse-only, script: and "
    f"literal before_script lists, !reference resolved recursively; "
    f"{before_checked} before_script block(s) checked)"
)
PYEOF
