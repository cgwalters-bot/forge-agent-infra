#!/usr/bin/env bash
# skill-sh-lint.sh — bash -n every fenced sh/bash block in the
# skills' and task briefings' markdown (.opencode/skills/**/*.md,
# tasks/*.md).
#
# Why this exists: rust-lint's `bash -n` legs cover scripts/ only,
# and the zensical build renders docs/ only (zensical.toml
# docs_dir="docs"), so the dozens of fenced sh blocks in the skills
# and task briefings were guarded by nothing — a skill edit could rot
# syntactically (unbalanced quote, broken heredoc, mangled structure)
# and pass every check (the image-mode skill work alone added ~500
# lines of sh-bearing markdown whose syntax check was necessarily ad
# hoc). This closes the gap the same way the scripts/ legs are
# closed: extract each block, hand it to `bash -n`, fail loudly with
# file + block number + fence line on any parse error.
#
# HONESTY — this is a PARSE check, not a semantic one:
# - Blocks carrying <run-id>/<EVR>-style placeholders still parse,
#   because unquoted < and > tokenize as redirection operators
#   (`scp outs/curl-<EVR>.rpm ...` reads as "stdin from EVR, stdout
#   to .rpm"). The check catches real syntax rot, not placeholder
#   misuse.
# - Placeholders are deliberately NOT substituted before checking:
#   the <...> convention is pre-existing and load-bearing in these
#   files; inventing values here would test the substitution, not
#   the text.
# - Only fences whose info string claims shell (sh, bash, shell) are
#   checked. In this tree the untagged fences are ASCII diagrams and
#   the `dockerfile` fences are Containerfiles; everything that
#   claims to be shell is checked, empty blocks included (they parse
#   trivially — vacuous, not a gap). Backtick fences only: CommonMark
#   also allows tilde (~~~) fences, unused in this tree — one would
#   be skipped, so extend OPEN_RE/CLOSE_RE before relying on it.
# - A shell block that embeds a same-length inner fence (a markdown
#   example inside a heredoc, say) is closed AT the inner fence —
#   CommonMark-correct — and the orphaned real closer then opens a
#   phantom block, so an "unterminated fence" naming the document's
#   LAST fence is the signature of an embedded fence further up,
#   not a missing closer at the named line.
# - A run that finds zero shell blocks FAILS: a moved directory or a
#   renamed glob must not pass silently (the repo's positive-leg
#   rule — a check that cannot fail proves nothing).
#
# Usage: scripts/skill-sh-lint.sh [ROOT...]
# With no arguments, scans the repo's two markdown roots (relative
# to this script's location). Arguments are for the self-test legs:
# scan those paths instead (the repo's own tree is never touched).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BLOCK_TMP="$TMP/block.sh"

# Fence shapes per CommonMark as this tree uses them: an opening
# fence is 3+ backticks (indented at most 3 spaces) optionally
# followed by an info string whose first word is the language; a
# closing fence is backticks alone, at least as long as the opener.
# Backticks live in variables, not inline [[ =~ ]], so the regex is
# literal and readable.
OPEN_RE='^( {0,3})(`{3,})(.*)$'
CLOSE_RE='^( {0,3})(`{3,})[[:space:]]*$'

FILES_SCANNED=0
BLOCKS_CHECKED=0
FAILURES=0

# Collect the file set deterministically (find | sort, NUL-separated
# so paths could not split on spaces; bash 3.2-safe — no mapfile).
FILES=()
if [ "$#" -gt 0 ]; then
    while IFS= read -r -d '' f; do FILES+=("$f"); done \
        < <(find "$@" -type f -name '*.md' -print0 | LC_ALL=C sort -z)
else
    while IFS= read -r -d '' f; do FILES+=("$f"); done \
        < <(find "$ROOT/.opencode/skills" "$ROOT/tasks" \
               -type f -name '*.md' -print0 | LC_ALL=C sort -z)
fi
if [ "${#FILES[@]}" -eq 0 ]; then
    echo "skill-sh-lint: FAIL: no markdown files found under the scanned roots —" >&2
    echo "  did .opencode/skills/ or tasks/ move? A lint over nothing passes vacuously." >&2
    exit 1
fi

check_file() {
    # $1: markdown file. Fence state machine; every shell-tagged
    # block is accumulated into $BLOCK_TMP and parse-checked on its
    # closing fence. An unterminated fence at EOF is markdown rot
    # regardless of language — fail it too.
    local file="$1"
    local rel="${file#"$ROOT"/}"
    local line rest tag fence_len open_fence open_tag open_line
    local lineno=0 nblocks=0
    local in_block=false is_shell=false

    FILES_SCANNED=$((FILES_SCANNED + 1))
    : > "$BLOCK_TMP"
    while IFS= read -r line || [ -n "$line" ]; do
        # read strips only the \n; a CRLF-committed file would carry
        # \r into the fence's info tag (`sh\r` matches no case arm)
        # and the block would be skipped with no signal — the one
        # evasion the review found (SF1). Strip it once, here.
        line="${line%$'\r'}"
        lineno=$((lineno + 1))
        if [ "$in_block" = false ]; then
            if [[ $line =~ $OPEN_RE ]]; then
                open_fence="${BASH_REMATCH[2]}"
                rest="${BASH_REMATCH[3]}"
                # First word of the info string = the language tag
                # (read skips the fence-to-tag spaces CommonMark allows).
                read -r tag _ <<<"$rest" || true
                open_tag="$tag"
                open_line=$lineno
                in_block=true
                case "$tag" in
                    sh|bash|shell)
                        is_shell=true
                        nblocks=$((nblocks + 1))
                        BLOCKS_CHECKED=$((BLOCKS_CHECKED + 1))
                        : > "$BLOCK_TMP"
                        ;;
                    *)
                        is_shell=false
                        ;;
                esac
            fi
        elif [[ $line =~ $CLOSE_RE ]] \
            && [ "${#BASH_REMATCH[2]}" -ge "${#open_fence}" ]; then
            # Closing fence: check the block now, while file/line
            # context is at hand.
            if [ "$is_shell" = true ]; then
                if ! bash -n "$BLOCK_TMP" 2>"$TMP/err"; then
                    echo "skill-sh-lint: FAIL: $rel: shell block $nblocks (fence at line $open_line) does not parse (bash -n):" >&2
                    sed -e "s|$BLOCK_TMP|$rel shell block $nblocks|g" "$TMP/err" >&2
                    FAILURES=$((FAILURES + 1))
                fi
            fi
            in_block=false
            is_shell=false
        elif [ "$is_shell" = true ]; then
            printf '%s\n' "$line" >> "$BLOCK_TMP"
        fi
    done < "$file"
    if [ "$in_block" = true ]; then
        echo "skill-sh-lint: FAIL: $rel: fenced block opened at line $open_line (tag '$open_tag') is never closed" >&2
        FAILURES=$((FAILURES + 1))
    fi
}

for file in "${FILES[@]}"; do
    check_file "$file"
done

if [ "$BLOCKS_CHECKED" -eq 0 ]; then
    echo "skill-sh-lint: FAIL: no fenced sh/bash blocks found in $FILES_SCANNED markdown files —" >&2
    echo "  the lint would pass vacuously; did the fence convention or the tree change?" >&2
    exit 1
fi
if [ "$FAILURES" -gt 0 ]; then
    echo "skill-sh-lint: FAIL: $FAILURES broken block(s) across $FILES_SCANNED markdown files" >&2
    exit 1
fi
echo "skill-sh-lint: OK — $BLOCKS_CHECKED shell blocks across $FILES_SCANNED markdown files parse clean (bash -n; parse-only check)"
