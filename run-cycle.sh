#!/bin/bash
# fl4write (Fl4wRite) runner — deployed on gpu-host
# Audit 2026-09-01 (lane F): set -uo pipefail, flock against overlapping crons,
# per-repo budget 900s (the old 300s was smaller than any inner timeout — every
# real fix attempt guaranteed a mid-flight kill), self-update failures logged,
# ERR tails widened, ALERT lines surfaced unconditionally, log capped.
set -uo pipefail

LOG=~/workspaces/fl4write/runner.log

# One runner at a time (worst case 31 x 900s can exceed the hourly cron interval).
# MECE round-1 (glm F1-5): the lock lived in WORLD-WRITABLE /tmp — any local
# user could hold or symlink it and silently suppress every cycle. It now
# lives in the runner's own ~/.fl4write state dir.
mkdir -p ~/.fl4write || { echo "$(date -Iseconds) ERR: cannot create ~/.fl4write — aborting" >> "$LOG"; exit 1; }
# F12-E001 (round 12, terra DOM-E): lock SETUP failures must not look like
# normal contention — a missing flock tool (rc 127) or an unopenable lock
# file used to reach '|| exit 0' and silently skip the whole fleet as healthy
if ! command -v flock >/dev/null 2>&1; then
    echo "$(date -Iseconds) ERR: flock tool missing — aborting cycle" >> "$LOG"
    exit 1
fi
if ! exec 9>~/.fl4write/runner.lock 2>>"$LOG"; then
    echo "$(date -Iseconds) ERR: cannot open runner.lock — aborting cycle" >> "$LOG"
    exit 1
fi
flock -n 9 2>>"$LOG" || {
    rc=$?
    if [ "$rc" -eq 1 ]; then exit 0; fi  # genuine contention: another cycle runs
    echo "$(date -Iseconds) ERR: flock failed rc=$rc — aborting cycle" >> "$LOG"
    exit 1
}

if [ -z "${CODESITTER_GITHUB_TOKEN:-}" ]; then
    _gh_tok=$(gh auth token 2>/dev/null || true)
    export CODESITTER_GITHUB_TOKEN="$_gh_tok"
    unset _gh_tok
fi
if [ -n "${CODESITTER_GITHUB_TOKEN:-}" ] && command -v gh >/dev/null 2>&1; then
    if ! gh auth status --hostname github.com >/dev/null 2>&1; then
        echo "$(date -Iseconds) WARN: gh auth status failed — GitHub mirror/PRs degraded this cycle (Forgejo continues)" >> "$LOG"
        unset CODESITTER_GITHUB_TOKEN
    fi
elif [ -z "${CODESITTER_GITHUB_TOKEN:-}" ]; then
    echo "$(date -Iseconds) WARN: no GitHub token available — GitHub repos skipped/degraded (Forgejo continues)" >> "$LOG"
fi

# MECE round-6 (sol F6-E05): a failed cd silently ran the cycle from an
# unintended directory (or 'check-dirty clean' certified a MISSING checkout)
cd ~/workspaces/fl4write || { echo "$(date -Iseconds) ERR: cannot cd to ~/workspaces/fl4write" >> "$LOG"; exit 1; }

# F11-E001 (round 11, luna-max2 DOM-E): the C2 guard is the runner's own
# hygiene law — uncommitted files are invisible to git pull and silently
# change what the runner executes. Run it EVERY cycle BEFORE self-update; a
# dirty checkout must not run (the guard was previously never invoked).
if ! GUARD_OUT=$(bash check-dirty.sh 2>&1); then
    echo "$(date -Iseconds) $GUARD_OUT" >> "$LOG"
    echo "$(date -Iseconds) ERR: dirty checkout — cycle ABORTED (commit/stash before the runner self-pulls)" >> "$LOG"
    exit 1
fi

# Self-update — pull FAILURE IS FATAL: running stale code reviews today's PRs
# with yesterday's rules and posts wrong reviews (F11-E001; previously an
# alert-and-continue that silently degraded every cycle after a failed pull).
if ! git pull -q origin main 2>>"$LOG"; then
    echo "$(date -Iseconds) ERR: self-update (git pull) failed — cycle ABORTED (retry next hour)" >> "$LOG"
    exit 1
fi

# Hosts without a local model config store read the model key from .bashrc.
# Non-interactive shells never reach .bashrc exports, so pull it here.
# Cycle-4: strip exactly one wrapping quote layer (single or double).
# The old `tr -d '"'` deleted every INTERIOR quote and never touched
# single quotes, so export K='"v"' and export K='v' both authed 401.
# Review round 2: also tolerate trailing whitespace and trailing
# `# comments` (comment stripping skips quote-led values so quoted
# secrets containing ` #` survive; unbalanced quotes stay visibly broken).
_bashrc_export() {  # $1 = VAR name; prints the unquoted value or nothing
    grep -E "^[[:space:]]*export[[:space:]]+$1=" ~/.bashrc 2>/dev/null \
        | head -1 | cut -d= -f2- \
        | sed -e "/^[\"']/!s/[[:space:]][[:space:]]*#.*$//" \
              -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
              -e 's/^\"\([^\"]*\)\".*$/\1/' -e "s/^'\([^']*\)'.*$/\1/"
}
# --- credential delivery, cron-safe (t_0a2166a1, 2026-11-20) -------------
# Since the 2026-11-15 .bashrc refactor the runner host's secrets live in a
# 0600 env file that ~/.bashrc SOURCES for interactive shells. cron never
# sources .bashrc and the literal-export greps no longer match it, so the
# armed 2026-11-20 cycles ran unauthenticated (56 x Forgejo 403 listings
# while the summary said "16 ok / 0 errors"). Extract the credentials from
# that file DIRECTLY here. Laws: an already-exported value (cron line,
# interactive shell) always wins over the file; a file readable by
# group/other is REFUSED, never read (chmod 600 — reading a permissive
# secret file would launder the exposure into live credentials); VALUES
# ARE NEVER LOGGED, only which name resolved. The .bashrc fallbacks below
# stay for hosts that still inline literal exports.
FL4WRITE_ENV_FILE=${FL4WRITE_ENV_FILE:-$HOME/.config/fl4write/env}
_ENV_FILE_USABLE=no
if [ -f "$FL4WRITE_ENV_FILE" ]; then
    _env_mode=$(stat -c %a "$FL4WRITE_ENV_FILE" 2>/dev/null || stat -f %Lp "$FL4WRITE_ENV_FILE" 2>/dev/null || echo '?')
    case "$_env_mode" in
        600|400) _ENV_FILE_USABLE=yes ;;
        *)
            echo "$(date -Iseconds) ALERT: $FL4WRITE_ENV_FILE mode $_env_mode is not owner-private — NOT read; chmod 600 it or deliver credentials another way (this cycle runs without them)" >> "$LOG"
            ;;
    esac
elif [ -z "${CODESITTER_FORGEJO_TOKEN:-}${CODESITTER_DEEPSEEK_KEY:-}" ]; then
    echo "$(date -Iseconds) WARN: $FL4WRITE_ENV_FILE missing and no credentials in the environment — Forgejo listings fail auth this cycle" >> "$LOG"
fi
_env_file_export() {  # $1 = VAR name; prints the unquoted value or nothing
    # Self-contained on purpose (like _bashrc_export above, tests extract
    # and execute this body standalone). Tolerates bare AND export-prefixed
    # assignments — the env file uses bare lines; same quote rules as
    # _bashrc_export (one wrapping layer stripped, interior quotes kept).
    grep -E "^[[:space:]]*(export[[:space:]]+)?$1=" "$FL4WRITE_ENV_FILE" 2>/dev/null \
        | head -1 | cut -d= -f2- \
        | sed -e "/^[\"']/!s/[[:space:]][[:space:]]*#.*$//" \
              -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
              -e 's/^\"\([^\"]*\)\".*$/\1/' -e "s/^'\([^']*\)'.*$/\1/"
}
for _cred in CODESITTER_DEEPSEEK_KEY CODESITTER_FORGEJO_TOKEN FL4WRITE_FORGEJO_API_BASE; do
    if [ -z "${!_cred:-}" ] && [ "$_ENV_FILE_USABLE" = yes ]; then
        _val=$(_env_file_export "$_cred")
        if [ -n "$_val" ]; then
            export "$_cred=$_val"
            echo "$(date -Iseconds) env-file: $_cred loaded (0600 env file, cron-safe path)" >> "$LOG"
        fi
    fi
    unset _val
done
unset _cred _env_mode
# --- end credential delivery --------------------------------------------
if [ -z "${CODESITTER_DEEPSEEK_KEY:-}" ]; then
    _ds_key=$(_bashrc_export CODESITTER_DEEPSEEK_KEY)
    export CODESITTER_DEEPSEEK_KEY="$_ds_key"
    unset _ds_key
fi
# Forgejo fleet (2026-09-01, CEO-approved): same .bashrc-invisible-to-cron
# extraction for the Forgejo bot token — inert until the key exists (empty
# export + zero active forgejo configs = never called).
if [ -z "${CODESITTER_FORGEJO_TOKEN:-}" ]; then
    _fj_tok=$(_bashrc_export CODESITTER_FORGEJO_TOKEN)
    export CODESITTER_FORGEJO_TOKEN="$_fj_tok"
    unset _fj_tok
fi

# Lever 3b (2026-09-27): the tracked fl4write config takes its LAN model
# endpoint from the environment (${FL4WRITE_MODEL_ENDPOINT} placeholder).
# Without it the hourly scheduler alert-fallbacks this repo every cycle.
if [ -z "${CODESITTER_FORGEJO_TOKEN:-}" ] && [ -z "${CODESITTER_GITHUB_TOKEN:-}" ]; then
    echo "$(date -Iseconds) ERROR: neither CODESITTER_FORGEJO_TOKEN nor CODESITTER_GITHUB_TOKEN is set — cycle ABORTED" >> "$LOG"
    exit 1
fi
if [ -z "${FL4WRITE_MODEL_ENDPOINT:-}" ]; then
    export FL4WRITE_MODEL_ENDPOINT=http://127.0.0.1:46378/v1/chat/completions
fi

# Telemetry custody (card t_dd1d922a; enforced F1, card t_1030735e):
# refusal/compliance records MUST reach the append-only journald sink
# (FL4WRITE_TELEMETRY=journald:<ident>) before the cycle may act — emit()
# now refuses custody kinds on any file sink, so a cycle that started
# without custody would die on its first refusal record. Probe the sink —
# write a record, READ IT BACK, and require custody:true — and refuse to
# cycle when it is not the custody sink. Fail-closed by design: a local
# buffer would be writable by this same account and would defeat the
# custody property. Undo = delete this block.
if ! CUSTODY_PROBE=$(python3 -m fl4write.telemetry --probe --require-custody 2>>"$LOG"); then
    echo "$(date -Iseconds) CUSTODY-GAP: telemetry sink not append-only custody — cycle ABORTED (no writes without a custody record): $CUSTODY_PROBE" >> "$LOG"
    exit 1
fi
echo "$(date -Iseconds) custody: $CUSTODY_PROBE" >> "$LOG"

# Forgejo api_base (2026-11-01): the tracked *.fj.fl4write.yaml configs carry
# ${FL4WRITE_FORGEJO_API_BASE} — the tailnet host literal lives in the RUNNER
# environment, never in the public repo. Same .bashrc extraction as the
# tokens above; deliberately NO tracked default (a default would put the host
# literal back in the repo). When this stays empty the ${VAR} expansion
# aborts config load fail-loud (config.py, Lever 3b) and the Forgejo repos
# alert-fallback the cycle until the runner host's ~/.bashrc exports it.
if [ -z "${FL4WRITE_FORGEJO_API_BASE:-}" ]; then
    _fj_base=$(_bashrc_export FL4WRITE_FORGEJO_API_BASE)
    export FL4WRITE_FORGEJO_API_BASE="$_fj_base"
    unset _fj_base
fi
if [ -z "${FL4WRITE_FORGEJO_API_BASE:-}" ]; then
    echo "$(date -Iseconds) WARN: FL4WRITE_FORGEJO_API_BASE empty after extraction — the Forgejo configs' api_base placeholder fails load-loud and those repos alert-fallback this cycle (export it in ~/.bashrc on the runner host)" >> "$LOG"
fi

# Bound the host ceiling by available CPUs and the supported worker range.
NPROC=$(nproc 2>/dev/null || echo 4)
HOST_MAX_POOL=${FL4WRITE_MAX_POOL:-4}
[[ "$HOST_MAX_POOL" =~ ^[0-9]+$ ]] || HOST_MAX_POOL=4
HOST_MAX_POOL=$((10#$HOST_MAX_POOL))
[ "$HOST_MAX_POOL" -lt 1 ] && HOST_MAX_POOL=1
[ "$HOST_MAX_POOL" -gt 8 ] && HOST_MAX_POOL=8
[ "$HOST_MAX_POOL" -gt "$NPROC" ] && HOST_MAX_POOL=$NPROC
[ "$HOST_MAX_POOL" -lt 1 ] && HOST_MAX_POOL=1
POOL=$HOST_MAX_POOL
if [ -n "${FL4WRITE_POOL:-}" ]; then
    POOL_REQ=$FL4WRITE_POOL
    [[ "$POOL_REQ" =~ ^[0-9]+$ ]] || POOL_REQ=4
    POOL_REQ=$((10#$POOL_REQ))
    POOL=$(( POOL_REQ < NPROC ? (POOL_REQ < 4 ? POOL_REQ : 4) : (NPROC < 4 ? NPROC : 4) ))
    [ "$POOL" -lt 1 ] && POOL=1
fi

# SCALE Phase 2: tiered due-list + process pool (consensus-gated, #6).
# The scheduler is invoked EXACTLY ONCE (Sol#2: three invocations = 3x the
# probe cost + fragile grep-splitting); its JSON envelope carries due files,
# alerts, and counts; scheduler FAILURE is a loud exit, never 0-ok/0-err
# (Sol#1: a dead scheduler used to look like a healthy empty cycle).
mkdir -p logs
mkdir -p ~/.fl4write
if [ -n "${FL4WRITE_POOL:-}" ]; then
    python3 -m fl4write.tiers --plan --pool "$POOL" *.fl4write.yaml > ~/.fl4write/plan.json 2>>"$LOG"
else
    python3 -m fl4write.tiers --plan --max-pool "$HOST_MAX_POOL" *.fl4write.yaml > ~/.fl4write/plan.json 2>>"$LOG"
fi
PLAN_RC=$?
PLAN=$(cat ~/.fl4write/plan.json 2>/dev/null)
# MECE round-2 (sol F2-001): keep the scheduler's OWN exit status; also
# refuse output that is not JSON at all
# MECE rounds 2-3 (sol F2-001 report; luna F3-001 CRITICAL reopen): the arm
# BELOW once CLEARED valid JSON plans (arm body PLAN="") — every hourly cycle
# died with "tier scheduler failed" since 720f6b9. Valid JSON must be KEPT;
# only non-JSON output is cleared.
case "$PLAN" in
    ""|'{'*) ;;
    *) PLAN="" ;;
esac
# MECE round-4 (terra F4-401): "starts with {" is not JSON — "{not-json"
# slipped past and the downstream parsers silently produced an empty plan
# (quiet no-op, breaking the loud-failure contract)
 printf '%s' "$PLAN" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>>"$LOG" || PLAN=""
if [ $PLAN_RC -ne 0 ] || [ -z "$PLAN" ]; then
    echo "$(date -Iseconds) ERR: tier scheduler failed — fleet NOT cycled this hour" >> "$LOG"
    exit 1
fi
# MECE round-6 (sol F6-E04): valid JSON with the WRONG SHAPE ({"due": null})
# used to pass syntax validation and silently become an empty successful
# cycle — validate the envelope: due/alerts must be string lists, summary str
if !  printf '%s' "$PLAN" | python3 -c 'import json,sys
p = json.load(sys.stdin)
ok = isinstance(p, dict) \
     and isinstance(p.get("due"), list) and all(isinstance(d, str) for d in p["due"]) \
     and isinstance(p.get("alerts"), list) and all(isinstance(a, str) for a in p["alerts"]) \
     and isinstance(p.get("summary"), str) \
     and isinstance(p.get("est_cycle_s"), (int, float)) \
     and not isinstance(p.get("est_cycle_s"), bool) \
     and ("pool" not in p or (isinstance(p["pool"], int) and not isinstance(p["pool"], bool) and 1 <= p["pool"] <= 8))
sys.exit(0 if ok else 1)' 2>>"$LOG"; then
    echo "$(date -Iseconds) ERR: tier scheduler plan MALFORMED (shape) — fleet NOT cycled this hour" >> "$LOG"
    exit 1
fi
if [ -z "${FL4WRITE_POOL:-}" ]; then
    POOL=$(printf '%s' "$PLAN" | python3 -c 'import json,sys; p=json.load(sys.stdin); print(min(int(sys.argv[1]), p.get("pool", int(sys.argv[1]))))' "$HOST_MAX_POOL")
fi
PLAN_ALERTS=$( printf '%s' "$PLAN" | python3 -c "import json,sys; [print('ALERT: '+a) for a in json.load(sys.stdin).get('alerts',[])]" 2>/dev/null)
PLAN_SUMMARY=$( printf '%s' "$PLAN" | python3 -c "import json,sys; print(json.load(sys.stdin).get('summary',''))" 2>/dev/null)
[ -n "$PLAN_SUMMARY" ] && echo "$(date -Iseconds) $PLAN_SUMMARY" >> "$LOG"
if [ -n "$PLAN_ALERTS" ]; then
    echo "$PLAN_ALERTS" | while read -r line; do echo "$(date -Iseconds) $line" >> "$LOG"; done
fi

# mapfile = no word-splitting on filenames with spaces (Sol#3).
# F7-E001: NUL-delimited dispatch — a due path containing a NEWLINE used to
# split into multiple worker records (the intended config was skipped)
mapfile -d '' -t DUE_FILES < <( printf '%s' "$PLAN" | python3 -c "import json,sys; [print(f, end='\0') for f in json.load(sys.stdin).get('due',[])]" 2>/dev/null)

# stale result files cleared BEFORE dispatch (the Critic's amendment)
for f in "${DUE_FILES[@]}"; do
    rm -f "logs/$(printf '%s' "$f" | tr '/' '_').result"
done

run_one() {
    set -uo pipefail
    f="$1"
    exec 9>&-  # NEVER inherit the flock fd — orphaned workers must not
               # silently block the next cycle (the Architect's trap)
    slug=$(printf '%s' "$f" | tr '/' '_')
    _t0=$(python3 -c 'import time; print(f"{time.monotonic():.6f}")' 2>/dev/null || echo 0)
    OUT=$(timeout -k 30 900 python3 -m fl4write.cli "$f" --fixes --issues 2>&1)
    rc=$?
    _t1=$(python3 -c 'import time; print(f"{time.monotonic():.6f}")' 2>/dev/null || echo 0)
    _elapsed=$(python3 -c 'import sys; a,b=float(sys.argv[1]),float(sys.argv[2]); print(f"{max(0.0,b-a):.6f}")' "$_t0" "$_t1" 2>/dev/null || echo 0)
    # full detail to the per-repo log; runner.log keeps the aggregate surface
    printf '%s\n' "$OUT" >> "logs/$slug.log" 2>/dev/null || true
    tail -c 100k "logs/$slug.log" > "logs/$slug.log.tmp" 2>/dev/null && mv "logs/$slug.log.tmp" "logs/$slug.log" || rm -f "logs/$slug.log.tmp"
    # the grep contract survives: ALERTs + cycle lines + ERR tails -> runner.log
    printf '%s\n' "$OUT" | grep "ALERT" | while read -r line; do
        echo "$(date -Iseconds) $line" >> "$LOG"
    done
    CYCLE_LINE=$(printf '%s\n' "$OUT" | grep -m1 "^fl4write cycle:" || true)
    printf '%s\n' "$OUT" | grep "^fl4write cycle:" | while read -r line; do
        echo "$(date -Iseconds) $line" >> "$LOG"
    done
    _cycle_ok=0
    if [ $rc -eq 0 ] && printf '%s\n' "$OUT" | grep -q "^fl4write cycle:"; then
        echo 0 > "logs/$slug.result"
        _cycle_ok=1
    else
        echo "$(date -Iseconds) ERR: $f — $(printf '%s\n' "$OUT" | tail -5)" >> "$LOG"
        echo 1 > "logs/$slug.result"
    fi
    # S3 (QUALITY-LOOP §5): emit one cycle_repo event per repo per cycle even on failure/timeout.
    _cycle_repo=$(printf '%s\n' "$CYCLE_LINE" | sed -n 's/.* repo=\([^ ]*\).*/\1/p')
    if [ -z "$_cycle_repo" ] && [ -f "$f" ]; then
        _cycle_repo=$(sed -n 's/^[[:space:]]*repo:[[:space:]]*["'\'']*\([^"'\''#[:space:]]*\).*/\1/p' "$f" | head -1)
    fi
    [ -z "$_cycle_repo" ] && _cycle_repo="unknown/$slug"
    _cycle_findings=$(printf '%s\n' "$CYCLE_LINE" | sed -n 's/.* findings=\([0-9][0-9]*\).*/\1/p')
    [ -z "$_cycle_findings" ] && _cycle_findings=-1
    python3 -m fl4write.telemetry --emit-cycle-repo \
        --repo "$_cycle_repo" --duration-s "$_elapsed" \
        --findings "$_cycle_findings" --ok "$_cycle_ok" 2>>"$LOG" || true
}
export -f run_one
export LOG

# MECE round-2 (sol F2-002): an empty due list must not feed xargs a NUL
# empty record (phantom worker error); the aggregate below prints the line
if [ "${#DUE_FILES[@]}" -gt 0 ]; then
    printf '%s\0' "${DUE_FILES[@]}" | xargs -0 -P "$POOL" -I{} bash -c 'run_one "$@"' _ {}
fi

# aggregate: MISSING result file = ERR, never silence (the Critic's law)
OK=0; ERR=0
for f in "${DUE_FILES[@]}"; do
    slug=$(printf '%s' "$f" | tr '/' '_')
    if [ -f "logs/$slug.result" ] && [ "$(cat "logs/$slug.result")" = "0" ]; then
        OK=$((OK+1))
    else
        ERR=$((ERR+1))
        [ -f "logs/$slug.result" ] || echo "$(date -Iseconds) ERR: $f — NO RESULT FILE (worker died)" >> "$LOG"
    fi
done
echo "$(date -Iseconds) cycle: $OK ok / $ERR errors" >> "$LOG"

# Cap the log (slow growth, but nothing trimmed it ever).
tail -c 1M "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG" || rm -f "$LOG.tmp"
if [ "$ERR" -gt 0 ]; then
    exit 1
fi
