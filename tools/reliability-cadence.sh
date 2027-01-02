#!/usr/bin/env bash
# K-row CODE-NOW: eval-on-demand recall/determinism measurement (triggered by product/corpus/model changes).
# Runs the frozen reliability harness through the local Champion route, appends
# one watchtower-route-receipt/v1 trend row to ~/.fl4write/reliability/trend.jsonl
# (OUTSIDE the checkout — the runner's dirty-tree guard must never see trend data;
# the 38-hour runner death taught that law), and RED-exits when a regression gate
# trips so cron surfaces it instead of swallowing it.
#
# Usage: tools/reliability-cadence.sh [--quick] [--dry-run FILE] [--serving-host HOST]
#   --quick:          runs=3 spot check
#   --dry-run:        write receipt row to FILE instead of trend.jsonl
#   --serving-host:   SSH host (alias) for remote serving state collection.
#                     PINNED SEMANTICS (2026-10-15): when the flag is given
#                     it is authoritative — even an empty value, which
#                     forces LOCAL collection.  When omitted, the target is
#                     derived from the endpoint (see derivation below).
set -euo pipefail

REPO_HOME="${FL4WRITE_HOME:-$HOME/workspaces/fl4write}"
OUT_BASE="$HOME/.fl4write/reliability"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LANE="full"; DRY_RUN_FILE=""; SERVING_HOST=""; SERVING_HOST_GIVEN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) LANE="quick"; shift ;;
    --dry-run)
      [ $# -ge 2 ] || { echo "ERROR: --dry-run requires a file path" >&2; exit 2; }
      DRY_RUN_FILE="$2"; shift 2 ;;
    --serving-host)
      [ $# -ge 2 ] || { echo "ERROR: --serving-host requires a value" >&2; exit 2; }
      SERVING_HOST="$2"; SERVING_HOST_GIVEN=1; shift 2 ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      exit 2 ;;
  esac
done
OUT_DIR="$OUT_BASE/run-$STAMP"
mkdir -p "$OUT_DIR"

# --- load thresholds from tools/reliability-thresholds.json (G4, fail closed) ---
THRESHOLDS_FILE="${FL4WRITE_THRESHOLDS_FILE:-$REPO_HOME/tools/reliability-thresholds.json}"
if ! _THR_EXPORTS=$(python3 - "$THRESHOLDS_FILE" "$LANE" <<'PY'
import json, math, sys
path, lane = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError) as exc:
    print(f"PREFLIGHT FAILED: cannot load thresholds {path}: {exc}", file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict) or data.get("schema") != "fl4write.reliability-thresholds/v1":
    print(f"PREFLIGHT FAILED: unexpected thresholds schema in {path}", file=sys.stderr)
    sys.exit(1)
cfg = (data.get("cadence") or {}).get(lane)
if not isinstance(cfg, dict):
    print(f"PREFLIGHT FAILED: missing cadence.{lane} in {path}", file=sys.stderr)
    sys.exit(1)
runs = cfg.get("runs")
if isinstance(runs, bool) or not isinstance(runs, int) or runs < 2:
    print(f"PREFLIGHT FAILED: cadence.{lane}.runs must be an integer >= 2", file=sys.stderr)
    sys.exit(1)
vals = {}
for key in ("min_determinism", "min_recall", "max_actionable_fp"):
    v = cfg.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not (0.0 <= float(v) <= 1.0):
        print(f"PREFLIGHT FAILED: cadence.{lane}.{key} must be a finite number in [0, 1]", file=sys.stderr)
        sys.exit(1)
    vals[key] = float(v)
print(f"RUNS={runs}")
print(f"MIN_DET={vals['min_determinism']}")
print(f"MIN_RECALL={vals['min_recall']}")
print(f"MAX_ACTIONABLE_FP={vals['max_actionable_fp']}")
PY
); then
  exit 1
fi
eval "$_THR_EXPORTS"

# --- endpoint: the CHAMPION route (configured via FL4WRITE_REL_ENDPOINT;
# defaults to local loopback so no private/tailnet IP is committed).
ENDPOINT="${FL4WRITE_REL_ENDPOINT:-http://127.0.0.1:46377/v1/chat/completions}"

# --- derive serving host from endpoint if not explicitly given ---
if [ "$SERVING_HOST_GIVEN" = 0 ]; then
  _ep_host="${ENDPOINT#http://}"
  _ep_host="${_ep_host#https://}"
  _ep_host="${_ep_host%%/*}"
  _ep_ip="${_ep_host%%:*}"
  case "$_ep_ip" in
    127.0.0.1|localhost|::1|"$(hostname)"|"$(hostname -s 2>/dev/null || true)")
      SERVING_HOST="" ;;
    *)
      if [ -n "${FL4WRITE_SERVING_SSH:-}" ] && { [ -z "${FL4WRITE_SERVING_HOST:-}" ] || [ "$_ep_ip" = "$FL4WRITE_SERVING_HOST" ]; }; then
        if hostname -I 2>/dev/null | tr ' ' '\n' | grep -qx "$_ep_ip"; then
          SERVING_HOST=""
        else
          SERVING_HOST="${FL4WRITE_SERVING_SSH}"
        fi
      else
        echo "PREFLIGHT FAILED: cannot derive an authorized ssh target for endpoint host '$_ep_ip'." >&2
        echo "Set FL4WRITE_SERVING_SSH (and optionally FL4WRITE_SERVING_HOST), or pass --serving-host HOST / ''." >&2
        exit 1
      fi ;;
  esac
fi

# --- PREFLIGHT (all before any state capture; fail fast with the cause named) ---
# 1. Config env: fl4write.fl4write.yaml references ${FL4WRITE_MODEL_ENDPOINT}
#    and the bare weekly crontab exports nothing (reproduced ValueError:
#    "config references unset environment variable").  Default it to the
#    measured endpoint (champion route), then verify every ${VAR} referenced
#    by the config is set — naming each missing one.
export FL4WRITE_MODEL_ENDPOINT="${FL4WRITE_MODEL_ENDPOINT:-$ENDPOINT}"
_MISSING=""
for _var in $(grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*\}' "$REPO_HOME/fl4write.fl4write.yaml" 2>/dev/null | sort -u | tr -d '${}' || true); do
  if [ -z "${!_var:-}" ]; then _MISSING="$_MISSING $_var"; fi
done
if [ -n "$_MISSING" ]; then
  echo "PREFLIGHT FAILED: config references unset environment variable(s):$_MISSING" >&2
  echo "Export them before running (see $REPO_HOME/fl4write.fl4write.yaml)." >&2
  exit 1
fi

# 2. Endpoint reachability (anything but a curl transport failure counts —
#    400/401/500 mean the server is listening; 000 means refused/absent).
_ep_code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "$ENDPOINT" \
  -H 'Content-Type: application/json' -d '{}' || true)"
if [ -z "$_ep_code" ] || [ "$_ep_code" = "000" ]; then
  echo "PREFLIGHT FAILED: model endpoint not reachable: $ENDPOINT (curl http_code '$_ep_code')." >&2
  echo "The champion server binds 127.0.0.1 — run this cadence on the serving host, or set FL4WRITE_REL_ENDPOINT." >&2
  exit 1
fi

# 3. Serving-state collection target: if remote, the ssh alias must be
#    authorized and reachable before any state capture.
if [ -n "$SERVING_HOST" ]; then
  if ! ssh -o ConnectTimeout=8 -o BatchMode=yes "$SERVING_HOST" true 2>/dev/null; then
    echo "PREFLIGHT FAILED: ssh target '$SERVING_HOST' unreachable or unauthorized." >&2
    echo "Use an authorized ssh alias (tailscale policy refuses bare tailnet IPs), or --serving-host '' for local collection." >&2
    exit 1
  fi
fi

cd "$REPO_HOME"

# --- CAPTURE SERVING STATE BEFORE measurement ---
# This MUST happen before the measurement run starts.  The receipt
# contract requires a true BEFORE sample, not two post-run samples.
echo "Capturing serving state BEFORE measurement (host: ${SERVING_HOST:-local})..."
BEFORE_STATE_FILE="$OUT_DIR/serving-state-before.json"
python3 -c "
import json, sys
sys.path.insert(0, '.')
from fl4write.reliability import gather_serving_state
host = sys.argv[1] if sys.argv[1] else None
state = gather_serving_state(host)
json.dump(state, open(sys.argv[2], 'w'), indent=2)
# Fail closed: if state is unavailable, exit non-zero
if state.get('unavailable'):
    print(f'FAIL CLOSED: before state unavailable: {state.get(\"reason\")}', file=sys.stderr)
    sys.exit(1)
print(json.dumps({'status': 'ok', 'boot_id': state['runtime']['boot_id'],
                   'pid': state['runtime']['pid']}, indent=2))
" "${SERVING_HOST}" "$BEFORE_STATE_FILE"
echo "Before state captured: $(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print(d["runtime"]["boot_id"], d["runtime"]["pid"])' "$BEFORE_STATE_FILE")"

# --- RUN MEASUREMENT ---
# Cycle-3: --quick runs only 3 repeats, where one divergent run already
# scores 0.667 — the full 0.93 bar false-reds on noise there. The quick
# lane keeps a looser tripwire; full runs keep the baseline gate.
echo "Running reliability measurement (${RUNS} runs)..."
python3 -m fl4write.reliability \
  --config fl4write.fl4write.yaml \
  --endpoint "$ENDPOINT" \
  --model "${FL4WRITE_REL_MODEL:-Qwen3.8-27B}" \
  --key-env "" --temperature 0.0 --max-tokens 4000 \
  --runs "$RUNS" \
  --min-determinism "$MIN_DET" --min-recall "$MIN_RECALL" --max-actionable-fp "$MAX_ACTIONABLE_FP" \
  --out "$OUT_DIR" > "$OUT_DIR/run.log" 2>&1

# --- CAPTURE SERVING STATE AFTER measurement ---
echo "Capturing serving state AFTER measurement (host: ${SERVING_HOST:-local})..."
AFTER_STATE_FILE="$OUT_DIR/serving-state-after.json"
python3 -c "
import json, sys
sys.path.insert(0, '.')
from fl4write.reliability import gather_serving_state
host = sys.argv[1] if sys.argv[1] else None
state = gather_serving_state(host)
json.dump(state, open(sys.argv[2], 'w'), indent=2)
if state.get('unavailable'):
    print(f'FAIL CLOSED: after state unavailable: {state.get(\"reason\")}', file=sys.stderr)
    sys.exit(1)
print(json.dumps({'status': 'ok', 'boot_id': state['runtime']['boot_id'],
                   'pid': state['runtime']['pid']}, indent=2))
" "${SERVING_HOST}" "$AFTER_STATE_FILE"
echo "After state captured: $(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print(d["runtime"]["boot_id"], d["runtime"]["pid"])' "$AFTER_STATE_FILE")"

# --- BUILD RECEIPT ROW with proper before/after binding ---
TREND_PATH="$OUT_BASE/trend.jsonl"
python3 - "$OUT_DIR/reliability-report.json" "$TREND_PATH" "$DRY_RUN_FILE" \
    "$BEFORE_STATE_FILE" "$AFTER_STATE_FILE" <<'PY'
import fcntl, json, sys, pathlib
from fl4write.reliability import trend_row, build_receipt_row, check_identity_binding

report_path, trend_path, dry_run_file = sys.argv[1], sys.argv[2], sys.argv[3]
before_state_path, after_state_path = sys.argv[4], sys.argv[5]
rep = json.load(open(report_path))

# --- legacy trend row (backward compat) ---
legacy_row = trend_row(rep, report_path)

# --- load pre-captured serving states (captured before/after measurement) ---
serving_before = json.load(open(before_state_path))
serving_after = json.load(open(after_state_path))

# --- identity binding check: fail closed on changed identity ---
identity = check_identity_binding(serving_before, serving_after)
if not identity['ok']:
    print(f"IDENTITY BINDING FAILED: {identity['reason']}", file=sys.stderr)
    # Write failure receipt and exit non-zero
    failure_row = {
        'schema': 'watchtower-route-receipt/v1',
        'outcome': 'identity_binding_failed',
        'reason': identity['reason'],
        'identity_check': identity,
    }
    failure_path = pathlib.Path(report_path).parent / 'identity-failure.json'
    failure_path.write_text(json.dumps(failure_row, indent=2))
    print(json.dumps(failure_row, indent=2))
    sys.exit(1)

# --- extract transport records from the report ---
# run_measurement() automatically collects transport records via
# TransportCollector.  Each record is one real HTTP call that happened
# during the measurement.  Cache hits produce no record.
transport_records = rep.get("transport_records", [])

# --- watchtower-route-receipt/v1 row ---
row, artifact_paths = build_receipt_row(
    rep, report_path, serving_before, serving_after, transport_records,
    out_dir=str(pathlib.Path(report_path).parent))

if dry_run_file:
    # Dry-run: write receipt row to the specified file, do NOT touch trend.jsonl
    pathlib.Path(dry_run_file).write_text(json.dumps(row, indent=2) + "\n")
    print(json.dumps({'mode': 'dry-run', 'row_file': dry_run_file,
                       'artifact_paths': artifact_paths,
                       'transport_calls': len(transport_records),
                       'identity_binding': identity,
                       'legacy_row': legacy_row}, indent=2))
else:
    # Live: append receipt row to trend.jsonl with exclusive lock
    with open(trend_path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(json.dumps(row) + "\n")
        f.flush()
    print(json.dumps(row))
PY