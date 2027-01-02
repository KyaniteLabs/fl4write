#!/usr/bin/env bash
# Shared fast verification entrypoint used by both Forgejo CI and GitHub PR CI.
# Runs ruff + mypy + self-dogfood + replay ratchet + cgroup-aware pytest (branch cov) + coverage ratchet + JUnit doc-truth check.
# Local restamp after adding tests/raising coverage: FL4WRITE_STAMP=1 tools/ci-fast.sh
set -euo pipefail

resolve_pytest_workers() {
  if [ -n "${FL4WRITE_PYTEST_WORKERS:-}" ]; then
    printf '%s' "$FL4WRITE_PYTEST_WORKERS"
    return
  fi
  python3 - <<'PY'
import math, os
from pathlib import Path

host_cpus = max(1, os.cpu_count() or 1)
limit = host_cpus

cpu_max = Path(os.environ.get("FL4WRITE_CGROUP_CPU_MAX", "/sys/fs/cgroup/cpu.max"))
if cpu_max.is_file():
    parts = cpu_max.read_text(encoding="utf-8").strip().split()
    if len(parts) == 2 and parts[0] != "max":
        try:
            quota, period = int(parts[0]), int(parts[1])
            if quota > 0 and period > 0:
                limit = min(limit, max(1, math.ceil(quota / period)))
        except ValueError:
            pass

mem_max = Path(os.environ.get("FL4WRITE_CGROUP_MEM_MAX", "/sys/fs/cgroup/memory.max"))
if mem_max.is_file():
    raw = mem_max.read_text(encoding="utf-8").strip()
    if raw != "max":
        try:
            mem_bytes = int(raw)
            if mem_bytes > 0:
                mem_gib = mem_bytes // (1024 ** 3)
                limit = min(limit, max(1, mem_gib))
        except ValueError:
            pass

print(max(1, limit))
PY
}

# the X run must END the template: macOS mktemp does not substitute before a
# suffix, so a literal name collides with a stale file ("File exists")
JUNIT_TMP="$(mktemp "${TMPDIR:-/tmp}/fl4write-ci-junit.XXXXXX")"
COV_TMP="$(mktemp "${TMPDIR:-/tmp}/fl4write-ci-cov.XXXXXX")"
trap 'rm -f "$JUNIT_TMP" "$COV_TMP"' EXIT

mode="${FL4WRITE_CI_MODE:-all}"
case "$mode" in
  all|static|unit) ;;
  *) echo "unknown FL4WRITE_CI_MODE='$mode' (expected all|static|unit)" >&2; exit 2 ;;
esac

if [ "$mode" = all ] || [ "$mode" = static ]; then
  python3 -m ruff check .
  python3 -m mypy
  if [ -n "${FL4WRITE_SARIF_OUT:-}" ]; then
    # The MP1 guard law is operator configuration (a CI variable or a local export);
    # it is never read from the audited tree, which must not relax its own gate.
    : "${FL4WRITE_GUARD_EXCEPTIONS:?set FL4WRITE_GUARD_EXCEPTIONS to this repository law, e.g. OutOfBoundsWrite,TelemetryCustodyError}"
    : "${FL4WRITE_GUARD_BASES:?set FL4WRITE_GUARD_BASES to the classes that catch the guards by ancestry, e.g. RuntimeError}"
    python3 -m fl4write.comorbidity . --format sarif --fail-on any > "$FL4WRITE_SARIF_OUT"
  else
    FL4WRITE_GUARD_EXCEPTIONS="${FL4WRITE_GUARD_EXCEPTIONS:-OutOfBoundsWrite,TelemetryCustodyError}" \
    FL4WRITE_GUARD_BASES="${FL4WRITE_GUARD_BASES:-RuntimeError}" \
      python3 -m fl4write.comorbidity . --fail-on any
  fi
  python3 tools/fleet-config-audit.py . --fail-on-leak
  python3 tools/ci-replay-ratchet.py --fixture tests/fixtures/reliability_replay_v3.json --baseline tools/ci-replay-baseline.json
fi

if [ "$mode" = all ] || [ "$mode" = unit ]; then
  workers="$(resolve_pytest_workers)"
  cov_args=(--cov=fl4write --cov-branch --cov-report="json:$COV_TMP")
  if [ "$workers" -gt 1 ]; then
    HYPOTHESIS_PROFILE=ci FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -n "$workers" --dist worksteal -q "${cov_args[@]}" --junitxml="$JUNIT_TMP"
  else
    HYPOTHESIS_PROFILE=ci FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -q "${cov_args[@]}" --junitxml="$JUNIT_TMP"
  fi

  stamp=()
  [ "${FL4WRITE_STAMP:-}" = 1 ] && stamp=(--write)
  diff_args=()
  if [ "${FL4WRITE_STAMP:-}" != 1 ] && [ -n "${GITHUB_BASE_REF:-}" ]; then
    diff_args=(--diff-base "origin/${GITHUB_BASE_REF}")
  fi
  python3 tools/ci-coverage-ratchet.py --measured "$COV_TMP" --baseline tools/ci-coverage-baseline.json "${diff_args[@]}" "${stamp[@]}"
  python3 tools/verify-doc-truth.py --junit "$JUNIT_TMP" --readme README.md --cli fl4write/cli.py "${stamp[@]}"
fi
