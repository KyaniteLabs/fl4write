#!/usr/bin/env bash
# Shared fast verification entrypoint used by both Forgejo CI and GitHub PR CI.
# Runs ruff + mypy + cgroup-aware pytest (xdist worksteal when workers > 1) + JUnit doc-truth check.
# Local restamp after adding tests: FL4WRITE_STAMP=1 tools/ci-fast.sh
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

JUNIT_TMP="$(mktemp "${TMPDIR:-/tmp}/fl4write-ci-junit.XXXXXX.xml")"
trap 'rm -f "$JUNIT_TMP"' EXIT

python3 -m ruff check .
python3 -m mypy
workers="$(resolve_pytest_workers)"
if [ "$workers" -gt 1 ]; then
  FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -n "$workers" --dist worksteal -q --junitxml="$JUNIT_TMP"
else
  FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -q --junitxml="$JUNIT_TMP"
fi
stamp=()
[ "${FL4WRITE_STAMP:-}" = 1 ] && stamp=(--write)
python3 tools/verify-doc-truth.py --junit "$JUNIT_TMP" --readme README.md --cli fl4write/cli.py "${stamp[@]}"
