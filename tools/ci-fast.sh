#!/usr/bin/env bash
# Shared fast verification entrypoint used by both Forgejo CI and GitHub PR CI.
# Runs ruff + mypy + single-pass parallel pytest (xdist worksteal) + JUnit doc-truth check.
# Local restamp after adding tests: FL4WRITE_STAMP=1 tools/ci-fast.sh
set -euo pipefail

JUNIT_TMP="$(mktemp "${TMPDIR:-/tmp}/fl4write-ci-junit.XXXXXX.xml")"
trap 'rm -f "$JUNIT_TMP"' EXIT

python3 -m ruff check .
python3 -m mypy
FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -n auto --dist worksteal -q --junitxml="$JUNIT_TMP"
stamp=()
[ "${FL4WRITE_STAMP:-}" = 1 ] && stamp=(--write)
python3 tools/verify-doc-truth.py --junit "$JUNIT_TMP" --readme README.md --cli fl4write/cli.py "${stamp[@]}"
