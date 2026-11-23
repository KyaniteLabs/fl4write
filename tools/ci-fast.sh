#!/usr/bin/env bash
# Shared fast verification entrypoint used by both Forgejo CI and GitHub PR CI.
# Runs ruff + single-pass parallel pytest (xdist worksteal) + JUnit doc-truth check.
set -euo pipefail

JUNIT_TMP="$(mktemp "${TMPDIR:-/tmp}/fl4write-ci-junit.XXXXXX.xml")"
trap 'rm -f "$JUNIT_TMP"' EXIT

python3 -m ruff check .
FL4WRITE_DOC_TRUTH_NESTED=1 python3 -m pytest tests/ -n auto --dist worksteal -q --junitxml="$JUNIT_TMP"
python3 tools/verify-doc-truth.py --junit "$JUNIT_TMP" --readme README.md --cli fl4write/cli.py
