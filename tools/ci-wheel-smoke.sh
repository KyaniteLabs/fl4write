#!/usr/bin/env bash
# Clean wheel build + isolated venv import/CLI smoke outside the source tree.
set -euo pipefail

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fl4write-wheel-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

python3 -m build --wheel --outdir "$TMP_ROOT/dist" >/dev/null
python3 -m venv "$TMP_ROOT/venv"
"$TMP_ROOT/venv/bin/pip" install -q "$TMP_ROOT"/dist/*.whl
cd /tmp
"$TMP_ROOT/venv/bin/python" -c "import fl4write, fl4write.cli, fl4write.comorbidity, fl4write.static_checks, fl4write.static_checks_ast; print('wheel import ok', fl4write.__file__)"
"$TMP_ROOT/venv/bin/python" -m fl4write.cli --help >/dev/null
"$TMP_ROOT/venv/bin/python" -m fl4write.comorbidity --help >/dev/null
echo "wheel smoke ok"
