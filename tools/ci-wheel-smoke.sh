#!/usr/bin/env bash
# Clean wheel build + isolated venv import/CLI smoke outside the source tree.
set -euo pipefail

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fl4write-wheel-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

if command -v uv >/dev/null 2>&1; then
  uv build --wheel --out-dir "$TMP_ROOT/dist" >/dev/null
  uv venv --quiet --python "$(command -v python3)" "$TMP_ROOT/venv"
  uv pip install --quiet --python "$TMP_ROOT/venv/bin/python" "$TMP_ROOT"/dist/*.whl
else
  python3 -m build --wheel --outdir "$TMP_ROOT/dist" >/dev/null
  python3 -m venv "$TMP_ROOT/venv"
  "$TMP_ROOT/venv/bin/pip" install -q "$TMP_ROOT"/dist/*.whl
fi
cd /tmp
"$TMP_ROOT/venv/bin/python" -c "import fl4write, fl4write.cli, fl4write.comorbidity, fl4write.static_checks, fl4write.static_checks_ast; print('wheel import ok', fl4write.__file__)"
"$TMP_ROOT/venv/bin/python" -m fl4write.cli --help >/dev/null
"$TMP_ROOT/venv/bin/python" -m fl4write.comorbidity --help >/dev/null
# The bundled fleet slop-signals snapshot must ship IN the wheel and load from
# it (Constitution §26 review rules). The loader prefers a live copy under
# $HOME, so this pins the wheel's own file: a missing or malformed bundled
# snapshot fails here instead of in a review on a machine without the live copy.
"$TMP_ROOT/venv/bin/python" - <<'PY'
import os
import sys
from pathlib import Path

import fl4write
from fl4write import slop_signals

installed = Path(sys.prefix).resolve()
package_dir = Path(fl4write.__file__).resolve().parent
assert package_dir.is_relative_to(installed), f"fl4write imported from outside the wheel: {package_dir}"
bundled = slop_signals.BUNDLED
assert bundled.is_file() and bundled.is_relative_to(package_dir), f"bundled snapshot not in the wheel: {bundled}"
os.environ["FL4WRITE_SLOP_SIGNALS_DB"] = str(bundled)
document = slop_signals.load_slop_signals()
assert document["kind"] == "slop-signals-snapshot" and document["consumer"] == "fl4write", document.get("kind")
assert document["signals"] and len(document["signals"]) == document["signal_count"]
rules = slop_signals.slop_review_rules()
assert set(rules) == {rule_id for rule_id, _categories, _heading in slop_signals.RULE_SPECS}
assert all("- " in law for law in rules.values())
print(f"wheel slop data ok: {len(document['signals'])} signals from {bundled}")
PY
echo "wheel smoke ok"
