#!/usr/bin/env bash
# Shared Layer 3 / 5 / 6 checks (Forgejo + GitHub). Usage: tools/ci-layers.sh <shared-tooling-dir>
#   Layer 3: executable README blocks (```bash readme-test) must pass.
#   Layer 5: self-description consistency (version/commands vs pyproject).
#   Layer 6: structure ratchet — structure debt may only go down.
# Every layer is blocking. "Not applicable" (exit 2) is a failure for Layer 3:
# this repo ships readme-test blocks, so losing them is a regression.
set -euo pipefail

tools="${1:?usage: tools/ci-layers.sh <shared-tooling-dir>}"
for s in readme_exec.py self_description_check.py structure_signals.py; do
  [ -f "$tools/scripts/$s" ] || { echo "shared CI script missing: $tools/scripts/$s" >&2; exit 1; }
done

python3 "$tools/scripts/readme_exec.py" .
python3 "$tools/scripts/self_description_check.py" .

# structure_signals falls back to scanning every file (including the shared
# tooling checkout) when git cannot list the tree; refuse that silent skew.
git ls-files --error-unmatch pyproject.toml >/dev/null
measured="$(mktemp "${TMPDIR:-/tmp}/fl4write-structure.XXXXXX.json")"
trap 'rm -f "$measured"' EXIT
python3 "$tools/scripts/structure_signals.py" . > "$measured"
python3 tools/structure-ratchet.py --measured "$measured" --baseline tools/structure-baseline.json
