#!/usr/bin/env python3
"""How far TYPE EVIDENCE reaches into real fixes. 43.6 % of SWE-bench fixes add
a guard (tools/fix-taxonomy.py): the before code used a value that could be
absent/out of bounds without checking. A syntactic lint cannot see that; a type
checker can, but only where the optionality is WRITTEN DOWN (annotations,
Optional, .get()). This runs mypy (--check-untyped-defs, imports skipped) on
the WHOLE before and after files of a sample and counts, per error code,
diagnostics at the fix's lines that disappear after the fix (fix-consistent).

  python3 tools/type-evidence-probe.py --sample 300 --workers 6
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write.fidelity.metrics import wilson  # noqa: E402

import _corpus_probe as _probe  # noqa: E402  (sibling module: tools/)

HERE = Path(__file__).resolve().parent
MYPY = [sys.executable, "-m", "mypy", "--check-untyped-defs", "--no-incremental", "--cache-dir=/dev/null",
        "--hide-error-context", "--no-pretty", "--no-error-summary",
        "--disable-error-code=import-untyped", "--disable-error-code=import-not-found"]
ERR = re.compile(r"^(.*?):(\d+): error: (.*)  \[([a-z\-]+)\]$")


def mypy_file(path: str, text: str) -> list[tuple[int, str]]:
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "m.py"
        f.write_text(text)
        res = subprocess.run(MYPY + ["m.py"], cwd=d, capture_output=True, text=True, timeout=120)
    out = []
    for ln in res.stdout.splitlines():
        m = ERR.match(ln)
        if m:
            out.append((int(m.group(2)), m.group(4)))
    return out


def one(spec: dict) -> dict | None:
    b = _B
    try:
        after = b.apply_patch(spec["path"], spec["before"], spec["sub_patch"])
        old = set(b.ranges(spec["sub_patch"], "old"))
        new = set(b.ranges(spec["sub_patch"], "new"))
        eb = mypy_file(spec["path"], spec["before"])
        ea = mypy_file(spec["path"], after)
        hb = collections.Counter(code for ln, code in eb if any(abs(ln - x) <= 2 for x in old))
        ha = {code for ln, code in ea if any(abs(ln - x) <= 2 for x in new)}
        return {"id": spec["id"], "before": dict(hb), "fix_consistent": sorted(c for c in hb if c not in ha),
                "all_before": len(eb), "all_after": len(ea)}
    except Exception as exc:  # noqa: BLE001 — a probe records its failures  # fl4write: allow-MP1: a measurement probe records every failure instead of dying
        return {"id": spec["id"], "error": f"{type(exc).__name__}"}


_B = None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sample", type=int, default=300)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    global _B
    specs, _B = _probe.load_specs(args.sample)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(one, specs))
    ok = [r for r in results if r and "error" not in r]
    n = len(ok)
    any_fc = sum(1 for r in ok if r["fix_consistent"])
    codes: collections.Counter = collections.Counter(c for r in ok for c in r["fix_consistent"])
    print(f"mypy on {n} whole-file pairs (sample of SWE-bench):")
    lo, hi = wilson(any_fc, n)
    print(f"  fix-consistent type diagnostics at the fix's lines: {any_fc}/{n} = {any_fc / n:.1%}  95% Wilson {lo:.1%}–{hi:.1%}")
    print(f"  by error code: {dict(codes.most_common(10))}")
    print(f"  diagnostics per file before: mean {sum(r['all_before'] for r in ok) / n:.1f}, after: mean {sum(r['all_after'] for r in ok) / n:.1f}")
    if args.out:
        _probe.atomic_write(args.out, json.dumps({"n": n, "fix_consistent": any_fc, "wilson95": wilson(any_fc, n), "codes": dict(codes), "rows": ok}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
