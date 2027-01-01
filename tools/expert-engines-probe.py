#!/usr/bin/env python3
"""What inference-based expert engines see on real fixes. Lint reads syntax;
these INFER: Pyright (types, including on unannotated code), Pylint/astroid
(members, call signatures, undefined names, iteration), mypy. Each runs on the
WHOLE before and after file of a sample; a diagnostic counts when it sits at
the fix's lines before and is gone after (fix-consistent), per rule.

  python3 tools/expert-engines-probe.py --engine pyright --sample 300
  python3 tools/expert-engines-probe.py --engine pylint --sample 300
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write.fidelity.metrics import wilson  # noqa: E402

HERE = Path(__file__).resolve().parent
PYRIGHT = [sys.executable, "-m", "pyright", "--outputjson", "--level", "error", "--pythonversion", "3.12",
           "--pythonplatform", "Darwin"]
PYRIGHT_CONFIG = {"reportMissingImports": False, "reportMissingModuleSource": False, "reportMissingTypeStubs": False,
                  "reportUntypedImport": False, "reportUnknownMemberType": False, "reportUnknownArgumentType": False,
                  "reportUnknownVariableType": False, "reportUnknownParameterType": False, "reportUnknownLambdaType": False,
                  "reportPrivateUsage": False, "reportOptionalSubscript": "error", "reportOptionalMemberAccess": "error",
                  "reportOptionalCall": "error", "reportOptionalIterable": "error", "reportOptionalOperand": "error",
                  "reportAttributeAccessIssue": "error", "reportCallIssue": "error", "reportArgumentType": "error",
                  "reportIndexIssue": "error", "reportOperatorIssue": "error", "reportReturnType": "error",
                  "reportAssignmentType": "error", "reportRedeclaration": "error", "reportInvalidTypeForm": "error",
                  "reportGeneralTypeIssues": "error", "reportUnboundVariable": "error", "reportPossiblyUnbound": "error"}
PYLINT = [sys.executable, "-m", "pylint", "--output-format=json", "--disable=C,R,E0401,E0402,E1101.no-name-in-module",
          "--score=no", "--persistent=no"]

_B = None


def load_specs(limit: int) -> list[dict]:
    spec = importlib.util.spec_from_file_location("b", HERE / "build-history-corpus.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    rows = [json.loads(ln) for ln in (Path.home() / ".local/state/fl4write-corpora/swebench-rows.jsonl").read_text().splitlines() if ln.strip()]
    specs, _ = b.specs_from_swebench(rows)
    specs = specs[:limit]
    with ThreadPoolExecutor(max_workers=8) as pool:
        specs = list(pool.map(b.fetch_before, specs))
    return [s for s in specs if s.get("before") is not None]


def engine_rows(engine: str, path: str, text: str) -> list[tuple[int, str]]:
    """(line, rule) for every diagnostic, on the whole file, imports unresolved."""
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "m.py"
        f.write_text(text)
        if engine == "pyright":
            cfg = Path(d) / "pyrightconfig.json"
            cfg_tmp = Path(d) / "pyrightconfig.json.tmp"
            cfg_tmp.write_text(json.dumps(PYRIGHT_CONFIG))
            os.replace(cfg_tmp, cfg)  # atomic even in a scratch dir: the repo's MP5 law
            res = subprocess.run(PYRIGHT + ["m.py"], cwd=d, capture_output=True, text=True, timeout=300)
            try:
                out = []
                for diag in json.loads(res.stdout).get("generalDiagnostics", []):
                    if diag.get("severity") == "error":
                        out.append((diag["range"]["start"]["line"] + 1, diag.get("rule", "error")))
                return out
            except ValueError:
                return []
        if engine == "pylint":
            res = subprocess.run(PYLINT + ["m.py"], cwd=d, capture_output=True, text=True, timeout=300)
            try:
                return [(m["line"], m["symbol"]) for m in json.loads(res.stdout or "[]")]
            except ValueError:
                return []
        raise ValueError(engine)


def one(spec: dict) -> dict:
    b = _B
    engine = _ENGINE
    try:
        after = b.apply_patch(spec["path"], spec["before"], spec["sub_patch"])
        old, new = set(b.ranges(spec["sub_patch"], "old")), set(b.ranges(spec["sub_patch"], "new"))
        eb = engine_rows(engine, spec["path"], spec["before"])
        ea = engine_rows(engine, spec["path"], after)
        hb = collections.Counter(rule for ln, rule in eb if any(abs(ln - x) <= 2 for x in old))
        ha_rules_at_fix = {rule for ln, rule in ea if any(abs(ln - x) <= 2 for x in new)}
        gone = sorted(r for r in hb if r not in ha_rules_at_fix)
        return {"id": spec["id"], "repo": spec["repo"], "before_at_fix": dict(hb), "fix_consistent": gone,
                "all_before": len(eb), "all_after": len(ea)}
    except Exception as exc:  # noqa: BLE001  # fl4write: allow-MP1: a measurement probe records every failure instead of dying
        return {"id": spec["id"], "error": f"{type(exc).__name__}: {str(exc)[:60]}"}


_ENGINE = "pyright"


def main(argv: list[str] | None = None) -> int:
    global _B, _ENGINE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engine", choices=("pyright", "pylint"), required=True)
    ap.add_argument("--sample", type=int, default=300)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    _ENGINE = args.engine
    spec = importlib.util.spec_from_file_location("b", HERE / "build-history-corpus.py")
    _B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_B)
    specs = load_specs(args.sample)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(one, specs))
    ok = [r for r in results if "error" not in r]
    n = len(ok)
    at_fix = sum(1 for r in ok if r["before_at_fix"])
    fc = sum(1 for r in ok if r["fix_consistent"])
    codes: collections.Counter = collections.Counter(c for r in ok for c in r["fix_consistent"])
    print(f"{args.engine} on {n} whole-file pairs (SWE-bench sample; {len(results) - n} errored):")
    lo, hi = wilson(fc, n)
    print(f"  fix-consistent diagnostics at the fix's lines: {fc}/{n} = {fc / n:.1%}  95% Wilson {lo:.1%}–{hi:.1%}")
    print(f"  (any diagnostic at the fix's lines before: {at_fix}/{n}; diagnostics per file before {sum(r['all_before'] for r in ok) / n:.1f}, after {sum(r['all_after'] for r in ok) / n:.1f})")
    print(f"  fix-consistent by rule: {dict(codes.most_common(15))}")
    if args.out:
        args.out.write_text(json.dumps({"engine": args.engine, "n": n, "fix_consistent": fc, "wilson95": wilson(fc, n), "codes": dict(codes), "rows": ok}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
