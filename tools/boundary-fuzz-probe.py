#!/usr/bin/env python3
"""The execution oracle WITHOUT a test: call the changed function with
boundary inputs and compare the BEFORE and AFTER code on the SAME inputs. A
crash before that the fix removes (fix-consistent crash) is a defect a
deterministic executor finds with no test, no model, no spec — what
property-based testing and bounded model checking (Hypothesis, CrossHair) do.
Pure-Python repositories only (the tree at base_commit is imported from
source; nothing is installed). Methods needing a live `self` are skipped.

  python3 tools/boundary-fuzz-probe.py --sample 60 --repos sympy/sympy,psf/requests
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write.fidelity.metrics import wilson  # noqa: E402

import _corpus_probe as _probe  # noqa: E402  (sibling module: tools/)

HERE = Path(__file__).resolve().parent
PURE_PYTHON = {"sympy/sympy", "psf/requests", "pallets/flask", "pytest-dev/pytest", "pylint-dev/pylint", "mwaskom/seaborn", "django/django"}
BOUNDARY = ["__none__", "0", "-1", "1", "''", "'a'", "[]", "[0]", "{}", "(0,)", "True", "False", "1.0", "float('nan')", "10**18", "b''", "object()"]
MAX_CALLS = 48
CALL_TIMEOUT_S = 5

BOUNDARY = ["__none__", "0", "-1", "1", "''", "'a'", "[]", "[0]", "{}", "(0,)", "True", "False", "1.0", "float('nan')", "10**18", "b''", "object()"]
MAX_CALLS = 48
CALL_TIMEOUT_S = 5

WORKER = r'''
import importlib, inspect, json, sys
sys.path.insert(0, sys.argv[1]); module, name = sys.argv[2], sys.argv[3]; indices = json.loads(sys.argv[4])
VALUES = [None, 0, -1, 1, "", "a", [], [0], {}, (0,), True, False, 1.0, float("nan"), 10**18, b"", object()]
mod = importlib.import_module(module)
fn = getattr(mod, name, None)
if fn is None:
    print(json.dumps([{"error": "not-found"}])); sys.exit(0)
params = [p for p in inspect.signature(fn).parameters.values()
          if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is p.empty]
out = []
for idx in indices[:48]:
    argv = [VALUES[i] for i in idx]
    if len(argv) < len(params):
        continue
    try:
        fn(*argv)
        out.append({"input": idx, "ok": True})
    except SystemExit:
        out.append({"input": idx, "error": "SystemExit"})
    except BaseException as e:
        out.append({"input": idx, "error": type(e).__name__})
print(json.dumps(out))
'''


def download(repo: str, sha: str, dst: Path) -> bool:
    url = f"https://github.com/{repo}/archive/{sha}.tar.gz"
    try:
        from fl4write import http_client  # noqa: PLC0415  (no-redirect, no-proxy opener: MP2)

        req = urllib.request.Request(url, headers={"User-Agent": "fl4write-probe"})
        with http_client.urlopen(req, timeout=120) as r, tempfile.NamedTemporaryFile(suffix=".tgz", delete=False) as tmp:
            tmp.write(r.read())
        with tarfile.open(tmp.name) as tf:
            members = tf.getmembers()
            top = members[0].name.split("/")[0]
            for m in members:
                m.name = m.name[len(top) + 1:] if m.name.startswith(top + "/") else m.name
                if m.name:
                    tf.extract(m, dst, filter="data")
        os.unlink(tmp.name)
        return True
    except Exception as exc:  # noqa: BLE001  # fl4write: allow-MP1: a measurement probe records every failure instead of dying
        print(f"download failed {repo}@{sha[:8]}: {type(exc).__name__} {exc}", file=sys.stderr)
        return False


def changed_functions(src: str, lines: list[int]) -> list[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    names = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(node.lineno <= ln <= (node.end_lineno or node.lineno) for ln in lines):
                if not node.name.startswith("_") or node.name.startswith("_") and False:
                    names.append(node.name)
    return names


def run_calls(tree: Path, module: str, name: str, combos: list[list]) -> list[dict]:
    try:
        res = subprocess.run([sys.executable, "-c", WORKER, str(tree), module, name, json.dumps([list(c) for c in combos])],
                             capture_output=True, text=True, timeout=CALL_TIMEOUT_S * len(combos) + 60,
                             env={"PATH": os.environ.get("PATH", ""), "HOME": str(tree), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})
        return json.loads(res.stdout.strip().splitlines()[-1]) if res.stdout.strip() else [{"error": "no-output"}]
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        return [{"error": "worker-timeout"}]


def one(spec: dict) -> dict:
    b = _B
    tree = Path(tempfile.mkdtemp(prefix="fl4write-fuzz-"))
    try:
        if not download(spec["repo"], spec["fix"], tree):
            return {"id": spec["id"], "error": "download"}
        before_file = tree / spec["path"]
        if not before_file.exists():
            return {"id": spec["id"], "error": "path-missing"}
        old_lines = b.ranges(spec["sub_patch"], "old")
        fnames = changed_functions(before_file.read_text(errors="replace"), old_lines)
        if not fnames:
            return {"id": spec["id"], "repo": spec["repo"], "skipped": "no-top-level-function-changed"}
        module = spec["path"][:-3].replace("/", ".")
        combos = [[i] for i in range(len(BOUNDARY))] + [[i, j] for i in range(0, len(BOUNDARY), 2) for j in range(1, len(BOUNDARY), 2)][: MAX_CALLS]
        before_src = before_file.read_text()
        before_out = {n: run_calls(tree, module, n, combos) for n in fnames[:2]}
        after_src = b.apply_patch(spec["path"], before_src, spec["sub_patch"])
        with tempfile.TemporaryDirectory() as d:
            import shutil
            shutil.copytree(tree, d, dirs_exist_ok=True)
            (Path(d) / spec["path"]).write_text(after_src)
            after_out = {n: run_calls(Path(d), module, n, combos) for n in fnames[:2]}
        consistent = 0
        total_crashes_before = 0
        for n in fnames[:2]:
            rb = {json.dumps(x["input"]): x for x in before_out[n] if "input" in x}
            ra = {json.dumps(x["input"]): x for x in after_out[n] if "input" in x}
            for k, x in rb.items():
                if "error" in x and not str(x["error"]).startswith("setup"):
                    total_crashes_before += 1
                    y = ra.get(k, {})
                    if y.get("ok"):
                        consistent += 1
        return {"id": spec["id"], "repo": spec["repo"], "functions": fnames[:2], "crashes_before": total_crashes_before,
                "fix_consistent_crashes": consistent, "found": consistent > 0}
    finally:
        import shutil
        shutil.rmtree(tree, ignore_errors=True)


_B = None


def main(argv: list[str] | None = None) -> int:
    global _B
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sample", type=int, default=60)
    ap.add_argument("--repos", default="sympy/sympy,psf/requests,pallets/flask,pytest-dev/pytest,pylint-dev/pylint")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    spec = importlib.util.spec_from_file_location("b", HERE / "build-history-corpus.py")
    _B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_B)
    rows = [json.loads(ln) for ln in (Path.home() / ".local/state/fl4write-corpora/swebench-rows.jsonl").read_text().splitlines() if ln.strip()]
    specs, _ = _B.specs_from_swebench(rows)
    repos = set(args.repos.split(","))
    specs = [s for s in specs if s["repo"] in repos][: args.sample]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(one, specs))
    ok = [r for r in results if r.get("found") is not None]
    n = len(ok)
    found = sum(1 for r in ok if r["found"])
    skipped = [r for r in results if "skipped" in r or "error" in r]
    from collections import Counter
    print(f"boundary-input execution on {n} cases where a top-level function changed (of {len(results)}; skipped/errored {len(skipped)}: {dict(Counter(r.get('skipped', r.get('error')) for r in skipped))})")
    lo, hi = wilson(found, n)
    print(f"  fix-consistent crashes (before raises on an input the fix handles): {found}/{n} = {found / n:.1%}  95% Wilson {lo:.1%}–{hi:.1%}")
    print(f"  crashes before the fix on boundary inputs: {sum(r['crashes_before'] for r in ok)} across {n} cases; removed by the fix: {sum(r['fix_consistent_crashes'] for r in ok)}")
    if args.out:
        _probe.atomic_write(args.out, json.dumps({"n": n, "found": found, "wilson95": wilson(found, n), "rows": ok, "skipped": skipped}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
