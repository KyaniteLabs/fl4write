#!/usr/bin/env python3
"""What kind of change a real fix is — the ceiling of any local (deterministic)
detector. For every before/after pair the AST node kinds of the lines the fix
changed are compared: a fix that only adds an import cannot be a logic defect a
local rule can see; a fix that adds an `if` around an attribute access is a
missing guard — a local fact only when the value's optionality is written down
(annotation, `.get()`, `Optional`); a fix that changes a comparison's operator
or a call's arguments is a wrong-specification no syntax tree can see without
the spec. Classes (the red team's framing): LOCAL (a bounded fact is checkable
in the window), CONDITIONAL (needs type/path/boundary evidence), CONTRACT
(intent, specification, or an executable oracle — the shipped test)."""
from __future__ import annotations

import argparse
import ast
import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write.reliability_history import external_cases, history_cases  # noqa: E402


def kinds(src: str, lines: list[int]) -> collections.Counter:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return collections.Counter()
    want = set(lines)
    c: collections.Counter = collections.Counter()
    for node in ast.walk(tree):
        lo = getattr(node, "lineno", 0)
        hi = getattr(node, "end_lineno", lo) or lo
        if lo and any(lo <= ln <= hi for ln in want):
            c[type(node).__name__] += 1
    return c


ABSENT_OPTIONAL_SOURCES = {"Call"}  # .get()/next()/getattr() — refined below
GUARD_KINDS = {"If", "IfExp"}
SPEC_KINDS = {"Compare", "BinOp", "Constant", "Call", "Attribute", "Subscript"}


def classify(before: dict, after: dict) -> tuple[str, list[str]]:
    bpath, apath = before["planted"]["path"], next(iter(after["files"]))
    bs, as_ = before["files"][bpath], after["files"][apath]
    kb = kinds(bs, before["planted"]["lines"])
    ka = kinds(as_, after["after_lines"])
    added = ka - kb
    removed = kb - ka
    tags: list[str] = []
    if added.get("Import", 0) or added.get("ImportFrom", 0):
        tags.append("adds-import")
    if added.get("If", 0) or added.get("IfExp", 0):
        tags.append("adds-guard")
    if removed.get("If", 0) or removed.get("Raise", 0) or added.get("Raise", 0):
        tags.append("changes-branch-or-raise")
    if added.get("Compare", 0) or removed.get("Compare", 0):
        tags.append("changes-comparison")
    if added.get("Call", 0) or removed.get("Call", 0):
        tags.append("changes-call")
    if added.get("For", 0) or added.get("While", 0) or removed.get("For", 0) or removed.get("While", 0):
        tags.append("changes-loop")
    if added.get("FunctionDef", 0) or added.get("ClassDef", 0):
        tags.append("adds-def")
    if not tags:
        tags.append("other")
    if tags == ["adds-import"]:
        return "LOCAL", tags
    if "adds-guard" in tags:
        return "CONDITIONAL", tags
    return "CONTRACT", tags


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", choices=("history", "swebench"), required=True)
    args = ap.parse_args(argv)
    before, after = history_cases() if args.corpus == "history" else external_cases("swebench")
    by_id = {c["id"].rsplit("-", 1)[0]: c for c in after}
    classes: collections.Counter = collections.Counter()
    tags: collections.Counter = collections.Counter()
    per_repo: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for case in before:
        fixed = by_id.get(case["id"].rsplit("-", 1)[0])
        if fixed is None:
            continue
        cls, t = classify(case, fixed)
        classes[cls] += 1
        for x in t:
            tags[x] += 1
        parts = case["origin"].split(" ")
        per_repo[parts[1].split("/")[0] if len(parts) > 3 else "fl4write"][cls] += 1
    n = sum(classes.values())
    from fl4write.fidelity.metrics import wilson
    print(f"{args.corpus}: {n} fixes classified by what the fix changed")
    for cls in ("LOCAL", "CONDITIONAL", "CONTRACT"):
        k = classes[cls]
        lo, hi = wilson(k, n)
        print(f"  {cls:12s} {k:5d}/{n:<5d} {k / n:6.1%}  95% Wilson {lo:.1%}–{hi:.1%}")
    print("  change kinds (a fix may carry several):", dict(tags.most_common()))
    print("  per repository:")
    for repo, c in sorted(per_repo.items(), key=lambda kv: -sum(kv[1].values())):
        t = sum(c.values())
        print(f"    {repo:16s} LOCAL {c['LOCAL']:4d}  CONDITIONAL {c['CONDITIONAL']:4d}  CONTRACT {c['CONTRACT']:4d}  (n={t})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
