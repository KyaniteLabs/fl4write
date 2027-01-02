#!/usr/bin/env python3
"""Deterministic-lane baseline on a real before/after corpus, with 95 % Wilson
intervals: what do the in-tree static checks (and, optionally, off-the-shelf
ruff) catch on real fixes, and how often do they fire on the fixed code?

  python3 tools/static-baseline.py --corpus history            # this repo's fixes
  python3 tools/static-baseline.py --corpus swebench --ruff    # 2k+ real fixes, plus ruff

Three bars per catch: at the fix's lines (an upper bound); AND the same rule
does not fire on the fixed lines after the fix (fix-consistent, word-free);
AND the finding names the mechanism (>= 2 of the issue title's content words,
a lower bound — lint vocabulary rarely matches an issue title). The per-rule
table splits every hit into fix-consistent vs persists-after.

Bars: a BEFORE case is caught when an actionable finding (Critical/Major, not a
coverage request) sits within ±2 lines of a line the fix changed. Whole-file
lint rules (unused import, undefined name) are excluded: on a window they are
artifacts of the windowing, not findings. An AFTER
window is a false positive when it draws any actionable finding (noise) and a
recurrence when one sits on the fixed lines. ruff severities: S/B/F -> Major,
everything else -> Minor (declared here, not assumed)."""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write import comorbidity  # noqa: E402
from fl4write.fidelity.metrics import wilson  # noqa: E402

import _corpus_probe as _probe  # noqa: E402  (sibling module: tools/)
from fl4write.reliability import finding_at_planted_location, finding_hits_planted  # noqa: E402
from fl4write.reliability_corpus import build_case_diff  # noqa: E402
from fl4write.reliability_fp import _is_law_note  # noqa: E402
from fl4write.reliability_history import external_cases, history_cases  # noqa: E402

ACTIONABLE = ("Critical", "Major")
# NOT selected: F401/F811 (unused import) and F821/F822/F823 (undefined name) —
# they depend on whole-file scope, which a window does not have; on windows they
# are artifacts of the windowing (230 "undefined names" on the first run), not findings.
RUFF_SELECT = "S,B,F6,F7,SIM115"


def eval_config():
    spec = importlib.util.spec_from_file_location("r", Path(__file__).resolve().parent / "ci-replay-ratchet.py")
    r = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(r)
    return r._eval_config()


def _rows(findings) -> list[dict]:
    return [{"rule_id": f.rule_id, "severity": f.severity, "path": f.path, "line": f.line, "message": f.message}
            for f in findings]


def ruff_rows(path: str, text: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / Path(path).name
        f.write_text(text)
        res = subprocess.run([sys.executable, "-m", "ruff", "check", "--isolated", "--select", RUFF_SELECT,
                              "--output-format", "json", f.name], cwd=d, capture_output=True, text=True)
        try:
            items = json.loads(res.stdout or "[]")
        except ValueError:
            return []
    return [{"rule_id": "ruff-" + it["code"], "severity": "Major" if it["code"][0] in "SBF" else "Minor",
             "path": path, "line": it["location"]["row"], "message": it["message"][:160]}
            for it in items if not it["code"].startswith("S101")]


def actionable(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r["severity"] in ACTIONABLE and not _is_law_note(r)]


def near_fixed_lines(row: dict, case: dict) -> bool:
    anchors = case.get("after_lines") or []
    return bool(anchors) and min(abs(int(row["line"]) - a) for a in anchors) <= 2


def _scan_before(case: dict, cfg, use_ruff: bool, after_rows: dict, by_fixed: dict, state: dict) -> None:
    """Every bar for one BEFORE window: at the fix's lines, by mechanism, and
    fix-consistent (the same rule does not fire on the fixed lines after)."""
    _, diff = build_case_diff(case)
    static = actionable(_rows(comorbidity.scan_diff(diff, cfg)))
    ruff = actionable(ruff_rows(case["planted"]["path"], next(iter(case["files"].values())))) if use_ruff else []
    fixed = case["id"].rsplit("-", 1)[0]
    a_case = by_fixed.get(fixed)
    for name, rows in (("static", static), ("ruff", ruff), ("union", static + ruff)):
        hit = [r for r in rows if finding_at_planted_location(r, case)]
        if hit:
            state["tools"][name][0].add(case["id"])
        if [r for r in hit if finding_hits_planted(r, case)]:
            state["tools"][name][1].add(case["id"])
        for r in hit:
            state["rule_hits"][(name, r["rule_id"])] += 1
            persists = a_case is not None and any(
                x["rule_id"] == r["rule_id"] and min(abs(int(x["line"]) - a) for a in a_case["after_lines"]) <= 2
                for x in after_rows.get(fixed, []))
            state["rule_hits"][(name, r["rule_id"], "persists-after" if persists else "fix-consistent")] += 1
            if not persists:
                state["tools"][name][2].add(case["id"])
    parts = case["origin"].split(" ")
    repo = parts[1].split("/")[0] if len(parts) > 3 else "fl4write"
    caught = bool(case["id"] in state["tools"]["union"][0])
    state["per_repo"][repo][0] += caught
    state["per_repo"][repo][1] += 1
    if case.get("verified"):
        state["verified"][0] += caught
        state["verified"][1] += 1


def _scan_after(case: dict, cfg, use_ruff: bool, state: dict) -> None:
    """Noise on one fixed window: any actionable finding, and one on the fixed lines."""
    _, diff = build_case_diff(case)
    static = actionable(_rows(comorbidity.scan_diff(diff, cfg)))
    path = next(iter(case["files"]))
    ruff = actionable(ruff_rows(path, case["files"][path])) if use_ruff else []
    for name, rows in (("static", static), ("ruff", ruff), ("union", static + ruff)):
        if rows:
            state["fp_noise"][name] += 1
            if any(near_fixed_lines(r, case) for r in rows):
                state["fp_recurrence"][name] += 1



def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", choices=("history", "swebench"), required=True)
    ap.add_argument("--ruff", action="store_true", help="add off-the-shelf ruff (S,B,F,SIM115)")
    ap.add_argument("--out", type=Path, default=None, help="also write the table as JSON")
    args = ap.parse_args(argv)
    cfg = eval_config()
    before, after = history_cases() if args.corpus == "history" else external_cases("swebench")
    tools: dict[str, list[set[str]]] = {t: [set(), set(), set()] for t in ("static", "ruff", "union")}
    after_rows: dict[str, list[dict]] = {}
    for case in after:  # the fixed windows' rows, for the fix-consistency bar
        _, diff = build_case_diff(case)
        path = next(iter(case["files"]))
        after_rows[case["id"].rsplit("-", 1)[0]] = (
            _rows(comorbidity.scan_diff(diff, cfg))
            + (ruff_rows(path, case["files"][path]) if args.ruff else []))
    fp_noise: dict[str, int] = collections.Counter()
    fp_recurrence: dict[str, int] = collections.Counter()
    rule_hits: collections.Counter = collections.Counter()
    per_repo: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
    verified = [0, 0]
    state = {"tools": tools, "rule_hits": rule_hits, "per_repo": per_repo, "verified": verified,
             "fp_noise": fp_noise, "fp_recurrence": fp_recurrence}
    by_fixed = {c["id"].rsplit("-", 1)[0]: c for c in after}
    for case in before:
        _scan_before(case, cfg, args.ruff, after_rows, by_fixed, state)
    for case in after:
        _scan_after(case, cfg, args.ruff, state)
    n, m = len(before), len(after)

    def line(label: str, k: int, total: int) -> str:
        ci = wilson(k, total)
        return f"  {label:34s} {k:5d}/{total:<5d} {k / total if total else 0:6.1%}  95% Wilson {ci[0]:.1%}–{ci[1]:.1%}"

    out = {"corpus": args.corpus, "before_cases": n, "after_cases": m, "ruff": args.ruff, "rows": {}}
    print(f"deterministic baseline on {args.corpus}: {n} real fixes (BEFORE windows), {m} fixed windows (AFTER)")
    for name in tools:
        k = len(tools[name][0])
        print(line(f"{name}: caught at the fix's lines", k, n))
        out["rows"][f"{name}_recall"] = {"k": k, "n": n, "wilson95": wilson(k, n)}
        km = len(tools[name][1])
        print(line(f"{name}: ...and names the mechanism", km, n))
        out["rows"][f"{name}_recall_mechanism"] = {"k": km, "n": n, "wilson95": wilson(km, n)}
        kf = len(tools[name][2])
        print(line(f"{name}: ...and the rule stops firing after the fix", kf, n))
        out["rows"][f"{name}_recall_fix_consistent"] = {"k": kf, "n": n, "wilson95": wilson(kf, n)}
        print(line(f"{name}: fires on fixed code (noise)", fp_noise[name], m))
        out["rows"][f"{name}_fp_noise"] = {"k": fp_noise[name], "n": m, "wilson95": wilson(fp_noise[name], m)}
        print(line(f"{name}: flags the fix itself (recurrence)", fp_recurrence[name], m))
        out["rows"][f"{name}_fp_recurrence"] = {"k": fp_recurrence[name], "n": m, "wilson95": wilson(fp_recurrence[name], m)}
    print("  union caught, per repository:")
    out["per_repo"] = {}
    for repo, (k, t) in sorted(per_repo.items(), key=lambda kv: -kv[1][1]):
        ci = wilson(k, t)
        print(f"    {repo:16s} {k:4d}/{t:<4d} {k / t:6.1%}  (95% Wilson {ci[0]:.1%}–{ci[1]:.1%})")
        out["per_repo"][repo] = {"k": k, "n": t, "wilson95": ci}
    if verified[1]:
        print(line("  SWE-bench Verified subset", verified[0], verified[1]))
        out["verified"] = {"k": verified[0], "n": verified[1]}
    if rule_hits:
        per_rule: dict[str, dict[str, int]] = collections.defaultdict(lambda: collections.Counter())
        for key, c in rule_hits.items():
            tool, rule, verdict = (list(key) + ["hit"])[:3]
            per_rule[f"{tool}:{rule}"][verdict] += c
        print("  per rule (before hits at the fix's lines / fix-consistent / persists after the fix):")
        for rk, cnt in sorted(per_rule.items(), key=lambda kv: -sum(kv[1].values())):
            print(f"    {rk:28s} {dict(cnt)}")
        out["per_rule"] = {rk: dict(c) for rk, c in per_rule.items()}
    if args.out:
        _probe.atomic_write(args.out, json.dumps(out, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
