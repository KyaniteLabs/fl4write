#!/usr/bin/env python3
"""Build a real before/after defect corpus from professionally curated sources.

A case is a real fix. The BEFORE window (the top-level function(s) around the
lines the fix changed, at the parent) carries the defect; the AFTER window
(same function(s) at the fix) should draw nothing for it. Labels are the fix's
own changed lines: location is objective, no hand-written markers. The issue
title's content words are a secondary, grader-only mechanism bar and are never
shown to a model. Windows with private IPs, PEM material, private hosts or
personal identifiers are excluded, never edited.

Sources
  swebench   princeton-nlp/SWE-bench (test split, 2,294 merged fix PRs across
             12 popular Python repositories; SWE-bench Verified marks the 500
             whose problem statements were human-validated). Before files come
             from raw.githubusercontent.com at base_commit; the after file is
             the before file with the gold patch applied (git apply).
  fl4write   this repository's own fix commits (tests/fixtures/history).

Usage: python3 tools/build-history-corpus.py --source swebench --out DIR
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write import static_checks  # noqa: E402

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.M)
# personal identifiers only; private hosts and IPs are the in-tree MP9 check's job (static_checks)
HOST_RE = re.compile(r"@gmail|@kyanite|simongonzalez" + r"decruz|\.ts\.net", re.I)
STOP = set("fix fixe fixed fixes crash crashes wrong properly instead without after before which their these those about against between through during above below other every either neither always never into onto over under from with that this when where while have has been having were will would should could also more most less least very much many such than then them they there here just only still already once both each any all some none nothing when does doesn don didn issue python errorbug failing fails fail raised raises raise expected actual using used use would could should".split())
SWEBENCH_ROWS = ("https://datasets-server.huggingface.co/rows?dataset=princeton-nlp/{name}"
                 "&config=default&split=test&offset={offset}&length=100")
MAX_WINDOW = 220


def ranges(diff_text: str, side: str) -> list[int]:
    out = []
    for m in HUNK.finditer(diff_text):
        a, b, c, d = m.groups()
        start, n = (int(a), int(b or 1)) if side == "old" else (int(c), int(d or 1))
        out.extend(range(start, start + max(n, 1)))
    return sorted(set(out))


def _stmt_span(node: ast.stmt) -> tuple[int, int]:
    """(first line, last line) of a statement, decorators included."""
    start = node.lineno
    for dec in getattr(node, "decorator_list", []):
        start = min(start, dec.lineno)
    return start, node.end_lineno or node.lineno


def _enclosing(tree: ast.Module, ln: int) -> ast.stmt | None:
    """The top-level statement whose span contains ln, else the first after it."""
    after = None
    for node in tree.body:
        s, e = _stmt_span(node)
        if s <= ln <= e:
            return node
        if s > ln and (after is None or s < after.lineno):
            after = node
    return after


def window(src_text: str, changed: list[int]) -> tuple[int, int]:
    """A window of WHOLE statements around the changed lines: parseable on its
    own (never cut mid-statement). The enclosing top-level def/class when it
    fits; otherwise whole statements of its body around the change; module-level
    changes take the statement plus its neighbours."""
    tree = ast.parse(src_text)
    spans: list[tuple[int, int]] = []
    for ln in changed:
        top = _enclosing(tree, ln)
        if top is None:
            continue
        s, e = _stmt_span(top)
        if e - s > MAX_WINDOW and isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and top.body:
            inner = [(max(1, ln - 12), min(len(src_text.splitlines()), ln + 12))]
            for st in top.body:
                ss, se = _stmt_span(st)
                if any(ss <= hi and se >= lo for lo, hi in inner):
                    spans.append((ss, se))
        else:
            spans.append((s, e))
    if not spans:
        return 1, min(len(src_text.splitlines()), MAX_WINDOW)
    start, end = min(s for s, _ in spans), max(e for _, e in spans)
    return start, end


def words(title: str) -> list[str]:
    body = title.split("\n", 1)[0]
    body = re.sub(r"\[[^\]]*\]", " ", body)
    return sorted({w for w in re.findall(r"[A-Za-z_]{5,}", body.lower()) if w not in STOP})


def leaky(text: str, path: str) -> bool:
    return bool(any(sf.pattern_id == "MP9" for sf in static_checks.scan_text(text, path))
                or HOST_RE.search(text) or "[redacted]" in text)


def split_patch(patch: str) -> dict[str, str]:
    """{path: single-file diff} from a multi-file unified diff."""
    out: dict[str, str] = {}
    for section in re.split(r"^(?=diff --git )", patch, maxsplit=0, flags=re.MULTILINE):
        m = re.match(r"diff --git a/(\S+) b/(\S+)", section)
        if m:
            out[m.group(2)] = section
    return out


def is_source_path(path: str) -> bool:
    return path.endswith(".py") and not re.search(r"(^|/)(tests?|testing|benchmarks?)/|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$", path)


def fetch(url: str) -> str:
    from fl4write import http_client  # noqa: PLC0415  (no-redirect, no-proxy opener: MP2)

    req = urllib.request.Request(url, headers={"User-Agent": "fl4write-corpus-builder"})
    with http_client.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", errors="replace")


def apply_patch(path: str, before: str, sub_patch: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(before)
        pf = root / "p.diff"
        pf.write_text(sub_patch)
        r = subprocess.run(["git", "init", "-q", "."], cwd=root, capture_output=True)
        r = subprocess.run(["git", "apply", "--whitespace=nowarn", "p.diff"], cwd=root, capture_output=True, text=True)
        if r.returncode != 0:
            raise ValueError(f"patch does not apply: {r.stderr.strip()[:80]}")
        return (root / path).read_text()


def build_case(spec: dict) -> tuple[dict | None, str | None]:
    """spec: id, path, sub_patch, before (text), optional after (text, when the
    fix is a whole commit rather than a sub-patch). Returns (case_row, None) or
    (None, reason)."""
    try:
        before = spec["before"]
        sub = spec["sub_patch"]
        after = spec["after"] if "after" in spec else apply_patch(spec["path"], before, sub)
        if not before.strip() or not after.strip():
            return None, "empty side"
        b_lines, a_lines = ranges(sub, "old"), ranges(sub, "new")
        b0, b1 = window(before, b_lines)
        a0, a1 = window(after, a_lines)
        bw = textwrap.dedent("\n".join(before.splitlines()[b0 - 1:b1])) + "\n"
        aw = textwrap.dedent("\n".join(after.splitlines()[a0 - 1:a1])) + "\n"
        if bw == aw:
            return None, "window unchanged"
        for w in (bw, aw):  # a window that is not a parseable module is a broken window
            ast.parse(w)
        for side, w in (("before", bw), ("after", aw)):
            if leaky(w, spec["path"]):
                return None, f"credential/host material in {side}"
        bl = [ln - b0 + 1 for ln in b_lines if b0 <= ln <= b1]
        al = [ln - a0 + 1 for ln in a_lines if a0 <= ln <= a1]
        if not bl:
            return None, "changed lines outside window"
        return {"id": spec["id"], "fix": spec.get("fix", ""), "repo": spec.get("repo", ""), "path": spec["path"],
                "before_lines": bl, "after_lines": al, "mechanism_words": words(spec.get("title", "")),
                "before_window": [b0, b1], "after_window": [a0, a1], "verified": bool(spec.get("verified")),
                "before_text": bw, "after_text": aw}, None
    except (SyntaxError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:60]}"


def load_swebench() -> list[dict]:
    rows, offset = [], 0
    while True:
        page = json.loads(fetch(SWEBENCH_ROWS.format(name="SWE-bench", offset=offset)))
        got = page.get("rows", [])
        rows += [r["row"] for r in got]
        if len(got) < 100:
            break
        offset += 100
    verified: set[str] = set()
    try:
        offset = 0
        while True:
            page = json.loads(fetch(SWEBENCH_ROWS.format(name="SWE-bench_Verified", offset=offset)))
            got = page.get("rows", [])
            verified |= {r["row"]["instance_id"] for r in got}
            if len(got) < 100:
                break
            offset += 100
    except OSError:
        pass
    for r in rows:
        r["verified"] = r["instance_id"] in verified
    return rows


def specs_from_swebench(rows: list[dict]) -> tuple[list[dict], list[tuple[str, str]]]:
    specs, excluded = [], []
    for r in rows:
        files = {p: d for p, d in split_patch(r["patch"]).items() if is_source_path(p)}
        if not files:
            excluded.append((r["instance_id"], "no non-test .py file in patch"))
            continue
        path = max(files, key=lambda p: len(ranges(files[p], "old")) + len(ranges(files[p], "new")))
        if "Binary files" in files[path]:
            excluded.append((r["instance_id"], "binary patch"))
            continue
        churn = len(ranges(files[path], "old")) + len(ranges(files[path], "new"))
        if churn > 160:
            excluded.append((r["instance_id"], "too large (>160 changed lines)"))
            continue
        specs.append({"id": r["instance_id"], "repo": r["repo"], "fix": r["base_commit"], "path": path,
                      "sub_patch": files[path], "url": f"https://raw.githubusercontent.com/{r['repo']}/{r['base_commit']}/{path}",
                      "title": r["problem_statement"].strip().splitlines()[0] if r["problem_statement"].strip() else "",
                      "verified": r["verified"]})
    return specs, excluded


def fetch_before(spec: dict) -> dict:
    try:
        spec["before"] = fetch(spec["url"])
    except OSError as exc:
        spec["before"] = None
        spec["fetch_error"] = f"{type(exc).__name__}"
    return spec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", choices=("swebench", "fl4write"), required=True)
    ap.add_argument("--out", type=Path, required=True, help="corpus output directory")
    ap.add_argument("--limit", type=int, default=None, help="build only the first N specs (smoke)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--rows-cache", type=Path, default=None, help="JSONL cache of SWE-bench rows")
    args = ap.parse_args(argv)
    out = args.out / args.source
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_dir():
            import shutil
            shutil.rmtree(old)
    excluded: list[tuple[str, str]] = []
    if args.source == "swebench":
        if args.rows_cache and args.rows_cache.exists():
            rows = [json.loads(ln) for ln in args.rows_cache.read_text().splitlines() if ln.strip()]
        else:
            rows = load_swebench()
            if args.rows_cache:
                args.rows_cache.parent.mkdir(parents=True, exist_ok=True)
                args.rows_cache.write_text("\n".join(json.dumps(r) for r in rows))
        specs, ex = specs_from_swebench(rows)
        excluded += ex
        print(f"rows {len(rows)} (verified {sum(1 for r in rows if r.get('verified'))}) -> specs {len(specs)}", flush=True)
        if args.limit:
            specs = specs[: args.limit]
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            specs = list(pool.map(fetch_before, specs))
        kept = []
        for spec in specs:
            if spec.get("before") is None:
                excluded.append((spec["id"], "fetch " + spec.get("fetch_error", "failed")))
            else:
                kept.append(spec)
        specs = kept
        cases = {}
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for spec, (case, reason) in zip(specs, pool.map(build_case, specs), strict=True):
                if case is None:
                    excluded.append((spec["id"], reason or "unknown"))
                    continue
                d = out / case["id"]
                d.mkdir()
                (d / "before.py.txt").write_text(case.pop("before_text"))
                (d / "after.py.txt").write_text(case.pop("after_text"))
                cases[case["id"]] = case
    else:
        out = out.parent / "history"
        out.mkdir(parents=True, exist_ok=True)
        for old in out.iterdir():
            if old.is_dir():
                import shutil
                shutil.rmtree(old)
        log = subprocess.run(["git", "log", "origin/main", "--format=%H%x09%P%x09%s", "--no-merges"],
                             capture_output=True, text=True, check=True).stdout.splitlines()
        specs = []
        for row in log:
            sha, parents, subject = row.split("\t")
            if not re.match(r"^fix(\(|:)", subject):
                continue
            parent = parents.split()[0]
            stat = subprocess.run(["git", "diff", "--numstat", parent, sha], capture_output=True, text=True).stdout
            src = [(pth, int(a), int(d)) for a, d, pth in (ln.split("\t") for ln in stat.strip().splitlines())
                   if pth.startswith("fl4write/") and pth.endswith(".py") and a != "-"]
            tests = [ln.split("\t")[2] for ln in stat.strip().splitlines() if ln.split("\t")[2].startswith("tests/")]
            if not src or not tests:
                continue
            path = max(src, key=lambda t: t[1] + t[2])[0]
            if sum(t[1] + t[2] for t in src) > 80:
                excluded.append((sha, "too large (>80 changed lines across source)"))
                continue
            sub = subprocess.run(["git", "diff", "-U0", parent, sha, "--", path], capture_output=True, text=True).stdout
            if not sub.strip():
                continue
            specs.append({"id": f"hist-{sha[:10]}", "repo": "", "fix": sha, "path": path, "sub_patch": sub,
                          "before": subprocess.run(["git", "show", f"{parent}:{path}"], capture_output=True, text=True).stdout,
                          "after": subprocess.run(["git", "show", f"{sha}:{path}"], capture_output=True, text=True).stdout,
                          "title": subject, "verified": False, "tests": tests})
        cases = {}
        for spec in specs:
            case, reason = build_case(spec)
            if case is None:
                excluded.append((spec["id"], reason or "unknown"))
                continue
            d = out / case["id"]
            d.mkdir()
            (d / "before.py.txt").write_text(case.pop("before_text"))
            (d / "after.py.txt").write_text(case.pop("after_text"))
            case["tests"] = spec["tests"]
            cases[case["id"]] = case
    # the same code must never be both clean and defective: an AFTER window whose
    # body is some case's BEFORE window (a later fix touched the same function)
    # is dropped — a finding there would be a false positive for one case and a
    # true positive for another (red team, history benchmark)
    before_bodies = {hashlib.sha256((out / cid / "before.py.txt").read_bytes()).hexdigest() for cid in cases}
    crossed = [cid for cid in cases
               if hashlib.sha256((out / cid / "after.py.txt").read_bytes()).hexdigest() in before_bodies]
    for cid in crossed:
        excluded.append((cid, "after body is a before body (same code labelled clean and defective)"))
        cases.pop(cid)
        import shutil
        shutil.rmtree(out / cid)
    body = {k: {kk: vv for kk, vv in v.items()} for k, v in cases.items()}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    json.dump({"schema": "fl4write.reliability-corpus-history/v1", "source": args.source, "digest": digest,
               "cases": body, "excluded": [{"id": i, "reason": r} for i, r in excluded]},
              (out / "cases.json").open("w"), indent=1, sort_keys=True)
    if args.source == "swebench":
        (Path(__file__).resolve().parent / "corpora").mkdir(exist_ok=True)
    print(f"built {len(cases)} cases, excluded {len(excluded)}; digest {digest[:16]}; reasons: {dict(Counter(r.split(':')[0].split(' in ')[0] for _, r in excluded))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
