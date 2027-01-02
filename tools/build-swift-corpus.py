#!/usr/bin/env python3
"""Build a real Swift before/after corpus by mining fix commits of popular
Swift packages (no curated Swift SWE dataset exists; checked Hugging Face).
Same construction as every other source: a case is a fix commit that changes
a non-test .swift file AND a test; BEFORE = the enclosing declaration(s) at
the parent, AFTER = the same at the fix; labels are the fix's own changed
lines; leaks excluded, never edited; same code collapsed; windows are
declaration-aware (indentation-based) for Swift.

  python3 tools/build-swift-corpus.py --out ~/.local/state/fl4write-corpora/swift --clone-dir ~/.local/cache/swift-corpus
  python3 tools/build-swift-corpus.py --prove 12   # run the fix's tests on parent (must fail) and fix (must pass)
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import contextlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("b", HERE / "build-history-corpus.py")
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)

REPOS = [  # SwiftPM packages with test targets; the first block builds and tests fast enough to prove labels
    "apple/swift-algorithms", "apple/swift-collections", "apple/swift-atomics", "apple/swift-numerics",
    "apple/swift-argument-parser", "apple/swift-log", "apple/swift-async-algorithms", "apple/swift-asn1",
    "apple/swift-http-types", "apple/swift-service-context", "kylef/PathKit", "jpsim/Yams",
    "apple/swift-format", "apple/swift-tools-support-core", "Quick/Nimble", "mxcl/PromiseKit",
    "swiftlang/swift-syntax", "swiftlang/swift-testing", "apple/swift-markdown", "pointfreeco/swift-parsing",
]
FAST_TO_PROVE = set(REPOS[:12])
FIX_SUBJECT = re.compile(r"^(fix|bugfix|bug|hotfix)\b|\bfix(es|ed)?\b.*\b(bug|crash|issue|regression|incorrect|wrong|broken|hang|leak)\b|^\[(?![^\]]*\)\])[^\]]*\]\s*fix", re.IGNORECASE)
DECL = re.compile(r"^(\s*)(?:@[A-Za-z_][\w.()\", ]*?\s+)*(?:(?:public|internal|private|fileprivate|open|package|final|static|override|mutating|nonmutating|indirect|required|convenience|lazy|weak|unowned|actorisolated|nonisolated)\s+)*(?:func|init|class|struct|enum|extension|protocol|actor|subscript)\b")
MAX_WINDOW = 220
PROVE_TIMEOUT_S = 900


def is_test_path(path: str) -> bool:
    return bool(re.search(r"(^|/)(Tests?|testdata)/|Tests?\.swift$|Test\.swift$|(^|/)Test[A-Z][^/]*\.swift$|Spec\.swift$", path))


_CODE_ONLY = re.compile(r'"(?:\\.|[^"\\])*"' + r"|'(?:\\.|[^'\\])*'|//.*$")


def _brace_delta(line: str) -> int:
    text = _CODE_ONLY.sub("", line)
    return text.count("{") - text.count("}")


def _declaration_end(lines: list[str], start: int) -> int | None:
    """The last line of the declaration starting at `start` (1-based): the line
    where brace depth returns to zero after the first `{`. A declaration with no
    brace within five lines ends at its next blank line."""
    n = len(lines)
    depth = 0
    opened = False
    for i in range(start, min(n, start + 5) + 1):
        d = _brace_delta(lines[i - 1])
        if d > 0:
            opened = True
            depth += d
            if depth == 0:
                return i
            break
        if d < 0:
            return i
    if not opened:
        for j in range(start + 1, min(n, start + 12) + 1):
            if not lines[j - 1].strip():
                return j - 1
        return min(n, start)
    for i in range(start + 1, n + 1):
        depth += _brace_delta(lines[i - 1])
        if depth <= 0:
            return i
    return n


def swift_window(src: str, changed: list[int]) -> tuple[int, int] | None:
    """Whole declarations (brace-matched) around the changed lines; None when
    a declaration exceeds MAX_WINDOW — the case is then excluded rather than
    cut mid-statement (audit chunk 3: 57.7 % of the first build's windows were
    not whole declarations). Changed lines outside any declaration (imports,
    module-level constants) take a small neighbourhood."""
    lines = src.splitlines()
    n = len(lines)
    spans: list[tuple[int, int]] = []
    for ln in changed:
        if ln < 1 or ln > n:
            continue
        base_indent = len(lines[ln - 1]) - len(lines[ln - 1].lstrip())
        start = None
        for i in range(ln, 0, -1):
            m = DECL.match(lines[i - 1])
            if m and len(m.group(1)) < base_indent or (m and len(m.group(1)) == base_indent and i == ln):
                start = i
                break
            if i < ln - 400:  # no enclosing declaration nearby: module-level change
                break
        if start is None:
            spans.append((max(1, ln - 3), min(n, ln + 3)))
            continue
        end = _declaration_end(lines, start)
        if end is None or end - start > MAX_WINDOW:
            return None
        spans.append((start, end))
    if not spans:
        return None
    start, end = min(s for s, _ in spans), max(e for _, e in spans)
    return start, min(end, n)


def clone(repo: str, clone_dir: Path) -> Path:
    dst = clone_dir / repo.replace("/", "__")
    if not dst.exists():
        subprocess.run(["git", "clone", "--filter=blob:none", "--no-checkout", "-q", f"https://github.com/{repo}", str(dst)],
                       capture_output=True, text=True, timeout=900)
    return dst


def git(repo_dir: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, text=True, timeout=600).stdout


def mine(repo: str, clone_dir: Path) -> tuple[list[dict], list[tuple[str, str]]]:
    rd = clone(repo, clone_dir)
    if not (rd / ".git").exists():
        return [], [(repo, "clone failed")]
    specs, excluded = [], []
    for row in git(rd, "log", "--format=%H%x09%P%x09%s", "--no-merges").splitlines():
        parts = row.split("\t")
        if len(parts) != 3:
            continue
        sha, parents, subject = parts
        if not FIX_SUBJECT.search(subject):
            continue
        parent = parents.split()[0]
        stat = git(rd, "diff", "--numstat", parent, sha).strip().splitlines()
        src, tests = [], []
        for ln in stat:
            cols = ln.split("\t")
            if len(cols) != 3:
                continue
            a, d, path = cols
            if not path.endswith(".swift") or a == "-":
                continue
            (tests if is_test_path(path) else src).append((path, int(a), int(d)))
        if not src:
            continue
        if not tests:
            excluded.append((sha[:10], "fix without a test"))
            continue
        path = max(src, key=lambda t: t[1] + t[2])[0]
        if sum(t[1] + t[2] for t in src) > 80:
            excluded.append((sha[:10], "too large (>80 changed lines across source)"))
            continue
        sub = git(rd, "diff", "-U0", parent, sha, "--", path)
        if not sub.strip():
            continue
        before, after = git(rd, "show", f"{parent}:{path}"), git(rd, "show", f"{sha}:{path}")
        if not before.strip() or not after.strip():
            continue
        specs.append({"id": f"{repo.replace('/', '__')}-{sha[:10]}", "repo": repo, "fix": sha, "path": path, "sub_patch": sub,
                      "before": before, "after": after, "title": subject, "verified": False, "tests": [t[0] for t in tests],
                      "language": "Swift", "_repo_dir": str(rd)})
    return specs, excluded


def build(spec: dict) -> tuple[dict | None, str | None]:
    try:
        before, after, sub = spec["before"], spec["after"], spec["sub_patch"]
        b_lines, a_lines = B.ranges(sub, "old"), B.ranges(sub, "new")
        b_win, a_win = swift_window(before, b_lines), swift_window(after, a_lines)
        if b_win is None or a_win is None:
            return None, "declaration larger than the window cap"
        b0, b1 = b_win
        a0, a1 = a_win
        bw = "\n".join(before.splitlines()[b0 - 1:b1]) + "\n"
        aw = "\n".join(after.splitlines()[a0 - 1:a1]) + "\n"
        if bw == aw:
            return None, "window unchanged"
        for side, w in (("before", bw), ("after", aw)):
            if B.leaky(w, spec["path"]):
                return None, f"credential/host material in {side}"
        bl = [ln - b0 + 1 for ln in b_lines if b0 <= ln <= b1]
        al = [ln - a0 + 1 for ln in a_lines if a0 <= ln <= a1]
        if not bl:
            return None, "changed lines outside window"
        return {"id": spec["id"], "fix": spec["fix"], "repo": spec["repo"], "path": spec["path"], "language": "Swift",
                "before_lines": bl, "after_lines": al, "mechanism_words": B.words(spec["title"]),
                "before_window": [b0, b1], "after_window": [a0, a1], "verified": False, "tests": spec["tests"],
                "before_text": bw, "after_text": aw, "_repo_dir": spec["_repo_dir"]}, None
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:60]}"


def swift_test(repo_dir: Path, sha: str, tests: list[str] | None, scratch: Path) -> tuple[str, str]:
    """'fail' | 'pass' | 'error' plus the last line of output."""
    with tempfile.TemporaryDirectory(prefix="fl4write-swift-") as d:
        wt = Path(d) / "wt"
        r = subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", "-f", str(wt), sha], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return "error", "worktree add failed"
        try:
            if tests:  # the regression test is the FIX's version of the test files
                for t in tests:
                    content = subprocess.run(["git", "-C", str(repo_dir), "show", f"{sha}:{t}"], capture_output=True).stdout
                    p = wt / t
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(content)
            try:
                res = subprocess.run(["swift", "test", "--scratch-path", str(scratch / "build"), "-Xswiftc", "-suppress-warnings"],
                                     cwd=wt, capture_output=True, text=True, timeout=PROVE_TIMEOUT_S,
                                     env={**os.environ, "HOME": d, "SWIFTPM_DISABLE_SANDBOX": "1"})
            except subprocess.TimeoutExpired:
                return "error", "timeout"
            tail = ((res.stdout + res.stderr).strip().splitlines() or [""])[-1]
            if res.returncode == 0:
                return "pass", tail[-160:]
            if "error:" in res.stderr and "failed" not in tail.lower() and "Executed" not in tail:
                return "error", tail[-160:]  # a build error is not a failing test
            return "fail", tail[-160:]
        finally:
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt)], capture_output=True)
            with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "prune"], capture_output=True)


def prove(case: dict, scratch: Path) -> dict:
    rd = Path(case["_repo_dir"])
    parent = git(rd, "rev-parse", f"{case['fix']}^").strip()
    if not parent:
        return {"before": "error", "after": "error", "reason": "no parent"}
    b, bmsg = swift_test(rd, parent, case["tests"], scratch)
    a, amsg = swift_test(rd, case["fix"], None, scratch)
    return {"before": b, "after": a, "before_tail": bmsg, "after_tail": amsg}


def _mine_and_build(repos: list[str], clone_dir: Path, out: Path, workers: int) -> tuple[dict, list[tuple[str, str]]]:
    excluded: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        mined = list(pool.map(lambda r: mine(r, clone_dir), repos))
    specs = [s for sp, _ in mined for s in sp]
    excluded += [e for _, ex in mined for e in ex]
    print(f"mined {len(specs)} fix commits from {len(repos)} packages ({len(excluded)} excluded)", flush=True)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        built = list(pool.map(build, specs))
    cases: dict[str, dict] = {}
    for spec, (case, reason) in zip(specs, built, strict=True):
        if case is None:
            excluded.append((spec["id"], reason or "unknown"))
            continue
        d = out / case["id"]
        d.mkdir()
        (d / "before.py.txt").write_text(case.pop("before_text"))
        (d / "after.py.txt").write_text(case.pop("after_text"))
        cases[case["id"]] = case
    return cases, excluded


def _prove_sample(cases: dict, n: int, scratch: Path, out: Path) -> dict:
    """Run the fix's own tests on the parent (must fail) and the fix (must
    pass) for the first n cases of fast packages; write proof.json."""
    scratch.mkdir(parents=True, exist_ok=True)
    proven: dict = {}
    for c in [c for c in cases.values() if c["repo"] in FAST_TO_PROVE][:n]:
        proven[c["id"]] = prove(c, scratch)
        print(f"proved {c['id']}: {proven[c['id']].get('before')} -> {proven[c['id']].get('after')}", flush=True)
    B.atomic_write(out / "proof.json", json.dumps(proven, indent=1, sort_keys=True) + "\n")
    return proven


def proof_summary(proven: dict[str, dict]) -> tuple[str, dict]:
    """Compute defect_lane and proof_sample metadata from a proof map.
    A mined source enters the defect lane only when >= 10 sampled fixes are
    ALL fail-before/pass-after."""
    sampled = len(proven)
    fail_pass = sum(1 for v in proven.values() if v.get("before") == "fail" and v.get("after") == "pass")
    pass_parent = sum(1 for v in proven.values() if v.get("before") == "pass")
    lane = "proven" if (sampled >= 10 and fail_pass == sampled) else "unproven"
    if sampled == 0:
        note = "no proof sample recorded yet"
    elif lane == "proven":
        note = f"{fail_pass} of {sampled} sampled fixes fail on parent and pass on fix"
    else:
        note = f"{pass_parent} of {sampled} sampled fixes pass on the parent tree; lane stays unproven"
    return lane, {
        "sampled": sampled,
        "fail_before_pass_after": fail_pass,
        "pass_on_parent_too": pass_parent,
        "note": note,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path.home() / ".local/share/fl4write/corpora")
    ap.add_argument("--clone-dir", type=Path, default=Path.home() / ".local/cache/fl4write-swift-corpus")
    ap.add_argument("--repos", default=",".join(REPOS))
    ap.add_argument("--prove", type=int, default=0, help="prove the first N cases of fast packages by running their tests")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args(argv)
    out = args.out / "swift_history"
    args.clone_dir.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_dir():
            shutil.rmtree(old)
    repos = args.repos.split(",")
    cases, excluded = _mine_and_build(repos, args.clone_dir, out, args.workers)
    # the same code is one case
    by_body: dict[tuple[str, str], str] = {}
    for cid in sorted(cases):
        key = (cases[cid]["path"], hashlib.sha256((out / cid / "before.py.txt").read_bytes()).hexdigest())
        if key not in by_body:
            by_body[key] = cid
            continue
        keep, drop = by_body[key], cid
        cases[keep].setdefault("aliases", []).append(drop)
        excluded.append((drop, f"same code as {keep} (collapsed)"))
        cases.pop(drop)
        shutil.rmtree(out / drop)
    before_bodies = {hashlib.sha256((out / c / "before.py.txt").read_bytes()).hexdigest() for c in cases}
    for cid in sorted(cases):
        if hashlib.sha256((out / cid / "after.py.txt").read_bytes()).hexdigest() in before_bodies:
            excluded.append((cid, "after body is a before body"))
            cases.pop(cid)
            shutil.rmtree(out / cid)
    proven = _prove_sample(cases, args.prove, args.clone_dir / "scratch", out) if args.prove else {}
    body = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in cases.items()}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    B.atomic_write(out / "cases.json", json.dumps({"schema": "fl4write.reliability-corpus-history/v1", "source": "swift_history",
                                                    "digest": digest, "cases": body,
                                                    "excluded": [{"id": i, "reason": r} for i, r in excluded]}, indent=1, sort_keys=True))
    lane, proof_sample = proof_summary(proven)
    pin = {"source": {"kind": "git-mined", "repos": repos, "selection": "fix-subject commits that change a non-test .swift file and a test, <= 80 changed lines"},
           "builder": "tools/build-swift-corpus.py", "built_cases": len(cases), "digest": digest,
           "by_language": {"Swift": len(cases)}, "by_repo": dict(sorted(Counter(c["repo"] for c in body.values()).items())),
           "proven": {k: f"{v.get('before')}->{v.get('after')}" for k, v in proven.items()},
           # a mined source never joins the defect lane on its own: 22 of 22 sampled
           # fixes (two samples, two window generations) had tests that PASS on
           # the parent tree — the "fix + test changed" signal mines fix commits,
           # not test-proven defects
           "defect_lane": lane,
           "proof_sample": proof_sample,
           "excluded": dict(Counter(r.split(":")[0].split(" in ")[0] for _, r in excluded))}
    corpora = HERE / "corpora"
    corpora.mkdir(exist_ok=True)
    B.atomic_write(corpora / "swift_history.json", json.dumps(pin, indent=1, sort_keys=True) + "\n")
    print(f"built {len(cases)} Swift cases; digest {digest[:16]}; by_repo {pin['by_repo']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
