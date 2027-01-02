#!/usr/bin/env python3
"""Prove the in-tree history labels with the fix's own regression tests: for
every case, run the fix commit's test files against the PARENT tree (the
defect: at least one test must fail) and against the FIX tree (must pass).
Writes tests/fixtures/history/proof.json; the corpus test pins the proven
fraction. A case whose test passes on both trees is not a proven defect."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PY = sys.executable


def run_tests(tree: Path, tests: list[str]) -> tuple[str, int]:
    res = subprocess.run([PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", "--no-header", "-W", "ignore",
                          *tests], cwd=tree, capture_output=True, text=True, timeout=600,
                         env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tree),
                              "PYTHONDONTWRITEBYTECODE": "1", "GIT_CONFIG_NOSYSTEM": "1",
                              "GIT_AUTHOR_NAME": "proof", "GIT_AUTHOR_EMAIL": "proof@invalid",
                              "GIT_COMMITTER_NAME": "proof", "GIT_COMMITTER_EMAIL": "proof@invalid"})
    tail = (res.stdout + res.stderr).strip().splitlines()[-1:] or [""]
    summary = tail[0]
    if "no tests ran" in summary or res.returncode == 5:
        return "no-tests-ran", 0
    if res.returncode == 0:
        return "pass", 0
    if "error" in summary and "failed" not in summary:
        return "error", 1
    return "fail", 1


def checkout(sha: str, dst: Path) -> None:
    """A real working tree (git worktree), not an archive: the regression tests
    of several fixes run git or a nested pytest themselves and need a repository."""
    subprocess.run(["git", "worktree", "add", "--detach", "-f", str(dst), sha], cwd=REPO,
                   capture_output=True, check=True)


def release(dst: Path) -> None:
    subprocess.run(["git", "worktree", "remove", "--force", str(dst)], cwd=REPO, capture_output=True)
    subprocess.run(["git", "worktree", "prune"], cwd=REPO, capture_output=True)


def prove(case_id: str, row: dict) -> dict:
    tests = [t for t in row.get("tests", []) if t.endswith(".py")]
    if not tests:
        return {"before": "no-tests", "after": "no-tests"}
    parent = subprocess.run(["git", "rev-parse", f"{row['fix']}^"], cwd=REPO, capture_output=True, text=True).stdout.strip()
    out: dict = {}
    before_tree = Path(tempfile.mkdtemp(prefix="fl4write-proof-")) / "before"
    checkout(parent, before_tree)
    try:
        # the regression test is the FIX's version of the test files
        for t in tests:
            content = subprocess.run(["git", "show", f"{row['fix']}:{t}"], cwd=REPO, capture_output=True).stdout
            (before_tree / t).parent.mkdir(parents=True, exist_ok=True)
            (before_tree / t).write_bytes(content)
        out["before"], out["before_failed"] = run_tests(before_tree, tests)
    finally:
        release(before_tree)
    after_tree = Path(tempfile.mkdtemp(prefix="fl4write-proof-")) / "after"
    checkout(row["fix"], after_tree)
    try:
        out["after"], out["after_failed"] = run_tests(after_tree, tests)
    finally:
        release(after_tree)
    return out


def main() -> int:
    root = REPO / "tests" / "fixtures" / "history"
    cases = json.loads((root / "cases.json").read_text())["cases"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda kv: (kv[0], prove(kv[0], kv[1])), cases.items()))
    proof = {cid: r for cid, r in results}
    payload = json.dumps(proof, indent=1, sort_keys=True) + "\n"
    tmp = root / "proof.json.tmp"
    tmp.write_text(payload)
    os.replace(tmp, root / "proof.json")  # atomic: a half-written proof is worse than none
    proven = sum(1 for r in proof.values() if r.get("before") == "fail" and r.get("after") == "pass")
    from collections import Counter
    print(f"proven (test fails on the parent, passes on the fix): {proven}/{len(proof)}")
    print("before:", dict(Counter(r.get("before") for r in proof.values())), "after:", dict(Counter(r.get("after") for r in proof.values())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
