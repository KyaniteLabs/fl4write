"""The one deterministic oracle that is decisive on logic defects: the tests a
change ships, executed. Trusted corpus content only — this runs code from the
case's own files in a scratch directory with a minimal environment and a
timeout. Real PRs go through the product's verify gate (engine_steps), which
has its own policy and sandbox; the Forgejo measurement harness had no such
lane at all (red team C12/3)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

TIMEOUT_S = 120


def shipped_test_paths(files: dict[str, str]) -> list[str]:
    return sorted(p for p in files if Path(p).name.startswith("test_") or p.endswith("_test.py"))


def run_shipped_tests(files: dict[str, str], timeout: int = TIMEOUT_S) -> dict | None:
    """None when the case ships no test. Otherwise ``{"outcome": "fail" |
    "pass" | "error" | "no-tests-ran", "tests": n}``: a shipped test that
    fails on a defect case is a catch; on a clean case it is a false positive."""
    tests = shipped_test_paths(files)
    if not tests:
        return None
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel, code in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(code)
        # a flat layout imports the module beside the test (`from proof_target
        # import median`); a packaged layout resolves from the root
        import_dirs = {str((root / p).parent) for p in files} | {str(root)}
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": d, "PYTHONDONTWRITEBYTECODE": "1",
               "PYTHONPATH": os.pathsep.join(sorted(import_dirs)), "PYTHONNOUSERSITE": "1"}
        try:
            res = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x",
                                  "--no-header", "-W", "ignore", *tests],
                                 cwd=root, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"outcome": "error", "tests": len(tests), "reason": f"timeout after {timeout}s"}
        tail = (res.stdout + res.stderr).strip().splitlines()[-1:] or [""]
        summary = tail[0]
        if res.returncode == 5 or "no tests ran" in summary:
            return {"outcome": "no-tests-ran", "tests": len(tests)}
        if res.returncode == 0:
            return {"outcome": "pass", "tests": len(tests)}
        if "failed" in summary or "FAILED" in res.stdout:
            return {"outcome": "fail", "tests": len(tests), "summary": summary[-160:]}
        return {"outcome": "error", "tests": len(tests), "summary": summary[-160:]}


def verify_metrics(records: list[dict]) -> dict:
    """Over the cases that ship tests: defect cases whose shipped test fails
    (a catch), clean cases whose shipped test fails (a false positive). Cases
    without tests are not in the denominator — reported, never folded into 0."""
    defect = [r for r in records if r.get("flag") != "error" and r.get("verify") is not None]
    with_tests = [r for r in defect if r["verify"].get("outcome") in ("fail", "pass")]
    caught = sum(1 for r in with_tests if r["verify"]["outcome"] == "fail")
    return {"cases_with_tests": len(with_tests), "cases_without_tests": sum(1 for r in records if r.get("verify") is None),
            "caught": caught, "errors": sum(1 for r in defect if r["verify"].get("outcome") in ("error", "no-tests-ran"))}
