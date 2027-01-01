"""The one deterministic oracle that is decisive on logic defects: the tests a
change ships, executed — only for sources the OPERATOR declared trusted.

Trust boundary (audit D): a corpus or a PR's test files are code. They run
only when every file of the case lies under a trusted root the operator
declares (``trusted_test_root`` in the repository config, ``--
trusted-test-root`` on the CLI); otherwise the lane reports ``skipped`` —
unknown, never a pass. Inside the scratch directory the interpreter is
isolated (``-I``: no user site, no environment variables, no PYTHONPATH), pytest
loads no configuration or conftest from outside the scratch directory, and the
process has a wall-clock and CPU limit. Real PRs go through the product's
verify gate (engine_steps), which has its own policy and sandbox."""
from __future__ import annotations

import os
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

TIMEOUT_S = 120


def shipped_test_paths(files: dict[str, str]) -> list[str]:
    return sorted(p for p in files if Path(p).name.startswith("test_") or p.endswith("_test.py"))


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _limits(timeout: int) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))


def run_shipped_tests(files: dict[str, str], timeout: int = TIMEOUT_S, *, trusted_root: Path | None = None) -> dict | None:
    """None when the case ships no test. ``skipped`` when the source is not
    under a trusted root (unknown — never folded into a pass). Otherwise
    ``{"outcome": "fail" | "pass" | "error" | "no-tests-ran", "tests": n}``:
    a shipped test that fails on a defect case is a catch; on a clean case a
    false positive."""
    tests = shipped_test_paths(files)
    if not tests:
        return None
    if trusted_root is None:
        return {"outcome": "skipped", "tests": len(tests), "reason": "no trusted root declared for test execution"}
    root_path = Path(trusted_root)
    if not root_path.exists() or not all(_inside(root_path / rel, root_path) for rel in files):
        return {"outcome": "skipped", "tests": len(tests), "reason": "a file lies outside the trusted root"}
    with tempfile.TemporaryDirectory(prefix="fl4write-verify-") as d:
        root = Path(d)
        for rel, code in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(code)
        import_dirs = sorted({str((root / p).parent) for p in files} | {str(root)})
        # -I: isolated interpreter — no user site, no PYTHONPATH/env influence;
        # pytest gets the import directories explicitly and may read nothing
        # outside the scratch directory
        cmd = [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", "--no-header",
               "-W", "ignore", f"--rootdir={root}", f"--confcutdir={root}", f"--basetemp={root / '.btmp'}",
               "-o", "addopts=", "-o", f"pythonpath={os.pathsep.join(import_dirs)}", *tests]
        env = {"PATH": "/usr/bin:/bin", "HOME": d, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
        try:
            res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=timeout,
                                 preexec_fn=lambda: _limits(timeout))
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
    without tests, and cases not executed for trust reasons, are reported
    separately — never folded into a denominator."""
    defect = [r for r in records if r.get("flag") != "error" and r.get("verify") is not None]
    with_tests = [r for r in defect if r["verify"].get("outcome") in ("fail", "pass")]
    caught = sum(1 for r in with_tests if r["verify"]["outcome"] == "fail")
    return {"cases_with_tests": len(with_tests),
            "cases_without_tests": sum(1 for r in records if r.get("verify") is None),
            "skipped_untrusted": sum(1 for r in defect if r["verify"].get("outcome") == "skipped"),
            "caught": caught, "errors": sum(1 for r in defect if r["verify"].get("outcome") in ("error", "no-tests-ran"))}
