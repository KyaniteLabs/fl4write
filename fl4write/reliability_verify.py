"""The one deterministic oracle that is decisive on logic defects: the tests a
change ships, executed — only for sources the OPERATOR declared trusted, and
never trusted by their path strings.

Trust decision (audit chunk 2): the decision is about where the case's content
CAME FROM, not about its keys. ``run_shipped_tests`` receives the case's
``provenance`` directory (the loader sets it; the synthetic corpora resolve to
the package directory) and executes only when that directory lies under the
operator's ``trusted_test_root``. The files are then written under a scratch
directory only through relative, ``..``-free paths, opened with O_NOFOLLOW, and
re-checked after resolution — an absolute key, a planted symlink, or a
``deep/../../x`` key is refused, nothing is written outside the scratch.

Evidence (audit chunk 2): the outcome comes from the junit XML pytest writes
INSIDE the scratch, never from the exit code — ``os._exit(0)`` or a crashing
conftest cannot forge a pass. A failure whose text is a sandbox limit (file
size, memory) is an ``error``, not a catch. The process runs in its own session
and the whole group is killed on timeout, so grandchildren do not outlive it.
Plugin autoload is off; the operator environment never reaches the test.
Real PRs go through the product's verify gate (engine_steps), a different
policy: non-fork PRs, an env allowlist, a disposable HOME, junit evidence, a
group kill, and opt-in Docker isolation (FL4WRITE_TEST_IMAGE) — the harness's
scratch directory is NOT operating-system isolation."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

TIMEOUT_S = 120
_SANDBOX_MARKERS = ("File too large", "Errno 36", "Cannot allocate memory", "Errno 12",
                    "Resource temporarily unavailable", "Errno 11", "BlockingIOError")
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)


def shipped_test_paths(files: dict[str, str]) -> list[str]:
    return sorted(p for p in files if Path(p).name.startswith("test_") or p.endswith("_test.py"))


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def _scratch_target(root: Path, rel: str) -> Path | None:
    """Where a case file may be written inside the scratch directory: a
    relative path without ``..`` whose resolved location stays inside."""
    parts = Path(rel).parts
    if not rel or rel.startswith("~") or Path(rel).is_absolute() or ".." in parts or not parts:
        return None
    target = root.joinpath(*parts)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not _inside(target, root):
            return None
    except OSError:
        return None
    return target


def _write_case_file(target: Path, code: str) -> bool:
    try:
        fd = os.open(target, _WRITE_FLAGS, 0o644)  # O_NOFOLLOW: a planted symlink is refused
    except OSError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(code)
    return True


def _limits(timeout: int) -> None:
    import resource  # noqa: PLC0415

    resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))


def _from_junit(junit: Path, returncode: int, tail: str) -> dict:
    """The outcome from the evidence file, never from the exit code."""
    from .junit_parse import JUnitParseError, read_safe_xml_root  # noqa: PLC0415  (DOCTYPE/ENTITY rejected)

    try:
        suite, _raw = read_safe_xml_root(junit)
        cases = suite.iter("testcase")
        tests = failures = errors = 0
        sandbox_hit = False
        for tc in cases:
            tests += 1
            for kind in ("failure", "error"):
                for node in tc.findall(kind):
                    text = (node.get("message") or "") + (node.text or "")
                    if any(marker in text for marker in _SANDBOX_MARKERS):
                        sandbox_hit = True
                    if kind == "failure":
                        failures += 1
                    else:
                        errors += 1
    except (JUnitParseError, OSError, ValueError, SyntaxError):
        return {"outcome": "error", "reason": f"no usable junit evidence (exit {returncode})", "summary": tail[-160:]}
    if tests == 0:
        return {"outcome": "no-tests-ran", "summary": tail[-160:]}
    if sandbox_hit:
        return {"outcome": "error", "reason": "a sandbox limit (file size / memory) produced the failure, not the code", "summary": tail[-160:]}
    if failures or errors:
        return {"outcome": "fail", "summary": tail[-160:], "failed": failures + errors}
    if returncode != 0:
        return {"outcome": "error", "reason": f"tests passed but pytest exited {returncode}", "summary": tail[-160:]}
    return {"outcome": "pass"}


def run_shipped_tests(files: dict[str, str], timeout: int = TIMEOUT_S, *, trusted_root: Path | None = None,
                      provenance: Path | None = None) -> dict | None:
    """None when the case ships no test. ``skipped`` when the source is not
    under a trusted root, or when a file cannot be placed safely — unknown,
    never folded into a pass. Otherwise ``{"outcome": "fail" | "pass" |
    "error" | "no-tests-ran", "tests": n}`` read from junit evidence."""
    tests = shipped_test_paths(files)
    if not tests:
        return None
    if trusted_root is None:
        return {"outcome": "skipped", "tests": len(tests), "reason": "no trusted root declared for test execution"}
    if provenance is None or not _inside(provenance, Path(trusted_root)):
        return {"outcome": "skipped", "tests": len(tests),
                "reason": f"case content does not come from under the trusted root ({provenance})"}
    with tempfile.TemporaryDirectory(prefix="fl4write-verify-") as d:
        root = Path(d)
        targets: dict[str, Path] = {}
        for rel in files:
            target = _scratch_target(root, rel)
            if target is None:
                return {"outcome": "skipped", "tests": len(tests),
                        "reason": "a file path is not placeable inside the scratch directory (absolute, '..', or escaping)"}
            targets[rel] = target
        if not all(_write_case_file(targets[rel], code) for rel, code in files.items()):
            return {"outcome": "error", "tests": len(tests), "reason": "a case file could not be written in the scratch directory"}
        test_targets = [str(targets[t]) for t in tests]
        import_dirs = sorted({str(Path(t).parent) for t in test_targets} | {str(root)})
        junit = root / "junit.xml"
        cmd = [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", "--no-header", "-W", "ignore",
               f"--rootdir={root}", f"--confcutdir={root}", f"--basetemp={root / '.btmp'}", f"--junitxml={junit}",
               "-o", "addopts=", "-o", f"pythonpath={os.pathsep.join(import_dirs)}", *test_targets]
        env = {"PATH": "/usr/bin:/bin", "HOME": d, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
               "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
        proc = subprocess.Popen(cmd, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                start_new_session=True, preexec_fn=lambda: _limits(timeout))  # noqa: PLW1509 — the group is killed below
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # the whole session: grandchildren too
            except ProcessLookupError:
                pass
            proc.wait(timeout=30)
            for stream in (proc.stdout, proc.stderr):  # closed here, not at GC: no unraisable warning
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            return {"outcome": "error", "tests": len(tests), "reason": f"timeout after {timeout}s"}
        tail = ((out + err).strip().splitlines() or [""])[-1]
        return {"tests": len(tests), **_from_junit(junit, proc.returncode, tail)}


def verify_metrics(records: list[dict]) -> dict:
    """Over the cases that ship tests and were executed: defect cases whose
    shipped test fails (a catch), clean cases whose shipped test fails (a
    false positive). Cases without tests, not executed for trust reasons, in
    error, and error records are each reported separately — never folded into
    a denominator."""
    live = [r for r in records if r.get("flag") != "error"]
    defect = [r for r in live if r.get("verify") is not None]
    with_tests = [r for r in defect if r["verify"].get("outcome") in ("fail", "pass")]
    caught = sum(1 for r in with_tests if r["verify"]["outcome"] == "fail")
    return {"cases_with_tests": len(with_tests),
            "cases_without_tests": sum(1 for r in live if r.get("verify") is None),
            "skipped_untrusted": sum(1 for r in defect if r["verify"].get("outcome") == "skipped"),
            "caught": caught, "errors": sum(1 for r in defect if r["verify"].get("outcome") in ("error", "no-tests-ran")),
            "error_records": len(records) - len(live)}
