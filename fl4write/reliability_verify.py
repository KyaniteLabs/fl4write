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

Evidence: the outcome comes from the junit XML pytest writes inside the
scratch, cross-checked against the exit status — ``os._exit(0)``, a crashing
conftest, a deleted or symlinked file, and a junit that disagrees with the
exit status (failures reported on a zero exit) are all ``error``, never a
pass and never a catch. A failure whose text is a sandbox limit (file size,
memory) is ``error``. The process runs in its own session and the group is
killed on timeout. Plugin autoload is off; the operator environment never
reaches the test.

Operating-system isolation: the test process runs under the seatbelt
(sandbox-exec) on darwin or bubblewrap on Linux, denying network and every
write outside the scratch directory; a preflight probe must show both
denials before any case runs, else ``skipped: sandbox ineffective``. Without
a sandbox the lane is skipped unless ``allow_unsandboxed_tests`` is set
(recorded as ``sandbox: none``).

HONEST BOUNDARY (final audit, adopted from the product gate's F1-01): the
junit file lives in the scratch, which the case's own code can write — a
determined adversary INSIDE the executed code can still forge a failure by
aligning the exit status with a rewritten junit (a thread joined at
shutdown, a ``pytest_unconfigure`` hook, a fake junit plugin). A grandchild
that calls ``setsid`` escapes the group kill; it stays sandbox-confined and
CPU-limited, but outlives the timeout. Closing both needs privilege
separation (the sandbox tranche), not argv secrets. The lane's trust is
therefore in the case's PROVENANCE — operator-trusted corpora — never in the
secrecy of the evidence channel. Hostile or unproven content belongs to the
product's verify gate (engine_steps), a different policy with opt-in Docker
isolation (FL4WRITE_TEST_IMAGE)."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

TIMEOUT_S = 120
_SANDBOX_MARKER_RE = re.compile(
    r"File too large|Cannot allocate memory|Resource temporarily unavailable|BlockingIOError"
    r"|\bErrno (?:11|12|36)\b"
)
_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
_SEATBELT = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath "{scratch}") (subpath "{scratch_resolved}")
                  (literal "/dev/null") (regex #"^/dev/tty") (regex #"^/dev/ptmx"))
"""
_PREFLIGHT = """import os, socket, sys
out = []
try:
    open(sys.argv[2], "w").write("x"); out.append("write-outside")
except OSError as exc:
    out.append("write-outside-blocked:" + type(exc).__name__)
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close(); out.append("network")
except OSError as exc:
    out.append("network-blocked:" + type(exc).__name__)
try:
    open(os.path.join(sys.argv[1], "inside.txt"), "w").write("x"); out.append("write-inside")
except OSError as exc:
    out.append("write-inside-blocked:" + type(exc).__name__)
print(" ".join(out))
"""


def _escape_seatbelt_path(raw: str) -> str | None:
    if any(ch in raw for ch in ("\n", "\r", "\x00")):
        return None
    return raw.replace("\\", "\\\\").replace('"', '\\"')


def _sandbox_wrapper(scratch: Path, probe_path: Path) -> list[str] | None:
    """The prefix that puts a command under the OS sandbox, or None when the
    host has none: seatbelt on darwin, bubblewrap on Linux."""
    resolved = str(scratch.resolve())
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        esc_scratch = _escape_seatbelt_path(str(scratch))
        esc_resolved = _escape_seatbelt_path(resolved)
        if esc_scratch is None or esc_resolved is None:
            return None
        profile = scratch / "sandbox.sb"
        profile.write_text(_SEATBELT.format(scratch=esc_scratch, scratch_resolved=esc_resolved), encoding="utf-8")
        return ["/usr/bin/sandbox-exec", "-f", str(profile)]
    bwrap = shutil.which("bwrap")
    if bwrap:
        return [bwrap, "--unshare-net", "--new-session", "--ro-bind", "/", "/", "--tmpfs", "/tmp",
                "--bind", str(scratch), str(scratch), "--dev", "/dev", "--proc", "/proc", "--chdir", str(scratch)]
    return None


def _preflight(wrapper: list[str] | None, scratch: Path, home: str, timeout: int) -> str | None:
    """None when the sandbox is effective; else the reason it is not."""
    if wrapper is None:
        return "no OS sandbox available on this host"
    probe = scratch / "preflight.py"
    probe.write_text(_PREFLIGHT, encoding="utf-8")
    outside = scratch.parent / f"fl4write-preflight-outside-{scratch.name}.txt"  # same user temp tree, OUTSIDE the scratch
    cmd = [*wrapper, sys.executable, "-I", str(probe), str(scratch), str(outside)]
    try:
        res = subprocess.run(cmd, cwd=scratch, env={"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": str(scratch)},
                             capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return f"preflight failed: {type(exc).__name__}"
    report = res.stdout.strip()
    if "write-outside-blocked" in report and "network-blocked" in report and "write-inside" in report \
            and "write-inside-blocked" not in report and not outside.exists():
        return None
    return f"sandbox ineffective: {report[-120:] or 'no report'}"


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
        if not _inside(target, root):
            return None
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
                    if _SANDBOX_MARKER_RE.search(text):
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
    if (failures or errors) and returncode == 0:
        return {"outcome": "error", "reason": "junit reports failures but pytest exited 0: the evidence disagrees",
                "summary": tail[-160:]}
    if failures or errors:
        return {"outcome": "fail", "summary": tail[-160:], "failed": failures + errors}
    if returncode != 0:
        return {"outcome": "error", "reason": f"tests passed but pytest exited {returncode}", "summary": tail[-160:]}
    return {"outcome": "pass"}


def run_shipped_tests(files: dict[str, str], timeout: int = TIMEOUT_S, *, trusted_root: Path | None = None,
                      provenance: Path | None = None, allow_unsandboxed: bool = False) -> dict | None:
    """None when the case ships no test. ``skipped`` when the source is not
    under a trusted root, when a file cannot be placed safely, or when no
    effective OS sandbox exists and the operator has not allowed unsandboxed
    execution — unknown, never folded into a pass. Otherwise ``{"outcome":
    "fail" | "pass" | "error" | "no-tests-ran", "tests": n, "sandbox": ...}``
    read from junit evidence."""
    tests = shipped_test_paths(files)
    if not tests:
        return None
    if trusted_root is None:
        return {"outcome": "skipped", "tests": len(tests), "reason": "no trusted root declared for test execution"}
    resolved_root = Path(trusted_root).resolve()
    if resolved_root == Path(resolved_root.anchor):  # "/" (or a drive root): not a trust decision
        return {"outcome": "skipped", "tests": len(tests), "reason": "the trusted root is the entire filesystem: refused"}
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
        wrapper = _sandbox_wrapper(root, root / "preflight.py")
        reason = _preflight(wrapper, root, d, timeout)
        if reason is not None:
            if not allow_unsandboxed:
                return {"outcome": "skipped", "tests": len(tests), "reason": f"test execution needs an effective OS sandbox: {reason}"}
            wrapper = None
            sandbox_note = "none (operator override)"
        else:
            sandbox_note = "seatbelt" if sys.platform == "darwin" else "bubblewrap"
        test_targets = [str(targets[t]) for t in tests]
        import_dirs = sorted({str(Path(t).parent) for t in test_targets} | {str(root)})
        junit = root / "junit.xml"
        cmd = [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", "--no-header", "-W", "ignore",
               f"--rootdir={root}", f"--confcutdir={root}", f"--basetemp={root / '.btmp'}", f"--junitxml={junit}",
               "-o", "addopts=", "-o", f"pythonpath={os.pathsep.join(import_dirs)}", *test_targets]
        env = {"PATH": "/usr/bin:/bin", "HOME": d, "TMPDIR": str(root), "PYTHONDONTWRITEBYTECODE": "1",
               "PYTHONNOUSERSITE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
        if wrapper:
            cmd = [*wrapper, *cmd]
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
            return {"outcome": "error", "tests": len(tests), "sandbox": sandbox_note, "reason": f"timeout after {timeout}s"}
        tail = ((out + err).strip().splitlines() or [""])[-1]
        return {"tests": len(tests), "sandbox": sandbox_note, **_from_junit(junit, proc.returncode, tail)}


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
