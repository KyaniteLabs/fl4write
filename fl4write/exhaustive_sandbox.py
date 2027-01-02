"""Docker test isolation with no host output mount or forge credentials."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite


class SandboxUnavailable(RuntimeError):
    pass


class SandboxCleanupPending(SandboxUnavailable):
    """P2c: the run produced its report, but container cleanup is unresolved.

    Carries the run's own result so a cleanup failure cannot reclassify the
    verdict — the caller keeps the report's outcome and only carries this
    reason alongside it."""

    def __init__(self, reason: str, result):
        super().__init__(reason)
        self.result = result


WORKER = "/opt/fl4write-test-worker.py"
MAX_REPORT = 16 * 1024 * 1024


def container_command(command: list[str], tree: Path, image: str, name: str, timeout: int,
                      *, model_proxy=None) -> list[str]:
    if type(timeout) is not int or timeout <= 0:
        raise SandboxUnavailable("test timeout must be a positive integer")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image or ""):
        raise SandboxUnavailable("test image must be an immutable local image SHA-256")
    if tree.is_symlink():
        # Cycle-6: a symlinked tree bind-mounts its TARGET (verified live:
        # symlink to / mounts host root readonly). The in-repo caller
        # always builds via fresh mkdir, but direct callers must not inherit
        # the hole — same is_symlink discipline as the evidence path.
        raise SandboxUnavailable("test tree must not be a symlink")
    if not tree.is_dir() or "," in str(tree.resolve()):
        raise SandboxUnavailable("test tree is unavailable or has an unsupported mount path")
    if not command or any(not isinstance(arg, str) or "\x00" in arg for arg in command):
        raise SandboxUnavailable("test command must be fixed argv")
    if sum(arg.count("{junit}") for arg in command) != 1:
        # Cycle-6: parity with _test — embedded tokens (e.g.
        # --junit-xml={junit}.xml) substitute; missing/doubled stay fatal.
        raise SandboxUnavailable("isolated test command requires {junit} exactly once")
    argv = [arg.replace("{junit}", "/evidence/report.xml") if "{junit}" in arg else arg
            for arg in command]
    uid = os.getuid() or 65534
    gid = os.getgid() if os.getuid() else 65534
    proxy_args = []
    worker_args = []
    if model_proxy is not None:
        socket_path = model_proxy.socket_path
        if socket_path is None or not socket_path.is_socket() or "," in str(socket_path.parent):
            raise SandboxUnavailable("model test proxy is unavailable")
        proxy_args = ["--mount", f"type=bind,src={socket_path.parent},dst=/model-proxy,readonly"]
        # The archived default may use a different provider from --config.
        # Only route settings cross the test boundary; the key stays on the host.
        route = model_proxy.route.model_dump()
        route["key_env"] = ""
        worker_args = ["live-model", json.dumps(route)]
    return [
        "docker", "run", "--detach", "--init", "--name", name, "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "KILL",
        "--security-opt", "no-new-privileges", "--pids-limit", "256",
        "--memory", "2g", "--memory-swap", "2g", "--cpus", "2",
        "--ulimit", "nofile=1024:1024",
        "--tmpfs", "/tmp:rw,exec,nosuid,size=268435456,mode=1777",
        "--tmpfs", "/evidence:rw,nosuid,noexec,size=16777216,mode=1777",
        "--tmpfs", "/control:rw,nosuid,noexec,size=33554432,mode=0700",
        "--mount", f"type=bind,src={tree.resolve()},dst=/work,readonly",
        *proxy_args,
        "--workdir", "/work", "--user", "0:0", "--entrypoint", "/usr/local/bin/python3",
        image, "-I", WORKER, "run", str(uid), str(gid), str(timeout), json.dumps(argv),
        *worker_args,
    ]


def _docker(argv, timeout, *, binary=False):
    try:
        return subprocess.run(argv, timeout=timeout, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=not binary)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxUnavailable("container runtime unavailable or timed out") from exc


# P2b: the recovery record names a container this process generated. Consuming
# it must be possible on the next run — a record nothing ever reads wedges
# every later attempt at the same evidence path.
_RECOVERY_CONTAINER_RE = re.compile(r"fl4write-test-[0-9a-f]{32}")


def _container_exists(name: str) -> bool:
    return _docker(["docker", "inspect", "--type", "container", name], 30).returncode == 0


def _consume_prior_recovery(recovery: Path) -> None:
    """Resolve a retained cleanup record before a new record is created.

    The recorded container is removed (or confirmed already gone), then the
    record is released. Anything unresolvable keeps the record and fails the
    run rather than silently abandoning an owned container."""
    if not recovery.exists():
        return
    try:
        saved = json.loads(recovery.read_bytes())
    except (OSError, ValueError) as exc:
        raise SandboxUnavailable("container recovery record is unreadable or malformed") from exc
    name = saved.get("container") if isinstance(saved, dict) else None
    if not isinstance(name, str) or not _RECOVERY_CONTAINER_RE.fullmatch(name):
        raise SandboxUnavailable("container recovery record names no removable container")
    if saved.get("state") != "cleanup_required":
        raise SandboxUnavailable("container recovery record is not in a cleanup state")
    if _container_exists(name):
        removed = _docker(["docker", "rm", "--force", name], 30)
        if removed.returncode:
            raise SandboxUnavailable("container cleanup remains unresolved; recovery record retained")
    recovery.unlink()


def validate_runtime(image: str | None, *, require_model_proxy=False):
    # None (no --test-image selected) fails closed exactly like any
    # non-digest image reference, before docker is ever invoked.
    if image is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise SandboxUnavailable("test image must be an immutable local image SHA-256")
    format_string = '{{.Id}} {{index .Config.Labels "org.fl4write.test-runtime"}}'
    expected = image + " 1"
    if require_model_proxy:
        format_string += ' {{index .Config.Labels "org.fl4write.model-proxy"}}'
        expected += " 2"
    inspected = _docker(["docker", "image", "inspect", "--format", format_string, image], 30)
    if inspected.returncode or inspected.stdout.strip() != expected:
        raise SandboxUnavailable("selected image is not the installed FL4WRITE test runtime")


def _read_isolated_report(name: str, result: dict) -> bytes:
    embedded = result.get("report_b64")
    if isinstance(embedded, str) and embedded:
        import base64 as _b64
        try:
            report_bytes = _b64.b64decode(embedded, validate=True)
        except (ValueError, TypeError) as exc:
            raise SandboxUnavailable("isolated supervisor report is not valid base64") from exc
        if not report_bytes or len(report_bytes) > MAX_REPORT:
            raise SandboxUnavailable("isolated test report is missing or invalid")
        return report_bytes
    report = _docker(["docker", "exec", name, "python3", "-I", WORKER, "report"], 20, binary=True)
    if report.returncode or not report.stdout or len(report.stdout) > MAX_REPORT:
        raise SandboxUnavailable("isolated test report is missing or invalid")
    return report.stdout


def _write_evidence_atomic(evidence: Path, report_bytes: bytes) -> None:
    evidence.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=evidence.parent, delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(report_bytes)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        temporary.replace(evidence)
    finally:
        temporary.unlink(missing_ok=True)


def run_isolated(command: list[str], tree: Path, evidence: Path, timeout: int, image: str, *,
                 model_proxy=None, recovery_path: Path | None = None):
    name = "fl4write-test-" + uuid.uuid4().hex
    argv = container_command(command, tree, image, name, timeout, model_proxy=model_proxy)
    validate_runtime(image, require_model_proxy=model_proxy is not None)
    evidence.parent.mkdir(parents=True, exist_ok=True)
    if evidence.is_symlink():
        raise SandboxUnavailable("evidence path must not be a symlink")
    recovery = recovery_path if recovery_path is not None else evidence.with_name(evidence.name + ".container.json")
    recovery.parent.mkdir(parents=True, exist_ok=True)
    if recovery.is_symlink():
        raise SandboxUnavailable("container recovery record must not be a symlink")
    _consume_prior_recovery(recovery)
    try:
        with recovery.open("x", encoding="utf-8") as stream:
            json.dump({"container": name, "image": image, "state": "cleanup_required"}, stream)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise SandboxUnavailable("container recovery record unavailable or prior cleanup unresolved") from exc
    completed = None
    try:
        started = _docker(argv, 30)
        if started.returncode:
            raise SandboxUnavailable("isolated test container could not start")
        finished = _docker(["docker", "exec", name, "python3", "-I", WORKER,
                            "wait", str(timeout + 10)], timeout + 20)
        if finished.returncode:
            raise SandboxUnavailable("isolated test supervisor did not complete")
        try:
            result = json.loads(finished.stdout)
        except (ValueError, TypeError) as exc:
            raise SandboxUnavailable("isolated supervisor returned invalid evidence") from exc
        if not isinstance(result, dict) or result.get("kind") != "completed" or type(result.get("returncode")) is not int:
            raise SandboxUnavailable("isolated test process was unavailable or timed out")
        report_bytes = _read_isolated_report(name, result)
        _write_evidence_atomic(evidence, report_bytes)
        completed = subprocess.CompletedProcess(command, result["returncode"], "", "")
    finally:
        original = sys.exception()
        try:
            removed = _docker(["docker", "rm", "--force", name], 30)  # fl4write: allow-MP1: _docker rm OSError is caught by enclosing except (SandboxUnavailable, OSError), which preserves any in-flight guard
            if removed.returncode:
                raise SandboxUnavailable("container cleanup remains unresolved")  # fl4write: allow-MP1: caught by the except below, which re-raises an in-flight guard as itself
            recovery.unlink()  # fl4write: allow-MP1: OSError caught by enclosing except (SandboxUnavailable, OSError), which preserves any in-flight guard
        except (SandboxUnavailable, OSError) as exc:
            if isinstance(original, (OutOfBoundsWrite, TelemetryCustodyError)):  # fl4write: allow-MP1: guard check before formatting; re-raises in-flight guard with exact identity
                raise original from exc  # fl4write: allow-MP1: re-raises the in-flight guard itself (identity kept); the recovery record is retained
            reason = "container cleanup remains unresolved; recovery record retained"
            if original is not None:
                reason = str(original) + "; " + reason  # fl4write: allow-MP1: reached only when original is not a guard (checked above)
            if completed is None:
                raise SandboxUnavailable(reason) from (original or exc)  # fl4write: allow-MP1: reached only when original is not a guard (checked above)
            raise SandboxCleanupPending(reason, completed) from exc  # fl4write: allow-MP1: reached only when original is not a guard (checked above)
    return completed
