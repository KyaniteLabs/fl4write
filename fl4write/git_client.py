"""Shared git/subprocess primitives (leaf module — imports only writeguard).

Hosts the pieces executor.py and exhaustive_fix.py used to duplicate:

- ``hardened_git_env``  — git env blind to global/system config and prompts.
- ``guard_git_push``    — outbound write guard before any real ``git push``.
- ``run_subprocess``    — fixed-argv runner with process-group SIGKILL and
  bounded pipe cleanup.

Callers keep their own ``_run`` / ``_git`` wrappers, so monkeypatching
``executor._run`` or ``exhaustive_fix._git`` is unaffected.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Mapping

from . import writeguard

# Options allowed before the git subcommand (value-taking and boolean).
_FORWARD_VALUE_OPTS = ("-C", "--git-dir", "--work-tree")
_ALLOWED_FLAG_OPTS = ("-q", "--quiet", "--no-pager", "--bare")
_FORBIDDEN_CFG_KEYS = ("insteadof", "pushinsteadof", "pushurl", "hookspath")
_STRIPPED_ENV_KEYS = (
    "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
)
_MAX_OUTPUT_BYTES = 16 * 1024 * 1024


def hardened_git_env(extra: Mapping[str, str] | None = None, *,
                     base: Mapping[str, str] | None = None,
                     home: str | None = None) -> dict[str, str]:
    """Env for PRIVILEGED git: global/system config, hooks, proxies, and
    prompts disabled."""
    if base is None:
        out: dict[str, str] = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
    else:
        out = dict(base)
    for k in _STRIPPED_ENV_KEYS:
        out.pop(k, None)
    out.update({
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "HOME": out.get("HOME") or home or tempfile.gettempdir(),
    })
    if extra:
        out.update(extra)
    return out


def _is_forbidden_cfg(entry: str) -> bool:
    key, sep, val = entry.partition("=")
    key = key.strip().lower()
    val = val.strip() if sep else ""
    if key.startswith("url.") and (key.endswith(".insteadof") or key.endswith(".pushinsteadof")):
        return True
    if key.startswith("remote.") and key.endswith(".pushurl"):
        return True
    if key == "core.hookspath":
        return val != os.devnull
    return False


def _extract_repo_from_url(remote_url: str) -> str:
    parsed = urllib.parse.urlsplit(remote_url)
    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [p for p in path.split("/") if p]
    return f"{parts[0]}/{parts[1]}" if len(parts) == 2 else ""


def _parse_push_remote(args: list[str]) -> str:
    """Extract target remote (honoring --repo=<url> and --repo <url>)."""
    i = 0
    positional: list[str] = []
    while i < len(args):
        tok = args[i]
        if tok == "--":
            positional.extend(args[i + 1:])
            break
        if tok.startswith("--repo="):
            return tok.split("=", 1)[1]
        if tok == "--repo" and i + 1 < len(args):
            return args[i + 1]
        if tok.startswith("-"):
            i += 1
            continue
        positional.append(tok)
        i += 1
    return positional[0] if positional else "origin"


def push_remote_target(cmd: list[str], cwd: Path | None,
                       env: Mapping[str, str] | None) -> tuple[str, str] | None:
    """(remote_url, owner/repo) when ``cmd`` is a ``git push``, else None.

    Unknown global flags or forbidden ``-c`` URL/push rewrites fail closed
    when ``push`` appears anywhere in ``cmd``.
    """
    if not cmd or Path(cmd[0]).name != "git":
        return None
    forward: list[str] = []
    i = 1
    while i < len(cmd):
        tok = cmd[i]
        if tok == "-c":
            if i + 1 >= len(cmd):
                return ("", "") if "push" in cmd[1:] else None
            if _is_forbidden_cfg(cmd[i + 1]) and "push" in cmd[1:]:
                return ("", "")
            i += 2
            continue
        if tok in _FORWARD_VALUE_OPTS:
            if i + 1 >= len(cmd):
                return ("", "") if "push" in cmd[1:] else None
            forward.extend([tok, cmd[i + 1]])
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in _FORWARD_VALUE_OPTS):
            forward.append(tok)
            i += 1
            continue
        if tok in _ALLOWED_FLAG_OPTS:
            i += 1
            continue
        if tok.startswith("-"):
            return ("", "") if "push" in cmd[1:] else None
        break
    if i >= len(cmd) or cmd[i] != "push":
        return None
    remote = _parse_push_remote(cmd[i + 1:])
    if "://" in remote or remote.startswith("git@"):
        remote_url = remote
    else:
        probe = subprocess.run(
            ["git", *forward, "-c", f"core.hooksPath={os.devnull}", "remote", "get-url", "--push", remote],
            cwd=str(cwd) if cwd else None, env=dict(env) if env is not None else None,
            capture_output=True, text=True, timeout=15,
        )
        remote_url = probe.stdout.strip() if probe.returncode == 0 else remote
    return remote_url, _extract_repo_from_url(remote_url)


def guard_git_push(cmd: list[str], cwd: Path | None, env: Mapping[str, str] | None,
                   caller: str = "git_client") -> None:
    """Enforce the outbound writeguard before any real ``git push`` launches.

    Non-push commands return silently; an out-of-bounds target raises
    ``writeguard.OutOfBoundsWrite`` before a subprocess (or credential) exists.
    """
    target = push_remote_target(cmd, cwd, env)
    if target is None:
        return
    writeguard.check_git_push(target[0], target[1], caller=caller)


def kill_group(pgid: int | None) -> None:
    """Best-effort SIGKILL of a whole process group (straggler daemons).

    The pgid must be captured BEFORE communicate(): looking it up after the
    leader is reaped misses the surviving group.
    """
    if pgid is None:
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _close_pipes(proc: subprocess.Popen) -> None:
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass


def run_subprocess(cmd: list[str], cwd: Path | None = None, timeout: int = 120,
                   env: Mapping[str, str] | None = None, new_session: bool = False,
                   *, text: bool = True) -> subprocess.CompletedProcess[Any]:
    """Run a fixed-argv subprocess (no shell) with timeout and optional env.

    ``new_session=True`` makes the child a process-group leader and SIGKILLs
    the whole group on return — a backgrounded daemon can no longer outlive
    the call and rewrite evidence. Timeout keeps the ``TimeoutExpired``
    contract; every post-kill wait is itself bounded so a pipe-holding
    survivor can never wedge the caller. ``text=False`` returns bytes.
    """
    if not new_session:
        return subprocess.run(  # fixed argv, no shell
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=text,
            timeout=timeout,
            env=dict(env) if env is not None else None,
        )
    proc = subprocess.Popen(
        cmd, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=text, env=dict(env) if env is not None else None,
        start_new_session=True)
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError, OSError):
        pgid = None
    empty: Any = "" if text else b""
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(pgid)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                _close_pipes(proc)
                out, err = empty, empty
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err) from None
    except BaseException:  # fl4write: allow-MP1: kills child process group (OSError suppressed) then bare re-raise preserves guard identity
        # SIGTERM/SystemExit/KeyboardInterrupt must still tear down the group.
        with contextlib.suppress(OSError):
            kill_group(pgid)
        try:
            proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            _close_pipes(proc)
        raise
    kill_group(pgid)
    if len(out) > _MAX_OUTPUT_BYTES:
        out = out[:_MAX_OUTPUT_BYTES]
    if len(err) > _MAX_OUTPUT_BYTES:
        err = err[:_MAX_OUTPUT_BYTES]
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
