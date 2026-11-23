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

import os
import signal
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Mapping

from . import writeguard

# Options that consume the NEXT token, before the git subcommand.
_VALUE_OPTS = ("-c", "-C", "--git-dir", "--work-tree")


def hardened_git_env(extra: Mapping[str, str] | None = None, *,
                     base: Mapping[str, str] | None = None,
                     home: str | None = None) -> dict[str, str]:
    """Env for PRIVILEGED git: global/system config and prompts disabled
    (GIT_CONFIG_GLOBAL/GIT_CONFIG_SYSTEM -> /dev/null, GIT_CONFIG_NOSYSTEM).

    ``base`` is the env to harden (default: minimal PATH/LANG from the
    process). ``extra`` is layered LAST (askpass helpers, identity vars).
    HOME comes from ``base`` when present, else ``home``, else the temp dir.
    """
    if base is None:
        out: dict[str, str] = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
    else:
        out = dict(base)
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


def push_remote_target(cmd: list[str], cwd: Path | None,
                       env: Mapping[str, str] | None) -> tuple[str, str] | None:
    """(remote_url, owner/repo) when ``cmd`` is a ``git push``, else None."""
    if not cmd or Path(cmd[0]).name != "git":
        return None
    i = 1
    while i < len(cmd):
        tok = cmd[i]
        if tok in _VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    if i >= len(cmd) or cmd[i] != "push":
        return None
    rest = [a for a in cmd[i + 1:] if not a.startswith("-")]
    remote = rest[0] if rest else "origin"
    if "://" in remote or remote.startswith("git@"):
        remote_url = remote
    else:
        probe = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "remote", "get-url", remote],
            cwd=str(cwd) if cwd else None, env=dict(env) if env is not None else None,
            capture_output=True, text=True, timeout=15,
        )
        remote_url = probe.stdout.strip() if probe.returncode == 0 else remote
    parsed = urllib.parse.urlsplit(remote_url)
    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [p for p in path.split("/") if p]
    repo = f"{parts[-2]}/{parts[-1]}" if len(parts) >= 2 else ""
    return remote_url, repo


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
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
    kill_group(pgid)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
