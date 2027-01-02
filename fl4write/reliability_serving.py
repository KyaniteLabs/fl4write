"""Serving-identity collection for the reliability receipt.

Gathers the live serving state (systemd unit, /proc runtime identity,
CHAMPION-ROUTE-HASH) locally or over SSH, fail-closed: any probe failure
returns ``{'unavailable': True, 'reason': ...}`` instead of raising. Also
owns the watchtower-effective/v1 canonical hashing helpers. Split out of
fl4write/reliability.py, which re-exports these names.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite


# ---------------------------------------------------------------------------
# watchtower-effective/v1 canonical hashing
# ---------------------------------------------------------------------------

def _canonical_json_bytes(value):
    """watchtower-effective/v1 canonical JSON bytes (sorted keys, compact, UTF-8)."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def _sha256_dict(value):
    """SHA-256 of canonical JSON of a value."""
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _sha256_file(path):
    """SHA-256 of a file (streamed, 1 MiB blocks)."""
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()



# ---------------------------------------------------------------------------
# serving state (local /proc + systemd, or remote over SSH)
# ---------------------------------------------------------------------------

_ROUTE_PATH = Path(
    os.environ.get("FL4WRITE_ROUTE_HASH_PATH", str(Path.home() / "exp" / "CHAMPION-ROUTE-HASH"))
)
_SERVING_UNIT = os.environ.get("FL4WRITE_SERVING_UNIT", "qwen27.service")


def _gather_local_serving_state():
    """Gather live serving state from the local machine.

    Reads systemd unit files, /proc, and the CHAMPION-ROUTE-HASH to
    produce the fields the watchtower detector requires.  Linux/systemd
    only.

    Fail-closed per the receipt contract: any probe failure returns
    ``{'unavailable': True, 'reason': ...}`` instead of raising — same
    stage reasons as the remote probe (route read / systemctl / /proc),
    and the same lenient weight resolution (unresolvable identities are
    skipped, matching gather_remote_serving_state).

    Returns dict with: runtime, manifest, manifest_sha256, endpoint,
    route_hash — or the unavailable dict.
    """
    import re
    import shlex
    import subprocess

    _CANON = 'watchtower-effective/v1'
    _UNIT = _SERVING_UNIT

    try:
        route_text = _ROUTE_PATH.read_text().strip()
        if not route_text:
            raise ValueError("empty route file")
        route_hash = route_text.split()[0]
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — local serving probe reports unavailable
        return {'unavailable': True,
                'reason': f'route read failed: {exc}',
                'collected_from': 'local'}
    fields = dict(re.findall(r'(\w+)=([^\s]+)', route_text))
    endpoint = fields.get('route', 'unknown')

    try:
        props_raw = subprocess.check_output(
            ['systemctl', 'show', _UNIT, '-p', 'FragmentPath',
             '-p', 'DropInPaths', '-p', 'MainPID'], text=True)
        props = dict(line.split('=', 1) for line in props_raw.splitlines() if '=' in line)
        pid = int(props['MainPID'])
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — systemctl probe reports unavailable
        return {'unavailable': True,
                'reason': f'systemctl failed: {exc}',
                'collected_from': 'local'}
    if pid <= 0:
        return {'unavailable': True,
                'reason': 'unit not running (MainPID=0)',
                'collected_from': 'local'}
    paths = [props.get('FragmentPath', '')] + shlex.split(props.get('DropInPaths', ''))
    files = []
    for p in paths:
        if not p:
            continue
        try:
            files.append((p, Path(p).read_text()))
        except OSError:
            continue

    proc = Path('/proc') / str(pid)
    try:
        live = (proc.joinpath('cmdline').read_bytes()
                .rstrip(b'\x00').decode(errors='replace').split('\x00'))
        if not live or not live[0]:
            raise ValueError("empty /proc cmdline")
        stat = proc.joinpath('stat').read_text().rsplit(')', 1)[1].split()
        boot_id = (Path('/proc/sys/kernel/random/boot_id')
                   .read_text().strip())
        live_env = dict(
            x.split('=', 1)
            for x in proc.joinpath('environ').read_bytes()
                   .decode(errors='replace').split('\x00') if '=' in x)
        exe_sha = _sha256_file(proc / 'exe')
        start_ticks = int(stat[19])
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — procfs probe reports unavailable
        return {'unavailable': True,
                'reason': f'/proc read failed: {exc}',
                'collected_from': 'local'}
    env_keys = ['HOME', 'HSA_ENABLE_SDMA', 'HSA_XNACK',
                'LD_LIBRARY_PATH']
    env = {k: live_env.get(k) for k in env_keys}

    runtime = {
        'boot_id': boot_id,
        'pid': pid,
        'start_ticks': start_ticks,
        'argv_sha256': _sha256_dict(live),
        'executable_sha256': exe_sha,
        'environment_sha256': _sha256_dict(env),
    }

    def _model_identity(path):
        p = Path(path)
        match = re.search(
            r'/models--([^/]+)/snapshots/([0-9a-f]{40})/([^/]+)$',
            str(p))
        if not match or not p.is_file() or p.stat().st_size <= 0:
            return None
        return {'repository': match[1], 'revision': match[2],
                'file': match[3], 'size': p.stat().st_size}

    weights = []
    for flag in ('-m', '--mmproj'):
        try:
            weight = _model_identity(live[live.index(flag) + 1])
        except (IndexError, OSError, ValueError):
            weight = None
        if weight:
            weights.append(weight)

    try:
        manifest = {
            'canonicalization': _CANON, 'unit': _UNIT,
            'files': [{'path': p, 'sha256': hashlib.sha256(
                text.encode()).hexdigest()} for p, text in files],
            'argv': live, 'environment': env, 'weights': weights,
            'binary': {'path': live[0],
                        'sha256': _sha256_file(live[0])},
        }
        manifest_sha256 = _sha256_dict(manifest)
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — manifest build reports unavailable
        return {'unavailable': True,
                'reason': f'manifest build failed: {exc}',
                'collected_from': 'local'}

    return {
        'runtime': runtime,
        'manifest': manifest,
        'manifest_sha256': manifest_sha256,
        'endpoint': endpoint,
        'route_hash': route_hash,
    }


def gather_remote_serving_state(host: str) -> dict:
    """Gather serving state from a remote host via SSH.

    Connects to *host* (must be reachable via ssh with no passphrase),
    executes the same /proc + systemctl probes that the local path uses,
    and returns an equivalent dict.  The remote host must be Linux/systemd.

    If the SSH connection fails or the remote probes fail, returns a
    dict with ``unavailable: True`` and ``reason`` — the receipt contract
    requires fail-closed on unavailable state.

    Returns dict with the same shape as _gather_local_serving_state(),
    or ``{'unavailable': True, 'reason': ..., 'host': host}``.
    """
    import subprocess

    _CANON = 'watchtower-effective/v1'
    _UNIT = _SERVING_UNIT
    _ROUTE = str(_ROUTE_PATH)

    # Remote probe script — runs on the serving host, outputs JSON.
    # Collects boot_id, PID, start_ticks, cmdline, exe SHA, env SHA,
    # route hash/endpoint, and unit file paths + content.
    _PROBE = r'''
import hashlib, json, os, re, shlex, subprocess, sys
from pathlib import Path

try:
    route_text = Path("''' + _ROUTE + r'''").read_text().strip()
except Exception as e:
    json.dump({"unavailable": True, "reason": f"route read failed: {e}"}, sys.stdout)
    sys.exit(0)

route_hash = route_text.split()[0]
fields = dict(re.findall(r'(\w+)=([^\s]+)', route_text))
endpoint = fields.get("route", "unknown")

try:
    props = subprocess.check_output(
        ["systemctl", "show", "''' + _UNIT + r'''", "-p", "FragmentPath",
         "-p", "DropInPaths", "-p", "MainPID"], text=True)
except Exception as e:
    json.dump({"unavailable": True, "reason": f"systemctl failed: {e}"}, sys.stdout)
    sys.exit(0)

props = dict(line.split("=", 1) for line in props.splitlines())
pid = int(props["MainPID"])
if pid == 0:
    json.dump({"unavailable": True, "reason": "unit not running (MainPID=0)"}, sys.stdout)
    sys.exit(0)

proc = Path("/proc") / str(pid)
try:
    cmdline = proc.joinpath("cmdline").read_bytes().rstrip(b"\x00").decode().split("\x00")
    stat = proc.joinpath("stat").read_text().rsplit(")", 1)[1].split()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    environ_raw = proc.joinpath("environ").read_bytes().decode().split("\x00")
except Exception as e:
    json.dump({"unavailable": True, "reason": f"/proc read failed: {e}"}, sys.stdout)
    sys.exit(0)

live_env = dict(x.split("=", 1) for x in environ_raw if "=" in x)
env_keys = ["HOME", "HSA_ENABLE_SDMA", "HSA_XNACK", "LD_LIBRARY_PATH"]
env = {k: live_env.get(k) for k in env_keys}

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha256_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()

runtime = {
    "boot_id": boot_id,
    "pid": pid,
    "start_ticks": int(stat[19]),
    "argv_sha256": sha256_json(cmdline),
    "executable_sha256": sha256_file(proc / "exe"),
    "environment_sha256": sha256_json(env),
}

# Unit file manifest
paths = [props["FragmentPath"]] + shlex.split(props.get("DropInPaths", ""))
files = []
for p in paths:
    try:
        files.append((p, Path(p).read_text()))
    except Exception:
        pass

# Model weights from cmdline
def model_identity(path):
    p = Path(path)
    match = re.search(r"/models--([^/]+)/snapshots/([0-9a-f]{40})/([^/]+)$", str(p))
    if not match or not p.is_file() or p.stat().st_size <= 0:
        return None
    return {"repository": match[1], "revision": match[2], "file": match[3], "size": p.stat().st_size}

weights = []
for flag in ("-m", "--mmproj"):
    try:
        idx = cmdline.index(flag)
        w = model_identity(cmdline[idx + 1])
        if w:
            weights.append(w)
    except (ValueError, IndexError):
        pass

manifest = {
    "canonicalization": "''' + _CANON + r'''",
    "unit": "''' + _UNIT + r'''",
    "files": [{"path": p, "sha256": sha256_bytes(text.encode())} for p, text in files],
    "argv": cmdline,
    "environment": env,
    "weights": weights,
    "binary": {"path": cmdline[0], "sha256": sha256_file(cmdline[0])},
}
manifest_sha256 = sha256_json(manifest)

json.dump({
    "runtime": runtime,
    "manifest": manifest,
    "manifest_sha256": manifest_sha256,
    "endpoint": endpoint,
    "route_hash": route_hash,
}, sys.stdout)
'''

    # LAW 22 (SSH quoting): the probe body travels over STDIN, never as
    # `python3 -c <body>`.  SSH joins remote argv into a shell command
    # line, so the body is re-parsed by the remote shell and any multi-word
    # body breaks at runtime (verified 2026-10-15, three probes: single-line
    # argv repro -> bash syntax error; multi-line body -> SyntaxError at
    # import; same body via stdin -> rc=0 with real state).  `python3 -`
    # reads the program from stdin — nothing to quote, nothing to re-parse.
    if not isinstance(host, str) or not host.strip() or host.startswith('-'):
        return {'unavailable': True,
                'reason': f'invalid ssh host: {host!r}',
                'host': str(host)}
    try:
        result = subprocess.run(
            ['ssh', '-o', 'ConnectTimeout=10', '-o', 'BatchMode=yes',
             '--', host, 'python3', '-'],
            input=_PROBE, capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {'unavailable': True,
                'reason': f'ssh connection failed: {exc}',
                'host': host}

    if result.returncode != 0:
        return {'unavailable': True,
                'reason': f'ssh probe exited {result.returncode}: {result.stderr[:200]}',
                'host': host}

    try:
        state = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return {'unavailable': True,
                'reason': f'unparseable probe output: {exc}',
                'host': host}

    if not isinstance(state, dict):
        return {'unavailable': True,
                'reason': f'probe returned non-object JSON ({type(state).__name__})',
                'host': host}

    if state.get('unavailable'):
        state['host'] = host
        return state

    state['collected_from'] = host
    return state


def gather_serving_state(host: str | None = None) -> dict:
    """Gather serving state from local or remote host.

    *host=None* (default): local /proc+systemd collection — requires
    Linux with the serving unit running locally.
    *host* given: SSH-based remote collection from that host.

    Returns dict with runtime, manifest, manifest_sha256, endpoint,
    route_hash — or ``{'unavailable': True, 'reason': ...}`` if
    collection failed (fail-closed per receipt contract).
    """
    if host is None:
        return _gather_local_serving_state()
    return gather_remote_serving_state(host)
