"""Plus-ultra telemetry — the append-only event stream future improvement
rounds read (CEO order 2026-09-02: "plus ultra the telemetry for future
runs"). One JSONL line per event; never raises, never blocks, never truncates
the truth. The calibration loop (fl4write #5) consumes this instead of
asking models to re-derive history.

Event kinds:
  model_call   — route, latency, tokens (prompt/completion), finish_reason,
                 parse_ok. The usage field was previously DISCARDED — the
                 single richest calibration signal we had and threw away.
  gatekeeper   — kept/dropped/demoted counts + demotion identities.
  review       — lane (pr/postmerge/retro/omni), findings by severity
                 BEFORE and AFTER gates, posted_severity final, route mix.
  fix_attempt  — status, reason head, latency, lane.
  verify_tests — cmd, files, head, outcome.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import math
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, SupportsIndex, SupportsInt

from . import scrub as _scrub

_STREAM: Path | None = None
_STREAM_ENV: str | None = None
_log = logging.getLogger("fl4write.telemetry")
_ROUTE_LOCK = threading.Lock()

# --- custody sink (card t_dd1d922a) -----------------------------------------
# The stream has TWO possible destinations, chosen by FL4WRITE_TELEMETRY:
#
#   journald:<IDENT>   append to the systemd journal over its AF_UNIX
#                      datagram socket (DEFAULT for the runner). The journal
#                      files are root:systemd-journal and the ingest socket
#                      rejects open(O_TRUNC) — the producing process (uid
#                      simon) can APPEND and READ but cannot truncate,
#                      rewrite, delete or rotate a record. Rotation/eviction
#                      is journald's (uid 0) alone. This is the custody sink.
#   /path/...jsonl     append to a file. Kept for tests, ad-hoc runs and
#                      historical replay. NOT a custody sink: the writer
#                      owns the file and can rewrite it, so guard-refusal
#                      records must never land here in the runner.
#
# Every record is scrubbed at this boundary BEFORE it is written, whichever
# sink is in use: `scrub.scrub()` (control/bidi/exfil/injection classes) plus
# `scrub.redact_credentials()` (credential material) on free-text values.
# Structured identity values (repo, commit sha, kind, model, ts) keep their
# exact bytes only when they match their strict shape — otherwise they are
# redacted like any other text (fail-closed: an unexpected shape is treated
# as potentially hostile).
DEFAULT_JOURNAL_SINK = "journald:fl4write-telemetry"
JOURNAL_SOCKET = "/run/systemd/journal/socket"
LEGACY_TELEMETRY = Path.home() / ".fl4write" / "telemetry.jsonl"

# Kinds that are compliance records, not metrics. A custody write failure for
# these MUST NOT be swallowed: the caller has to abort. Everything else keeps
# the historical best-effort contract (a lost metric line beats a lost cycle).
_CUSTODY_KINDS = frozenset({"guard_refusal", "merge_blocked",
                            "telemetry_custody_gap"})

_MAX_LINE = 32 * 1024
_SHA_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,64}$")
_PLAIN_RE = re.compile(r"^[A-Za-z0-9_.:@/+=-]{1,128}$")
_KEY_IDENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
_SHA_KEYS = frozenset({"head", "base", "sha", "commit", "merge_sha",
                        "head_sha", "base_sha"})
_PLAIN_KEYS = frozenset({"ts", "kind", "lane", "model", "route", "status",
                         "outcome", "verdict", "reason", "matched_paths"})
# The failure row's `cmd` is the loop's OWN argv template (a runner command,
# a test path, flags — spaces included) and the registry row is unreadable
# without it; the value is emitter-controlled, never tool output. Strict
# shape: printable command charset only — quotes/escapes/$ (the injection and
# credential-prose vehicles) never pass, anything else falls to full redaction.
_CMD_RE = re.compile(r"^[A-Za-z0-9_ .:/+=\-]{1,512}$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
# The probe nonce is a GENERATED id (never untrusted text), and the probe is
# unreadable without it — so it is shape-exempt from the run redactor. Strict
# shape: lowercase hex only, so nothing credential-shaped can ride along.
_PROBE_KEYS = frozenset({"nonce"})
_PROBE_NONCE_RE = re.compile(r"^[0-9a-f]{8,24}$")


class TelemetryCustodyError(RuntimeError):
    """A custody record (guard_refusal / merge_blocked) did not reach the
    append-only sink. Callers MUST treat this as a hard stop: proceeding
    would mean acting without a durable refusal record."""


def _sink() -> tuple[str, str]:
    """Resolve the destination from FL4WRITE_TELEMETRY on every call.

    Returns ("journald", ident) or ("file", path). Deliberately uncached: a
    long-lived process (the runner) may be re-pointed, and tests flip the
    variable per test."""
    raw = (os.environ.get("FL4WRITE_TELEMETRY") or "").strip()
    if raw.startswith("journald:"):
        ident = raw.split(":", 1)[1].strip()
        if _IDENT_RE.match(ident):
            return "journald", ident
        # fail SAFE for METRICS, not silent-open for custody: an unusable
        # journald value names no sink, so metric kinds fall back to the file
        # destination (a lost metric line beats a lost cycle) and the shape
        # guard in _path() decides. CUSTODY kinds do NOT get this fallback:
        # emit() refuses them unless _sink() resolves to journald (F1, card
        # t_1030735e), so a malformed ident surfaces as a custody refusal
        # instead of silently landing in the rewritable file sink.
        # _sink_is_custody() reports False either way.
    return "file", str(_path())


def _sink_is_custody() -> bool:
    return _sink()[0] == "journald"


def _scrub_key(key: str) -> str:
    s = _scrub.controls(str(key))
    if _KEY_IDENT_RE.fullmatch(s) and not _scrub._SECRET_PREFIX_RE.search(s):
        return s
    return _scrub.redact_credentials(_scrub.scrub(s))[:64]


def _scrub_value(key: str, value: Any) -> Any:
    """Boundary scrub for one field value. Never raises."""
    if not isinstance(value, str):
        return value
    try:
        s = _scrub.controls(value)
        if key in _SHA_KEYS and _SHA_RE.match(s):
            return s
        if key in _PROBE_KEYS and _PROBE_NONCE_RE.match(s):
            return s
        if key == "repo" and _REPO_RE.match(s):
            return s
        if key in _PLAIN_KEYS and _PLAIN_RE.match(s) and not _scrub._SECRET_PREFIX_RE.search(s):
            return s
        if key == "cmd" and _CMD_RE.match(s) and not _scrub._SECRET_PREFIX_RE.search(s):
            return s
        return _scrub.redact_credentials(_scrub.scrub(s))
    except TelemetryCustodyError:
        raise
    except Exception:  # noqa: BLE001 — a scrub bug must not lose the record  # fl4write: allow-MP1: telemetry raises no OutOfBoundsWrite (writeguard imports telemetry; nothing here writes)
        return "[unscrubbable]"


def _scrub_nested(key: str, value: Any, depth: int = 0) -> Any:
    if depth >= 6:
        return _scrub_value(key, str(value))
    if isinstance(value, dict):
        return {_scrub_key(str(kk)): _scrub_nested(str(kk), vv, depth + 1)
                for kk, vv in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_nested(key, x, depth + 1) for x in value]
    return _scrub_value(key, value)


def scrub_record(event: dict[str, Any]) -> dict[str, Any]:
    """Apply the boundary scrub recursively to every key and value of a record."""
    return {
        _scrub_key(str(k)): _scrub_nested(str(k), v, 1)
        for k, v in event.items()
    }


def _serialize(event: dict[str, Any]) -> str:
    """JSONL line, bounded and guaranteed valid single-line JSON."""
    line = json.dumps(event, default=str)
    if len(line.encode("utf-8")) <= _MAX_LINE:
        return line
    for limit in (2000, 512, 128):
        trimmed: dict[str, Any] = {}
        for k, v in event.items():
            if isinstance(v, str):
                trimmed[k] = v[:limit]
            elif isinstance(v, (dict, list)):
                trimmed[k] = json.dumps(v, default=str)[:limit]
            else:
                trimmed[k] = v
        trimmed["truncated"] = True
        cand = json.dumps(trimmed, default=str)
        if len(cand.encode("utf-8")) <= _MAX_LINE:
            return cand
    minimal = {
        "ts": str(event.get("ts", ""))[:64],
        "kind": str(event.get("kind", "unknown"))[:64],
        "truncated": True,
    }
    return json.dumps(minimal)


def _send_journald(ident: str, line: str) -> None:
    """Append one MESSAGE to the journal. Raises on failure — journald is
    the only writable path, and a closed socket means no record."""
    safe_line = line.replace("\r", " ").replace("\n", " ")
    payload = ("SYSLOG_IDENTIFIER=%s\nPRIORITY=6\nMESSAGE=%s\n"
               % (ident, safe_line)).encode("utf-8", "replace")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        sock.sendto(payload, JOURNAL_SOCKET)
    finally:
        sock.close()


def _write_line(line: str) -> None:
    kind, target = _sink()
    if kind == "journald":
        _send_journald(target, line)
        return
    data = (line + "\n").encode("utf-8")
    fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            written = os.write(fd, view[sent:])
            if written <= 0:
                raise OSError("short write to telemetry sink")
            sent += written
    finally:
        with contextlib.suppress(OSError):
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _path() -> Path:
    global _STREAM, _STREAM_ENV
    env_val = os.environ.get("FL4WRITE_TELEMETRY")
    if _STREAM is not None and (_STREAM_ENV is None or env_val == _STREAM_ENV):
        return _STREAM
    candidate = Path(env_val) if env_val else Path.home() / ".fl4write" / "telemetry.jsonl"
    try:
        resolved = candidate.resolve(strict=False)
        ok_suffix = candidate.suffix in {".jsonl", ".log", ".ndjson"}
        ok_parts = ".git" not in candidate.parts and ".git" not in resolved.parts
        ok_not_symlink = not candidate.is_symlink()
    except TelemetryCustodyError:
        raise
    except Exception:  # noqa: BLE001 — unparseable path is unsafe  # fl4write: allow-MP1: telemetry raises no OutOfBoundsWrite (writeguard imports telemetry; nothing here writes)
        ok_suffix, ok_parts, ok_not_symlink = False, False, False
    if not (ok_suffix and ok_parts and ok_not_symlink):
        candidate = Path.home() / ".fl4write" / "telemetry.jsonl"
    try:
        candidate.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    _STREAM = candidate
    _STREAM_ENV = env_val
    return _STREAM


def emit(kind: str, **fields: Any) -> None:
    """Append one event, scrubbed at the boundary BEFORE it is written.

    Metrics stay best-effort (a lost metric line beats a lost review cycle).
    CUSTODY kinds (guard_refusal / merge_blocked / telemetry_custody_gap) are
    compliance records: emit() REFUSES them unless the sink is the append-only
    journald sink (F1, card t_1030735e) — a rewritable file sink must never
    hold one — and if the write then fails this raises TelemetryCustodyError
    and the caller MUST abort. Nothing is buffered locally — a buffer the
    producing account could rewrite would defeat the custody property the
    record exists to provide."""
    custody = kind in _CUSTODY_KINDS
    if custody:
        kind_name, target = _sink()
        if kind_name != "journald":
            raise TelemetryCustodyError(
                "custody record %r refused: sink is the rewritable %s sink "
                "(%r), not append-only journald — set "
                "FL4WRITE_TELEMETRY=journald:<ident>" % (kind, kind_name, target))
    try:
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "kind": kind, **fields}
        _write_line(_serialize(scrub_record(event)))
    except TelemetryCustodyError:
        raise
    except Exception as exc:  # noqa: BLE001 — telemetry never takes the product down  # fl4write: allow-MP1: telemetry raises no OutOfBoundsWrite (writeguard imports telemetry; nothing here writes)
        if custody:
            raise TelemetryCustodyError(
                "custody record %r did not reach the %s sink: %s"
                % (kind, _sink()[0], exc)) from exc
        return


def route_stats() -> dict[str, dict[str, float]]:
    """Aggregate the current process's model-call stats (per route/model):
    calls, ok, parse_failures, total latency, tokens. Surfaced per cycle."""
    with _ROUTE_LOCK:
        return {k: dict(v) for k, v in _ROUTE_STATS.items()}


_ROUTE_STATS: dict[str, dict[str, float]] = {}


def _safe_int(v: object) -> int:
    # F13-B008: booleans are not token counts — 'true' used to count as 1
    if isinstance(v, bool):
        return 0
    # F12-B011 (reopened F2-108): provider numbers can be non-finite
    # (1e309 parses to inf and int(inf) raises OverflowError) — a hostile or
    # corrupt event used to crash calibration AFTER a completed cycle
    try:
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            return 0
        raw = v or 0
        # int() raises TypeError for anything else (lists, dicts, ...)
        if not isinstance(raw, (str, bytes, bytearray, SupportsInt, SupportsIndex)):
            return 0
        n = int(raw)  # "unknown"/None/floats never raise (Sol#5)
        return n if n > 0 else 0  # negative token counts are corrupt
    except (TypeError, ValueError, OverflowError):
        return 0


def record_route(model: str, ok: bool, latency_s: float, parse_ok: bool,
                 prompt_tokens: object = 0, completion_tokens: object = 0) -> None:
    # token counts are provider-supplied (often None/str/float) — _safe_int
    # sanitizes them, so the signature admits any value
    try:
        key = str(model)
        latency_s = float(latency_s or 0.0)
        if latency_s < 0 or not math.isfinite(latency_s):
            # F14-B001: negative latency is corrupt data. Round-4 hunt:
            # NaN/inf poisoned the running aggregate permanently (nan +
            # anything stays nan) — non-finite reads as 0.0 like negatives.
            latency_s = 0.0
        pt = _safe_int(prompt_tokens)
        ct = _safe_int(completion_tokens)
        with _ROUTE_LOCK:
            st = _ROUTE_STATS.setdefault(key, {
                "calls": 0, "ok": 0, "parse_fail": 0, "latency_s": 0.0,
                "prompt_tokens": 0, "completion_tokens": 0,
            })
            st["calls"] += 1
            st["ok"] += int(bool(ok))
            st["parse_fail"] += int(not parse_ok)
            st["latency_s"] += latency_s
            st["prompt_tokens"] += pt
            st["completion_tokens"] += ct
    except TelemetryCustodyError:
        raise
    except Exception as exc:  # noqa: BLE001 — telemetry never raises (Sol#5)  # fl4write: allow-MP1: telemetry raises no OutOfBoundsWrite (writeguard imports telemetry; nothing here writes)
        _log.debug("record_route skipped: %s", type(exc).__name__)


def _read_tail(path, max_bytes: int = 8 * 1024 * 1024) -> str:
    """F8-012: bounded read of an append-only stream tail — never loads the
    whole (unbounded) file; the first partial line is discarded."""
    try:
        size = path.stat().st_size
    except OSError:
        return ""
    if size <= max_bytes:
        return path.read_text(encoding="utf-8", errors="replace")
    with path.open("rb") as fh:
        fh.seek(size - max_bytes)
        tail = fh.read()
    text = tail.decode("utf-8", errors="replace")
    nl = text.find("\n")
    return text[nl + 1:] if nl != -1 else text


def calibration_snapshot(recent: int = 500) -> dict[str, Any]:
    """L3 (GLM-B4): the feedback loop CONSUMES the stream — per-model call
    health over the last N model_call events (MECE round-4 F4-4: the
    docstring promised a per-route severity mix this aggregation never
    computed — body now matches the promise). Returns {} when empty."""
    try:
        # MECE round-6 (luna F6-002): the stream may hold corrupt bytes (kill
        # mid-append) — telemetry never raises by contract, and this call runs
        # AFTER the cycle in the CLI; a UnicodeDecodeError here crashed the
        # process on the way out.
        # MECE round-8 (sol F8-012): read a BOUNDED tail (the stream is
        # append-only and never truncated) instead of loading it whole.
        chunk = _read_stream(max_bytes=8 * 1024 * 1024)
        # F11-B006 (round 11, luna DOM-B, reopened F8-011): the BYTE-bounded
        # tail is the bound — slicing [-recent*12:] by LINES discarded
        # qualifying model_call events whenever noise events outnumbered the
        # slack, silently erasing failures from calibration
        lines = [ln for ln in chunk.replace("\r\n", "\n").replace("\r", "\n").split("\n") if ln]
    except OSError:
        return {}
    if recent <= 0:
        return {}
    models: dict[str, dict[str, int]] = {}
    # F8-011: the contract is the last N model-CALL events — slicing the
    # last 3N raw lines erased calibration when reviews outnumbered calls.
    # Walk backward from the tail until exactly N model_call events are seen.
    collected = 0
    order: list[dict[str, Any]] = []
    for ln in reversed(lines):
        try:
            ev = json.loads(ln)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(ev, dict):
            continue  # a stray JSON scalar must not break the snapshot (Sol#5)
        if ev.get("kind") == "model_call" and "ok" in ev:
            # F9-001: only OUTCOME events count — pre-validation events (no
            # ok field) must never default to healthy
            order.append(ev)
            collected += 1
            if collected >= recent:
                break
    for ev in reversed(order):
        _ok = ev.get("ok")
        if not isinstance(_ok, bool):
            continue
        m = models.setdefault(str(ev.get("model", "?")), {"calls": 0, "fails": 0, "tokens": 0})
        m["calls"] += 1
        m["fails"] += int(not _ok)
        m["tokens"] += (_safe_int(ev.get("completion_tokens"))
                        + _safe_int(ev.get("prompt_tokens")))
    if not models:
        return {}
    out: dict[str, str] = {}
    for model, st in models.items():
        out[model] = f"{st['calls'] - st['fails']}/{st['calls']} ok, {st['tokens']} tok"
    return out


# --- reading the stream back ------------------------------------------------
def _journal_lines(ident: str, max_lines: int = 20000,
                   timeout: float = 30.0) -> str:
    """Read the MESSAGE payloads of our own journal entries, oldest-first.

    `-o cat` prints MESSAGE only, which for this sink is exactly the JSONL
    line that was written. Unreadable journal (or a missing journalctl) is an
    empty stream, never an exception: reading must not take the cycle down."""
    try:
        cp = subprocess.run(
            ["journalctl", "--no-pager", "-o", "cat", "-n", str(max_lines),
             "SYSLOG_IDENTIFIER=" + ident],
            capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return cp.stdout if cp.returncode == 0 else ""


def _read_stream(max_bytes: int = 8 * 1024 * 1024) -> str:
    """The stream as text for consumers (calibration, registry generation).
    Same bytes as the sink holds; the custody sink is read back through
    journalctl, a file sink through the file."""
    kind, target = _sink()
    if kind == "journald":
        return _journal_lines(target)[-max_bytes:]
    return _read_tail(Path(target), max_bytes=max_bytes)


def read_events(limit: int = 500) -> list[dict[str, Any]]:
    """Parsed events, oldest-first, last `limit` records. Malformed lines are
    skipped (a kill mid-append is not a reason to lose the rest)."""
    if limit is not None and limit < 0:
        return []
    evs: list[dict[str, Any]] = []
    for ln in [s for s in _read_stream().replace("\r\n", "\n").replace("\r", "\n").split("\n") if s]:
        try:
            ev = json.loads(ln)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(ev, dict):
            evs.append(ev)
    return evs[-limit:] if limit and limit > 0 else evs


def sink_probe() -> dict[str, Any]:
    """Write one probe record and READ IT BACK from the sink. This is the
    preflight the runner uses: `python3 -m fl4write.telemetry --probe`.
    A probe that was written but not read back means the sink is not durable
    as seen by this identity, and custody records must not be attempted."""
    kind, target = _sink()
    nonce = secrets.token_hex(8)
    try:
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "kind": "sink_probe", "nonce": nonce}
        _write_line(_serialize(scrub_record(event)))
    except TelemetryCustodyError:
        raise
    except Exception as exc:  # noqa: BLE001 — reported, not raised  # fl4write: allow-MP1: telemetry raises no OutOfBoundsWrite (writeguard imports telemetry; nothing here writes)
        return {"ok": False, "sink": "%s:%s" % (kind, target),
                "stage": "write", "error": str(exc)}
    seen = any(ev.get("nonce") == nonce for ev in read_events(limit=200))
    return {"ok": seen, "sink": "%s:%s" % (kind, target),
            "custody": kind == "journald", "nonce": nonce,
            **({} if seen else {"stage": "readback",
                                "error": "probe not readable from the sink"})}


def cycle_repo_durations(max_bytes: int = 8 * 1024 * 1024) -> list[float]:
    """Finite positive ``duration_s`` values from ``cycle_repo`` events in the
    bounded tail of the active telemetry stream (S2/S3 baseline input)."""
    return _extract_cycle_durations(_read_stream(max_bytes=max_bytes))


def _extract_cycle_durations(chunk: str) -> list[float]:
    out: list[float] = []
    for ln in chunk.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not ln:
            continue
        try:
            ev = json.loads(ln)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(ev, dict) or ev.get("kind") != "cycle_repo":
            continue
        dur = ev.get("duration_s")
        if isinstance(dur, bool) or not isinstance(dur, (int, float)):
            continue
        val = float(dur)
        if math.isfinite(val) and val > 0.0:
            out.append(val)
    return out


def _parse_bool_flag(raw: str) -> bool:
    norm = str(raw).strip().lower()
    if norm in ("1", "true", "yes", "ok"):
        return True
    if norm in ("0", "false", "no", "err", "error"):
        return False
    raise ValueError(f"invalid boolean value: {raw!r}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="python3 -m fl4write.telemetry",
        description="telemetry sink probe / JSONL export / cycle_repo emitter")
    ap.add_argument("--probe", action="store_true",
                    help="write one probe record and read it back; exit 1 on failure")
    ap.add_argument("--require-custody", action="store_true",
                    help="with --probe: also exit 1 unless the sink is the "
                         "append-only journald custody sink — the runner's "
                         "preflight (F1, t_1030735e): a durable file sink "
                         "proves durability, not custody")
    ap.add_argument("--export", type=int, default=0, metavar="N",
                    help="print the last N records as JSONL (read-only view)")
    ap.add_argument("--emit-cycle-repo", action="store_true",
                    help="emit one S3 cycle_repo telemetry event")
    ap.add_argument("--repo", default="", help="owner/name for --emit-cycle-repo")
    ap.add_argument("--duration-s", default="0", help="elapsed seconds for --emit-cycle-repo")
    ap.add_argument("--findings", type=int, default=-1,
                    help="finding count for --emit-cycle-repo (-1 if unavailable)")
    ap.add_argument("--ok", default="0", help="0/1/true/false outcome for --emit-cycle-repo")
    args = ap.parse_args(argv)
    if args.emit_cycle_repo:
        try:
            dur = float(args.duration_s)
        except ValueError:
            dur = 0.0
        if not math.isfinite(dur) or dur < 0.0:
            dur = 0.0
        try:
            ok_val = _parse_bool_flag(args.ok)
        except ValueError as exc:
            print(f"telemetry: {exc}", file=sys.stderr)
            return 2
        emit("cycle_repo", repo=args.repo, duration_s=round(dur, 6),
             findings=int(args.findings), ok=ok_val)
        return 0
    if args.probe:
        res = sink_probe()
        print(json.dumps(res))
        if args.require_custody:
            return 0 if (res.get("ok") and res.get("custody")) else 1
        return 0 if res.get("ok") else 1
    if args.export:
        for ev in read_events(limit=args.export):
            print(json.dumps(ev, default=str))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
