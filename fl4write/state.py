"""Per-repo state: the head-SHA predicate, atomic writes, cycle lock.

Design law (ralplan-approved): correctness NEVER depends on the timestamp
watermark — every cycle compares each open PR's head_sha to last_reviewed_sha;
re-review fires on divergence, so missed events self-heal next cycle. Writes
are atomic (tmp+rename, kill-mid-write safe). A cycle lock prevents overlapping
runs from double-posting.

Audit 2026-09-01 hardening:
- Lock files carry pid+epoch and are age-broken after LOCK_MAX_AGE — a pid-0
  file (kill between open and write) or a reused pid can no longer wedge a
  repo forever (previously invisible: the skip printed a normal cycle line).
- mark_reviewed MERGES into the PR record — it used to replace it, wiping
  fix_depth so the per-PR fix cap never persisted across pushes.
- load_state logs what it dropped; transient OSError aborts the cycle instead
  of silently discarding all memory (reconcile is for corruption, not flaky IO).
"""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .outcomes import ReviewMark

log = logging.getLogger("fl4write.state")

STATE_VERSION = 1
LOCK_MAX_AGE = 2 * 60 * 60  # hours-scale; no legitimate cycle holds a lock this long


class CycleLockHeld(RuntimeError):
    """Another cycle is running — the caller must skip, not queue."""


class StateIOError(RuntimeError):
    """Transient failure reading state — abort the cycle, retry next run."""


class CycleLock:
    """Locality lock via kernel flock (MECE round-7, terra F7-001).

    The old O_EXCL + pid/age stale-breaking protocol had a fundamental
    compare-then-unlink race: two stale-breakers could interleave so one
    unlinked the OTHER's freshly-created LIVE lock and both cycles ran.
    flock has no stale-breaking at all: the kernel releases the lock when the
    holding process dies (no pid-reuse, no age math, no unlink). The lock
    FILE persists (harmless) and carries a diagnostic token.

    Semantics kept: a second concurrent holder raises CycleLockHeld (callers
    skip, never queue)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None
        self._held = False
        self._token = ""

    def _acquire(self) -> bool:
        import fcntl

        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return False
            raise
        self._token = f"{os.getpid()} {int(time.time())} {os.urandom(6).hex()}"
        try:
            os.ftruncate(fd, 0)
            os.write(fd, self._token.encode())
        except OSError:  # diagnostics only — never fail the lock
            pass
        self._fd = fd
        self._held = True
        return True

    def __enter__(self) -> "CycleLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self._acquire():
            return self
        raise CycleLockHeld(f"cycle lock held: {self.path}")

    def __exit__(self, *exc: object) -> None:
        if self._fd is not None:
            fd = self._fd
            self._fd = None
            self._held = False
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def _atomic_write(path: Path, payload: dict[str, Any]) -> None:
    """Kill-mid-write safe: readers see the old or the new state, never torn."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            Path(tmp).unlink(missing_ok=True)
        raise


_FRESH_STATE = {"version": STATE_VERSION, "prs": {}}

# Cycle-3: omni identity keys carried across a BOUNDED reconcile. A torn
# write or hand-edit that breaks the state shape used to drop omni_issue
# (and cursors), so the next cycle opened a SECOND audit issue and burned
# a full re-audit. Parseable-but-misshapen state keeps validated omni
# identity; truly unreadable bytes (JSON/UTF-8 failures) still reset.
# Types are exact (bool is not int here) — anything else is dropped.
_OMNI_CARRY: tuple[tuple[str, tuple], ...] = (
    ("omni_issue", (int,)), ("omni_published", (bool,)),
    ("omni_complete", (bool,)), ("omni_findings", (list,)),
    ("omni_cursor", (str,)), ("omni_head", (str,)),
    ("omni_total", (int,)), ("omni_report_version", (int,)),
    ("omni_pub_fail", (int,)), ("omni_scope_pending", (bool,)),
    ("omni_scanned_total", (int,)), ("omni_next_id", (int,)),
    ("omni_fp", (str,)), ("omni_file_fails", (dict,)),
    ("omni_unscannable", (list,)), ("omni_unfetchable", (list,)),
    ("omni_truncated_seen", (bool,)),
)


def _carry_omni_identity(data: object) -> dict[str, Any]:
    carried: dict[str, Any] = {}
    if not isinstance(data, dict):
        return carried
    for key, kinds in _OMNI_CARRY:
        value = data.get(key)
        if any(type(value) is kind for kind in kinds):
            carried[key] = value
    return carried


def _is_current_version(data: dict[str, Any]) -> bool:
    # MECE round-6 (luna-max F6-C019): True == 1 — boolean versions
    # must not pass the int check (bounded reconcile instead)
    return (isinstance(data.get("version"), int)
            and not isinstance(data.get("version"), bool)
            and data.get("version") == STATE_VERSION)


def _malformed_pr_keys(prs: dict[Any, Any]) -> list[Any]:
    """MECE round-2 (terra F2-003): nested PR records must be sane — a null
    record crashed needs_review; a non-numeric key crashed prune_closed."""
    return [k for k, v in prs.items()
            if not isinstance(v, dict)
            or (n := parse_number_key(k)) is None
            or n <= 0]


def _normalize_pr_fix_depth(path: Path, rec: dict[str, Any]) -> bool:
    """Drop an unusable fix_depth; True when the record changed."""
    _fd = rec.get("fix_depth")
    # Review follow-up (PR47): explicit None survived and
    # hit unguarded int() in the fix lane — drop it; the
    # downstream .get default (0) reapplies.
    if _fd is None:
        rec.pop("fix_depth", None)
        return True
    if isinstance(_fd, bool) or not isinstance(_fd, int) or _fd < 0:
        log.warning("state %s: invalid fix_depth dropped", path)
        rec.pop("fix_depth", None)
        return True
    return False


def _normalize_pr_model_failures(path: Path, rec: dict[str, Any]) -> bool:
    """Keep only non-negative int counters; True when the record changed."""
    _mf = rec.get("model_failures")
    if _mf is None:
        return False
    if not isinstance(_mf, dict):
        log.warning("state %s: non-dict PR model_failures dropped", path)
        rec.pop("model_failures", None)
        return True
    _kept = {k: x for k, x in _mf.items()
             if isinstance(x, int) and not isinstance(x, bool) and x >= 0}
    if len(_kept) != len(_mf):
        log.warning("state %s: dropping non-int PR model_failures", path)
        rec["model_failures"] = _kept
        return True
    return False


def _normalize_prs(path: Path, data: dict[str, Any], prs: dict[Any, Any]) -> dict[str, Any]:
    """Drop malformed PR records, then normalize the record VALUES."""
    bad = _malformed_pr_keys(prs)
    if bad:
        # Drop malformed entries (bounded reconcile).
        log.warning("state %s: dropping %d malformed PR records (bounded reconcile)",
                    path, len(bad))
        data = dict(data)
        data["prs"] = {k: v for k, v in prs.items() if k not in bad}
    # F11-C009 (reopened F5-204): record VALUES are consumed by
    # raw int() — normalize fix_depth and the per-PR failure maps
    _prs = data["prs"]
    _dirty = False
    for _rec in _prs.values():
        if not isinstance(_rec, dict):
            continue
        # non-short-circuit: both fields normalize (and log) per record
        _dirty = _normalize_pr_fix_depth(path, _rec) | _dirty
        _dirty = _normalize_pr_model_failures(path, _rec) | _dirty
    if _dirty:
        data = dict(data)
        data["prs"] = _prs
    return data


def load_state(path: Path) -> dict[str, Any]:
    """Load or reconcile. Corrupt/unknown-version state -> bounded reconcile:
    keep the repo identity, forget per-PR memory (open PRs with unknown
    last_reviewed_sha re-review once — that is the bounded cost). Transient
    I/O errors ABORT the cycle (StateIOError) — discarding memory on a flaky
    read is silent data loss."""
    data: Any = None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            # valid JSON of the wrong shape (list/str/int — hand-edited or a
            # foreign file at the path): same bounded reconcile, never an
            # AttributeError crash mid-cycle (UltraQA round 1, ADV-07)
            log.warning("state %s is %s, not an object; bounded reconcile", path, type(data).__name__)
        elif _is_current_version(data):
            prs = data.get("prs")
            if isinstance(prs, dict):
                return _normalize_aux(_normalize_prs(path, data, prs))
            log.warning("state %s version ok but shape wrong; bounded reconcile", path)
        else:
            log.warning("state %s has unknown version %r; bounded reconcile", path, data.get("version"))
    except FileNotFoundError:
        pass
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        # MECE round-5 (sol F5-004): invalid UTF-8 escaped load_state as an
        # uncaught UnicodeDecodeError — same corrupt-state reconcile as bad JSON
        log.warning("state %s corrupt (%s); bounded reconcile — per-PR memory lost", path, exc)
    except OSError as exc:
        raise StateIOError(f"state {path} unreadable ({exc}) — aborting cycle, will retry") from exc
    fresh = json.loads(json.dumps(_FRESH_STATE))
    fresh.update(_carry_omni_identity(data))
    return fresh


def parse_number_key(value: object) -> int | None:
    """Read decimal identities without trusting isdigit or conversion size.

    Decimal Unicode forms remain supported; superscript digits, booleans,
    and strings beyond the interpreter's integer conversion bound do not.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if not isinstance(value, str) or not value.isdecimal():
        return None
    try:
        return int(value)
    except (ValueError, OverflowError):
        return None


def _valid_iso(value: str) -> bool:
    """Use the same aware timestamp contract for intake and persisted state."""
    from .timestamps import parse_iso

    return parse_iso(value) is not None


# Sweep fields reset when persisted omni_findings rows are malformed
# (F13-C005/F14-C002). omni_findings itself is replaced by the kept rows.
_OMNI_ROW_RESET_KEYS = ("omni_complete", "omni_published", "omni_clean_published",
                        "omni_cursor", "omni_head", "omni_fp", "omni_next_id",
                        "omni_total", "omni_scanned_total", "omni_file_fails",
                        "omni_unscannable", "omni_unfetchable",
                        "omni_truncated_seen", "omni_scope_pending")
# Sweep fields reset atomically when an omni core field has the wrong type
# (F11-C008). omni_issue is deliberately kept: the next audit reuses the issue.
_OMNI_CORE_RESET_KEYS = ("omni_complete", "omni_published", "omni_clean_published",
                         "omni_cursor", "omni_head", "omni_fp", "omni_findings",
                         "omni_next_id", "omni_total", "omni_scanned_total",
                         "omni_unscannable", "omni_unfetchable", "omni_file_fails",
                         "omni_truncated_seen", "omni_scope_pending")


def _normalize_watermarks(out: dict[str, Any]) -> None:
    for key in ("merged_since", "retro_cursor"):
        v = out.get(key)
        if v is None:
            # Round-4 hunt: explicit nulls survived every guard and crashed
            # consumers via .get-with-default misses. Null normalizes to
            # absent (downstream defaults reapply); malformed still warns.
            out.pop(key, None)
            continue
        if not isinstance(v, str) or not _valid_iso(v):
            # MECE round-6 (luna-max F6-C011): an arbitrary string watermark
            # ("0000") made the retro sweep skip current PRs and mark the
            # window COMPLETE — validate ISO semantics, not just type
            log.warning("state %s: invalid %s %r dropped (bounded reconcile)", key, key, v)
            out.pop(key, None)


def _omni_row_valid(r: object) -> bool:
    """Every required omni finding field present with its exact type; id and
    line are positive non-bool ints."""
    return (isinstance(r, dict)
            and isinstance(r.get("path"), str)
            and isinstance(r.get("rule"), str)
            and isinstance(r.get("sev"), str)
            and isinstance(r.get("msg"), str)
            and isinstance(r.get("id"), int)
            and not isinstance(r.get("id"), bool)
            and r["id"] > 0
            and isinstance(r.get("line"), int)
            and not isinstance(r.get("line"), bool)
            and r["line"] > 0)


def _drop_malformed_omni_rows(out: dict[str, Any], omni: list[Any]) -> None:
    bad = [r for r in omni if not _omni_row_valid(r)]
    if not bad:
        return
    # F13-C005/F14-C002: malformed findings mean the sweep's own
    # records are untrustworthy — use object identity (not equality,
    # where True == 1) and advance omni_next_id past surviving rows.
    log.warning("state omni_findings: dropping %d malformed rows — "
                "sweep state reset (bounded reconcile)", len(bad))
    bad_ids = {id(r) for r in bad}
    kept_rows = [r for r in omni if id(r) not in bad_ids]
    out["omni_findings"] = kept_rows
    for key in _OMNI_ROW_RESET_KEYS:
        out.pop(key, None)
    if kept_rows:
        out["omni_next_id"] = max(r["id"] for r in kept_rows) + 1


def _normalize_omni_findings(out: dict[str, Any]) -> None:
    omni = out.get("omni_findings")
    if omni is None:
        out.pop("omni_findings", None)
        return
    if not isinstance(omni, list):
        log.warning("state omni_findings: non-list dropped (bounded reconcile)")
        out.pop("omni_findings", None)
        return
    _drop_malformed_omni_rows(out, omni)
    # R15-001: normalize flags even when every required field is
    # valid. Optional corruption must not silently suppress fixes.
    out["omni_findings"] = [
        {k: v for k, v in _r.items()
         if k not in ("fix_attempted", "fix_stale")
         or isinstance(v, bool)}
        for _r in out.get("omni_findings", [])]


def _normalize_omni_issue(out: dict[str, Any]) -> None:
    # Validate omni_issue (positive int, non-bool)
    _oi_issue = out.get("omni_issue")
    if _oi_issue is None:
        out.pop("omni_issue", None)
    elif isinstance(_oi_issue, bool) or not isinstance(_oi_issue, int) or _oi_issue <= 0:
        log.warning("state omni_issue: %r dropped (bounded reconcile)", _oi_issue)
        out.pop("omni_issue", None)


def _normalize_omni_pub_fail(out: dict[str, Any]) -> None:
    # F13-C004: the publication-retry counter is consumed by raw int()
    v = out.get("omni_pub_fail")
    if v is None:
        out.pop("omni_pub_fail", None)
    elif isinstance(v, bool) or not isinstance(v, int):
        log.warning("state omni_pub_fail: %r dropped (bounded reconcile)", v)
        out.pop("omni_pub_fail", None)


def _normalize_foreign_quarantine(out: dict[str, Any]) -> None:
    # F13-B009: the foreign-marker quarantine list is appended by the lane
    v = out.get("issues_foreign_quarantined")
    if v is None:
        out.pop("issues_foreign_quarantined", None)
    elif not isinstance(v, list):
        log.warning("state issues_foreign_quarantined: non-list dropped")
        out.pop("issues_foreign_quarantined", None)
    else:
        kept = [int(x) for x in v if isinstance(x, int)
                and not isinstance(x, bool) and x > 0]
        if len(kept) != len(v) or len(kept) > 200:
            out["issues_foreign_quarantined"] = kept[-200:]


def _omni_core_strings_bad(out: dict[str, Any]) -> bool:
    """Check (never short-circuit) the string identity fields of the sweep."""
    core_bad = False
    for key in ("omni_cursor", "omni_head", "omni_fp"):
        v = out.get(key)
        if v is None:
            # Review round 2 (PR47): explicit nulls skipped every guard
            # here and crashed string compares downstream
            # (engine `p > cursor` → TypeError on None).
            out.pop(key, None)
            continue
        if not isinstance(v, str):
            log.warning("state omni core %s: non-string %r — sweep state reset", key, v)
            core_bad = True
    return core_bad


def _normalize_retro_parked_entries(out: dict[str, Any]) -> None:
    parked = out.get("retro_parked")
    if isinstance(parked, dict):
        out["retro_parked"] = {
            k: expiry for k, value in parked.items()
            if parse_number_key(k) is not None
            and (expiry := parse_number_key(value)) is not None
        }


def _omni_core_ints_bad(out: dict[str, Any]) -> bool:
    """Check (never short-circuit) the int progress fields of the sweep."""
    core_bad = False
    for key in ("omni_scanned_total", "omni_next_id", "omni_total"):
        v = out.get(key)
        if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
            log.warning("state omni core %s: non-int %r — sweep state reset", key, v)
            core_bad = True
    return core_bad


def _normalize_omni_core(out: dict[str, Any]) -> None:
    # MECE round-7 (terra F7-002): omni cursors/counters drive raw
    # int()/comparison operations — wrong types used to TypeError/ValueError
    # the cycle outside its handled exceptions. F11-C008 (reopened F7-C002):
    # identity/progress fields are ATOMIC with the sweep — dropping only the
    # bad field used to leave omni_complete=True next to a lost cursor/head
    # and the engine stayed terminal without ever re-probing
    _omni_core_bad = _omni_core_strings_bad(out)
    _normalize_retro_parked_entries(out)
    _omni_core_bad = _omni_core_ints_bad(out) or _omni_core_bad
    if _omni_core_bad:
        for key in _OMNI_CORE_RESET_KEYS:
            out.pop(key, None)
        # omni_issue is deliberately kept: the next audit reuses the issue


def _normalize_failure_map_values(out: dict[str, Any]) -> None:
    # F11-C009 (reopened F5-204): numeric VALUES inside failure maps are
    # consumed by raw int() — normalize the map values, not just containers
    for key in ("model_failures", "omni_file_fails"):
        v = out.get(key)
        if v is None:
            out.pop(key, None)
            continue
        if not isinstance(v, dict):
            log.warning("state %s: non-dict %r dropped (bounded reconcile)", key, v)
            out.pop(key, None)
        else:
            kept_map = {k: int(x) for k, x in v.items()
                        if isinstance(x, int) and not isinstance(x, bool)}
            if len(kept_map) != len(v):
                log.warning("state %s: dropping non-int values (bounded reconcile)", key)
            out[key] = kept_map


def _normalize_int_fields(out: dict[str, Any]) -> None:
    for key in ("omni_scanned_total", "omni_next_id", "omni_total",
                "omni_report_version"):
        v = out.get(key)
        if v is None:
            out.pop(key, None)
            continue
        if isinstance(v, bool) or not isinstance(v, int):
            log.warning("state %s: non-int %r dropped (bounded reconcile)", key, v)
            out.pop(key, None)


def _normalize_bool_fields(out: dict[str, Any]) -> None:
    for key in ("omni_complete", "omni_published", "retro_complete", "omni_aborted",
                "omni_scope_pending", "omni_truncated_seen", "omni_clean_published"):
        v = out.get(key)
        if v is None:
            out.pop(key, None)
        elif not isinstance(v, bool):
            # a truthy STRING ("false") falsely terminalized lanes
            log.warning("state %s: non-bool %r dropped (bounded reconcile)", key, v)
            out.pop(key, None)


def _normalize_open_ids(out: dict[str, Any]) -> None:
    open_ids = out.get("open_ids")
    if open_ids is None:
        out.pop("open_ids", None)
    elif not isinstance(open_ids, list):
        log.warning("state open_ids: non-list dropped (bounded reconcile)")
        out.pop("open_ids", None)
    else:
        out["open_ids"] = [int(x) for x in open_ids
                           if isinstance(x, int) and not isinstance(x, bool)]


def _normalize_omni_ledgers(out: dict[str, Any]) -> None:
    # F12-C002: quarantine/unscannable ledgers are consumed by .append() —
    # a persisted non-list used to survive unless another core field was bad
    for key in ("omni_unfetchable", "omni_unscannable"):
        v = out.get(key)
        if v is None:
            out.pop(key, None)
            continue
        if not isinstance(v, list):
            log.warning("state %s: non-list %r dropped (bounded reconcile)", key, v)
            out.pop(key, None)
        else:
            out[key] = [x for x in v if isinstance(x, str)][:2000]


def _normalize_ci_acted(out: dict[str, Any]) -> None:
    # F12-C003: dynamic ci_acted:<head> markers are truthiness-READ — a
    # persisted string "false" used to suppress red-head remediation forever
    for k in [k for k in out if k.startswith("ci_acted:")]:
        if not isinstance(out[k], bool):
            log.warning("state %s: non-bool dropped (bounded reconcile)", k)
            out.pop(k, None)


def _normalize_dict_containers(out: dict[str, Any]) -> None:
    for key in ("retro_seen", "retro_parked", "pm_shadow_seen", "retro_shadow_seen",
                "model_failures", "omni_file_fails"):
        v = out.get(key)
        if v is None:
            out.pop(key, None)
            continue
        if not isinstance(v, dict):
            log.warning("state %s: non-dict %r dropped (bounded reconcile)", key, v)
            out.pop(key, None)


def _normalize_retro_defer_value(out: dict[str, Any], k: str) -> None:
    v = out[k]
    if isinstance(v, bool):
        log.warning("state %s: bool %r dropped (bounded reconcile)", k, v)
        out.pop(k, None)
    elif isinstance(v, int) and v >= 0:
        out[k] = v
    elif isinstance(v, str) and v.isascii() and v.isdecimal():
        try:
            out[k] = int(v)
        except (ValueError, OverflowError):
            log.warning("state %s: overflow %r dropped (bounded reconcile)", k, v)
            out.pop(k, None)
    else:
        log.warning("state %s: non-int %r dropped (bounded reconcile)", k, v)
        out.pop(k, None)


def _normalize_retro_defers(out: dict[str, Any]) -> None:
    # prefix keys: retro_defer:<num>:<sha> -> int
    for k in [k for k in out if k.startswith("retro_defer:")]:
        _normalize_retro_defer_value(out, k)


def _normalize_aux(data: dict[str, Any]) -> dict[str, Any]:
    """MECE round-5 (sol F5-004): lane belts/counters read back through raw
    int()/comparison operations — a hand-edited or partially-written value of
    the wrong type must degrade to a safe default, never TypeError a cycle.
    Only the fields with DIRECT type-dependent readers are normalized; the
    rest ride as-is (a future reader normalizes at its own boundary).

    The phases run in a fixed order: later phases re-check fields an earlier
    phase may have reset or rewritten."""
    out = dict(data)
    _normalize_watermarks(out)
    _normalize_omni_findings(out)
    _normalize_omni_issue(out)
    _normalize_omni_pub_fail(out)
    _normalize_foreign_quarantine(out)
    _normalize_omni_core(out)
    _normalize_failure_map_values(out)
    _normalize_int_fields(out)
    _normalize_bool_fields(out)
    _normalize_open_ids(out)
    _normalize_omni_ledgers(out)
    _normalize_ci_acted(out)
    _normalize_dict_containers(out)
    _normalize_retro_defers(out)
    return out


def save_state(path: Path, state: dict[str, Any]) -> None:
    _atomic_write(path, state)


def needs_review(state: dict[str, Any], pr_number: int, head_sha: str) -> bool:
    """The poll-invariant predicate: re-review iff SHA diverges, is unknown,
    or the only prior outcome was SHADOW (shadow reviews never count as
    reviewed — the dogfood cutover must post, not no-op)."""
    from .outcomes import mark_is_shadow

    prs = state.get("prs")
    rec = prs.get(str(pr_number), {}) if isinstance(prs, dict) else {}
    if not isinstance(rec, dict):
        rec = {}
    if rec.get("last_reviewed_sha") != head_sha:
        return True
    return mark_is_shadow(rec.get("last_outcome"))


def mark_reviewed(state: dict[str, Any], pr_number: int, head_sha: str,
                  kind: "ReviewMark", count: int | None = None) -> None:
    """MERGE into the record — replacing it wiped fix_depth and reset the
    fix-loop cap on every push (audit finding A3). The outcome is an explicit
    ReviewMark (+ finding count for counted kinds); free text is refused.
    Reading stays tolerant of legacy persisted values (see mark_is_shadow)."""
    from .outcomes import format_mark

    outcome = format_mark(kind, count)  # validate BEFORE touching the record
    rec = state["prs"].setdefault(str(pr_number), {})
    rec["last_reviewed_sha"] = head_sha
    rec["last_outcome"] = outcome


def _prune_pr_records(state: dict[str, Any], open_numbers: set[int]) -> None:
    state["prs"] = {
        n: rec
        for n, rec in state["prs"].items()
        if parse_number_key(n) is not None
        and (parse_number_key(n) in open_numbers or "fix_depth" in rec or "model_failures" in rec)
    }
    # MECE round-6 (luna-max F6-C015): fix-depth/model-failure records of
    # CLOSED PRs are kept for the depth rails while open, but a closed record
    # can never become open again — bound the retained history (insertion
    # order: the newest 2000 survive)
    closed_kept = [n for n, rec in state["prs"].items()
                   if parse_number_key(n) not in open_numbers]
    if len(closed_kept) > 2000:
        for n in closed_kept[: len(closed_kept) - 2000]:
            state["prs"].pop(n, None)


def _prune_model_failures(state: dict[str, Any], open_numbers: set[int]) -> None:
    mf = state.get("model_failures")
    if isinstance(mf, dict):  # keys "{pr}:{sha10}"
        state["model_failures"] = {
            k: v for k, v in mf.items()
            if isinstance(k, str) and parse_number_key(k.split(":", 1)[0]) in open_numbers
        }


def _prune_retro_parked(state: dict[str, Any], open_numbers: set[int]) -> None:
    parked = state.get("retro_parked")
    if isinstance(parked, dict):
        import time as _t
        now_i = int(_t.time())
        state["retro_parked"] = {
            k: expiry for k, v in parked.items()
            if parse_number_key(k) is not None
            and (expiry := parse_number_key(v)) is not None
            and (expiry > now_i or parse_number_key(k) in open_numbers)
            # A still-listed unresolved PR needs its expired park as a retry
            # identity until the retro lane succeeds or it leaves the window.
        }


def _cap_prefixed_keys(state: dict[str, Any], prefix: str, limit: int) -> None:
    """Insertion-ordered belt: keep only the newest `limit` prefix keys."""
    keys = [k for k in state if k.startswith(prefix)]
    if len(keys) > limit:  # insertion-ordered: drop the oldest markers
        for k in keys[: len(keys) - limit]:
            state.pop(k, None)


def _cap_retro_seen(state: dict[str, Any]) -> None:
    seen = state.get("retro_seen")
    if isinstance(seen, dict) and len(seen) > 2000:
        # Round-3 hunt: every other belt here is capped, but retro_seen
        # gained one entry per retro PR forever. Newest 2000 survive
        # (insertion order); evicted PRs stay covered by the head-SHA
        # predicate + persistent-comment marker, so no re-review storm.
        state["retro_seen"] = dict(list(seen.items())[len(seen) - 2000:])


def prune_closed(state: dict[str, Any], open_numbers: set[int]) -> None:
    """Drop records for PRs neither open nor carrying fix state — state files
    otherwise grow without bound. MECE round-5 (sol F5-010): the SAME bounded-
    growth law applies to top-level lane belts — per-SHA model-failure keys
    whose PR is gone, expired retro parks, and ci_acted markers (insertion-
    bounded) were never collected."""
    _prune_pr_records(state, open_numbers)
    _prune_model_failures(state, open_numbers)
    _prune_retro_parked(state, open_numbers)
    _cap_prefixed_keys(state, "ci_acted:", 100)
    _cap_retro_seen(state)
    _cap_prefixed_keys(state, "retro_defer:", 500)


# Post-merge sweep watermark. Unlike the open-PR path (where correctness NEVER
# depends on a timestamp — the head-SHA predicate self-heals), discovery of
# MERGED PRs needs a watermark: they are invisible to list_open_prs. At-most-
# once posting stays protected by the head-SHA predicate + persistent-comment
# marker even if the watermark rewinds.
MERGED_SINCE_KEY = "merged_since"


def merged_watermark(state: dict[str, Any]) -> str | None:
    return state.get(MERGED_SINCE_KEY)


def advance_merged_watermark(state: dict[str, Any], iso: str) -> None:
    """Only ever advances — a rewind would re-list already-swept merges."""
    from .timestamps import parse_iso

    incoming = parse_iso(iso)
    current = parse_iso(merged_watermark(state))
    if incoming is not None and (current is None or incoming > current):
        state[MERGED_SINCE_KEY] = iso
