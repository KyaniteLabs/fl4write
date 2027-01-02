"""Tier scheduler — the soft-launch scale answer, Phase 1 (consensus-gated,
fl4write #6: Architect APPROVE + Critic APPROVE-with-4-amendments).

DESIGN LAWS (from the gate):
- DERIVED-ONLY: reads state files + two forge probes; NEVER writes anything
  (LEARNINGS #17 — no second load/save pair). The engine stays untouched.
- FAIL-SAFE classification: missing/corrupt state → UNKNOWN → WARM + alert
  (corruption masquerades as inactivity — the classifier must fail toward
  MORE frequency, never less). New repo (no state) → HOT bootstrap.
- The per-owner reality: KyaniteLabs is an org (/orgs/ probe);
  simongonzalezdc is a USER (/users/ probe — /orgs/ 404s). Forgejo-primary
  repos have NO GitHub pushed signal → default WARM (LEARNINGS #24: this
  org merges in ~60s — a busy Forgejo repo silently parked cold is a
  regression).
- Duplicate configs (same repo: value) ALERT, never silent-dedupe
  (resonant-gifts + resonant-tastecheck both name resonant-tastecheck
  today — the fleet has been double-cycling it hourly).
- Cadence is a latency knob, not a correctness knob (the head-SHA
  predicate self-heals); the watermark catch-up is unbounded once it
  exists, so cold repos lose nothing but time.

Output: one config filename per line whose repo is DUE this cycle, plus
ALERT lines (surfaced by the runner's unconditional ALERT grep). The
scheduler ALSO prints the aggregate plan line for runner.log.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import urllib.request
from pathlib import Path

from .writeguard import OutOfBoundsWrite
from . import forge_urls, http_client, scrub, writeguard
from .telemetry import TelemetryCustodyError
from .timestamps import parse_iso

log = logging.getLogger("fl4write.tiers")
TIER_CADENCE_S = {"hot": 3600, "warm": 4 * 3600, "cold": 24 * 3600}
STATE_DIR = Path.home() / ".fl4write"
_MAX_PROBE_BYTES = 4 * 1024 * 1024
_MAX_KNOWN_BYTES = 16 * 1024 * 1024
_OWNER_SEG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
_ORIG_URLOPEN = urllib.request.urlopen
_NoRedirect = http_client.NoRedirectHandler


def _urlopen(req: urllib.request.Request, timeout: float = 20):
    return http_client.urlopen(req, timeout=timeout, module_urlopen=_ORIG_URLOPEN)
try:
    from .state import STATE_VERSION  # one source of truth (state.py)
except ImportError:  # pragma: no cover - standalone invocation
    STATE_VERSION = 1


def _telemetry_tail() -> str:
    tel = STATE_DIR / "telemetry.jsonl"
    size = tel.stat().st_size
    with tel.open("rb") as fh:
        if size > _MAX_KNOWN_BYTES:
            fh.seek(size - _MAX_KNOWN_BYTES)
        return fh.read(_MAX_KNOWN_BYTES).decode("utf-8", errors="ignore")


def _known_repo(repo: str) -> bool:
    """Has this repo EVER cycled? The telemetry stream is the durable record
    (a result-file or telemetry line naming the repo = established)."""
    needle = f'"repo": {json.dumps(repo)}'
    try:
        return any(needle in line for line in _telemetry_tail().splitlines())
    except OSError:
        return False


_REPO_FIELD_RE = re.compile(r'"repo": ("(?:[^"\\\n]|\\.)*")')


def _known_repos() -> frozenset[str]:
    """Every repo named in the bounded tail of the telemetry stream, read ONCE
    (same 16 MiB tail window and ``"repo": "<json>"`` convention as
    ``_known_repo``). due() calls this once per planning pass instead of
    re-reading the whole tail for every repo that lacks a state file."""
    try:
        chunk = _telemetry_tail()
    except OSError:
        return frozenset()
    found: set[str] = set()
    for token in set(_REPO_FIELD_RE.findall(chunk)):
        try:
            value = json.loads(token)
        except ValueError:
            continue
        if isinstance(value, str):
            found.add(value)
    return frozenset(found)


class _LazyKnownRepos:
    """Container that performs the single ``_known_repos()`` read on first
    membership test — a plan whose repos all have state files never reads the
    telemetry tail at all, and one that needs it reads it exactly once."""

    def __init__(self) -> None:
        self._repos: frozenset[str] | None = None

    def __contains__(self, repo: object) -> bool:
        if self._repos is None:
            self._repos = _known_repos()
        return repo in self._repos


def _state_path(repo: str) -> Path:
    return STATE_DIR / f"{repo.replace('/', '__')}.state.json"


def _read_state(repo: str) -> dict | None:
    """None = missing or unusable (UNKNOWN class — never 'inactive'). Valid
    JSON with the wrong SHAPE (a list, a string) is also unusable (Sol#9).
    MECE round-5 (sol F5-005): an unknown STATE VERSION is unusable too —
    the canonical loader reconciles unknown versions; a scheduler that called
    them healthy would park a future-format state as cold."""
    p = _state_path(repo)
    try:
        st = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    # F11-C010: prs must be EXPLICITLY present — {'version':1} without it is
    # the same corrupt shape the canonical loader reconciles; treating it as
    # an inactive-established repo classified it COLD (long sleep) instead of
    # the UNKNOWN/warm fail-safe the scheduler promises
    if not isinstance(st, dict) or not isinstance(st.get("prs"), dict):
        return None  # shape-corrupt = UNKNOWN, never a crash (Sol#9)
    if not isinstance(st.get("version"), int) \
            or isinstance(st.get("version"), bool) \
            or st.get("version") != STATE_VERSION:
        # MECE round-6 (luna-max F6-C019): True == 1 — boolean versions must
        # not pass the int check; unknown/future = UNKNOWN, never cold
        return None
    # F14-C006: scheduler-consumed aux fields are validated like the loader
    # — open_ids garbage or an invalid merged_since would classify an active
    # repo COLD instead of the UNKNOWN/warm fail-safe
    _oi = st.get("open_ids")
    if _oi is not None and (not isinstance(_oi, list)
                            or any(isinstance(x, bool) or not isinstance(x, int)
                                   for x in _oi)):
        return None
    _ms = st.get("merged_since")
    if _ms is not None:
        from .state import _valid_iso

        if not isinstance(_ms, str) or not _valid_iso(_ms):
            return None
    return st


def _probe_pushed(owner_type: str, owner: str, token_env: str = "CODESITTER_GITHUB_TOKEN") -> dict[str, float]:
    """One probe per owner: {repo_name: pushed_at_epoch}. User accounts need
    /users/ (the /orgs/ endpoint 404s on them — the Critic's amendment 4)."""
    if not isinstance(owner, str) or not _OWNER_SEG_RE.fullmatch(owner):
        return {}
    endpoint = (
        f"https://api.github.com/orgs/{owner}/repos?sort=pushed&per_page=100"
        if owner_type == "org"
        else f"https://api.github.com/users/{owner}/repos?sort=pushed&per_page=100"
    )
    token = os.environ.get(token_env, "")
    req = urllib.request.Request(  # noqa: S310
        endpoint,
        headers={"Accept": "application/vnd.github+json",
                 **({"Authorization": f"token {token}"} if token else {})},
    )
    try:
        with _urlopen(req, timeout=20) as resp:
            try:
                raw = resp.read(_MAX_PROBE_BYTES + 1)
            except TypeError:
                raw = resp.read()
            if len(raw) > _MAX_PROBE_BYTES:
                return {}
            rows = json.loads(raw.decode("utf-8", errors="replace"))
        out = {}
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict):
                continue
            pushed = r.get("pushed_at") or ""
            dt = parse_iso(pushed)
            name = r.get("name")
            if dt is not None and isinstance(name, str) and name:
                out[name] = dt.timestamp()
        return out
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — probe failure never blocks scheduling
        # GH #56: an empty result reads as "no pushes" and silently reorders
        # the cadence; schedule anyway, but say why the probe was empty
        log.warning("pushed_at probe failed (%s: %s) — scheduling on stale timestamps",
                    type(exc).__name__, exc)
        return {}


def classify(repo: str, forge_github: bool, pushed_epoch: float | None,
             now: float, known_repos=None) -> tuple[str, str]:
    """-> (tier, reason). Hot = pushed in the last 25h OR bootstrap OR
    watermark/open-PR activity. Warm = pushed in 7d or unknown. Cold = quiet
    beyond 7d with healthy state.

    ``known_repos`` (optional set/container from ``_known_repos()``) replaces
    the per-repo telemetry-tail scan; ``None`` keeps the original
    ``_known_repo(repo)`` behavior for existing callers."""
    st = _read_state(repo)
    if st is None:
        if not _state_path(repo).exists() and not (
                _known_repo(repo) if known_repos is None else repo in known_repos):
            return "hot", "bootstrap (no state file AND never cycled — new repo)"
        # deleted/missing state on an ESTABLISHED repo is UNKNOWN, never
        # bootstrap-hot and never cold (Sol#9: absence is unproven, not new)
        return "warm", "UNKNOWN: state missing/corrupt on an established repo — failing toward frequency"
    if not forge_github:
        # Forgejo repos have no GitHub pushed signal; the org merges fast
        # (LEARNINGS #24) — WARM floor, refined by local activity below.
        base = "warm"
    elif pushed_epoch is not None and (now - pushed_epoch) < 25 * 3600:
        base = "hot"
    elif pushed_epoch is not None and (now - pushed_epoch) < 7 * 86400:
        base = "warm"
    elif pushed_epoch is not None:
        base = "cold"
    else:
        base = "warm"  # probe failed for this repo — never fail toward cold
    # local activity refines upward: open PRs, or a RECENT post-merge
    # watermark. MECE round-5 (sol F5-006): the watermark alone is durable
    # historical state, not current activity — an ancient watermark used to
    # upgrade every post-merge-enabled repo out of cold forever.
    # F8-C002: retained closed-PR records (fix-depth history) must not count
    # as open activity — classification reads the persisted open-id set
    open_ids = st.get("open_ids")
    if isinstance(open_ids, list):
        has_open = bool(open_ids)
    else:
        has_open = bool(st.get("prs"))
    wm_recent = False
    wm = st.get("merged_since")
    if isinstance(wm, str) and wm:
        import calendar
        from datetime import datetime as _dt

        wm_epoch: float | None
        try:
            wm_epoch = calendar.timegm(time.strptime(wm, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            try:
                wm_epoch = _dt.fromisoformat(wm.replace("Z", "+00:00")).timestamp()
            except ValueError:
                wm_epoch = None
        if wm_epoch is not None:
            wm_recent = (now - wm_epoch) < 7 * 86400
    if base == "cold" and (has_open or wm_recent):
        base = "warm"
    return base, f"pushed={'recent' if base == 'hot' else base}; open_prs={has_open}; wm_recent={wm_recent}"


def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _p80_cycle_s(default_s: float = 900.0) -> tuple[float, int]:
    """80th-percentile live ``cycle_repo`` duration in seconds (S2). Falls back
    to ``default_s`` (900 s) when no positive finite samples exist."""
    from . import telemetry as _tel

    if os.environ.get("FL4WRITE_TELEMETRY"):
        samples = _tel.cycle_repo_durations()
    else:
        tel_path = STATE_DIR / "telemetry.jsonl"
        try:
            chunk = _tel._read_tail(tel_path, max_bytes=8 * 1024 * 1024)
        except OSError:
            chunk = ""
        samples = _tel._extract_cycle_durations(chunk)
    if not samples:
        return default_s, 0
    return _percentile(samples, 0.80), len(samples)


def estimate_cycle_s(due_count: int, pool: int = 4, *, p80_s: float | None = None) -> tuple[float, float, int]:
    """S2 plan envelope estimate: ``due × p80 ÷ pool`` (default p80 = 900 s)."""
    workers = max(1, int(pool))
    if p80_s is None:
        p80, count = _p80_cycle_s()
    else:
        p80, count = float(p80_s), 0
    return round(due_count * p80 / workers, 2), p80, count


def due(configs: list[tuple[str, str, bool]], now: float | None = None,
        pushed_map: dict[str, float] | None = None) -> list[str]:
    """configs = [(filename, repo, is_github_primary)]. Returns due filenames
    (staggered colds across their cadence) + prints the plan line."""
    # Zero-findings review: explicit None check — a falsy epoch (now=0,
    # used in tests/backfill) silently substituted wall-clock and shifted
    # every stagger slot and hot/cold boundary.
    now = time.time() if now is None else now
    by_repo: dict[str, str] = {}
    for fname, repo, _ in configs:
        if repo in by_repo:
            print(f"ALERT: duplicate config for {repo}: {by_repo[repo]} and {fname} — "
                  f"cycling {by_repo[repo]} only (dedupe ALERTS, never silent)")
            continue
        by_repo[repo] = fname
    out = []
    counts = {"hot": 0, "warm": 0, "cold": 0}
    known = _LazyKnownRepos()  # ONE telemetry-tail read per due() call
    for repo, fname in by_repo.items():
        forge_github = next(g for f, r, g in configs if r == repo)
        pushed = (pushed_map or {}).get(repo) if forge_github else None
        tier, reason = classify(repo, forge_github, pushed, now, known_repos=known)
        counts[tier] = counts.get(tier, 0) + 1
        # stagger by a STABLE FULL-RANGE hash (Sol#5: additive ASCII sums
        # cluster real repo names into the same hourly slot)
        import hashlib

        cadence = TIER_CADENCE_S[tier]
        cadence_h = max(1, cadence // 3600)
        phase_h = int(hashlib.sha256(repo.encode()).hexdigest()[:8], 16) % cadence_h if tier != "hot" else 0
        due_now = ((int(now) // 3600) - phase_h) % cadence_h == 0
        if tier == "hot" or due_now:
            out.append(fname)
        if "UNKNOWN" in reason:
            print(f"ALERT: {repo} scheduled {tier}: {reason}")
    print(f"tiers: {counts['hot']}h/{counts['warm']}w/{counts['cold']}c — {len(out)} due")
    return out


def _pool_size(override: int | None, ceiling: int | None, due_files: list[str],
               conc_by_file: dict[str, int]) -> int:
    if override is not None:
        return max(1, min(8, override))
    if ceiling is None:
        try:
            ceiling = int(os.environ.get("FL4WRITE_MAX_POOL", "4"))
        except ValueError:
            ceiling = 4
    ceiling = max(1, min(8, ceiling))
    return max(1, min(ceiling, max((conc_by_file.get(f, 1) for f in due_files), default=1)))


def _scheduler_alerts(output: str) -> list[str]:
    return [line[len("ALERT: "):] for line in output.splitlines() if line.startswith("ALERT: ")]


def main() -> int:
    import argparse
    import contextlib
    import io

    ap = argparse.ArgumentParser()
    ap.add_argument("configs", nargs="+", help="config filenames")
    ap.add_argument("--json", action="store_true", help="emit due list as JSON (legacy)")
    ap.add_argument("--plan", action="store_true",
                    help="ONE envelope {due, alerts, summary, est_cycle_s} — the runner parses this "
                         "ONCE (3 invocations = 3x the probe cost)")
    ap.add_argument("--pool", type=int, default=None,
                    help="explicit worker pool override (1..8); omitted derives from due configs' concurrency capped by --max-pool")
    ap.add_argument("--max-pool", type=int, default=None,
                    help="per-host worker pool ceiling for S5 derivation (1..8, default FL4WRITE_MAX_POOL or 4)")
    args = ap.parse_args()
    from fl4write.config import load_config

    parsed = []
    conc_by_file: dict[str, int] = {}
    alerts: list[str] = []
    parked = 0
    for f in args.configs:
        try:
            c = load_config(f)
            primary = next(b for b in c.forges.values() if b.role == "primary")
            github = forge_urls.is_github_base(primary.api_base)
            if not writeguard.write_allowed(primary.api_base, c.repo):
                # The outbound write guard refuses every mutating call to this
                # target (card t_c7791d3f). Scheduling it would only produce
                # refused writes every cycle, so it leaves the plan — visibly,
                # as one aggregate ALERT, never silently.
                parked += 1
                continue
            parsed.append((f, c.repo, github))
            conc_by_file[f] = c.concurrency
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — a bad config cycles anyway
            alerts.append(
                f"config {f} unparseable ({scrub.redact_credentials(str(exc))[:60]}) — scheduled hot as fallback"
            )
            parsed.append((f, f"__unparsed__{f}", True))
    org_map = _probe_pushed("org", "KyaniteLabs")
    user_map = _probe_pushed("user", "simongonzalezdc")
    # keyed by FULL owner/name — a user fork sharing an org repo's bare name
    # must not overwrite the org timestamp (Sol#10)
    pushed = {}
    for mapping, owner in ((org_map, "KyaniteLabs"), (user_map, "simongonzalezdc")):
        for name, ts in mapping.items():
            pushed[f"{owner}/{name}"] = ts
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        due_files = due(parsed, pushed_map=pushed)
    alerts.extend(_scheduler_alerts(buf.getvalue()))
    summary = next((ln for ln in buf.getvalue().splitlines() if ln.startswith("tiers: ")), "")
    if parked:
        alerts.append(
            f"{parked} config(s) parked by the outbound write guard — primary target "
            f"outside KyaniteLabs (fl4write/writeguard.py); not scheduled"
        )
        summary += f" — {parked} parked (non-allowlisted)"
    pool = _pool_size(args.pool, args.max_pool, due_files, conc_by_file)
    est_cycle_s, p80_s, sample_n = estimate_cycle_s(len(due_files), pool=pool)
    if est_cycle_s > 3600:
        alerts.append(
            f"estimated cycle time {est_cycle_s:.0f}s exceeds 3600s hourly budget "
            f"(due={len(due_files)}, p80={p80_s:.1f}s, pool={pool}, samples={sample_n})"
        )
    if args.plan:
        print(json.dumps({"due": due_files, "alerts": alerts, "summary": summary,
                          "est_cycle_s": est_cycle_s, "pool": pool}))
    elif args.json:
        print(json.dumps(due_files))
    else:
        for a in alerts:
            print(f"ALERT: {a}")
        if summary:
            print(summary)
        for f in due_files:
            print(f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
