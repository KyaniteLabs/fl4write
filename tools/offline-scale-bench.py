#!/usr/bin/env python3
"""Deterministic offline scale benchmark for issue #6 (S1–S4).

Exercises the PRODUCTION scheduler, loader, write guard, static checks and
telemetry writer on the checked-in configs, with every input local and the
network refused. No model, no forge, no credential: the two environment
placeholders the tracked configs expand from are replaced by loopback discard
strings for the duration of the run, and credential-shaped variables are
removed from the process environment while it runs.

What it measures (MEASURED and UNKNOWN are the labels of docs/QUALITY-LOOP.md
"How to read a number"; ESTIMATE and FIXTURE-LIMIT are this bench's own):

  S1  no-starvation bound — the pinned `tiers.due` over hourly cycles on a
      synthetic state fixture: every repo due within cadence + 1 cycle
  S2  envelope SHAPE only — the spec formula applied to measured numbers;
      an ESTIMATE, never a live cycle time
  S3  the `cycle_repo` event shape emitted per repo per cycle (the base
      commit has no emitter; this bench emits it, it does not find it)
  S4  N concurrent telemetry emitters leave exactly N parseable lines

Per-repo offline work is real production code — `load_config` (pydantic
validation) plus `static_checks.scan_text` over the package's own source —
under the runner's pool bound min(nproc, requested, 4). A no-op control runs
through the same dispatch so harness overhead is measured, not assumed.

Every timing here is bound to the fixture host. Nothing in the output is a
statement about live capacity.

Default is safe: `--repo` is required (never guesses a checkout), all writes
land under a scratch HOME and scratch FL4WRITE_TELEMETRY, sockets are
refused, operator state is never read, and no repository name is printed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import io
import json
import logging
import math
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fl4write import forge_urls, static_checks, telemetry, tiers, writeguard  # noqa: E402
from fl4write.config import load_config  # noqa: E402

SCHEMA = "fl4write.offline-scale-bench/v1"
NOW = 1_800_000_000  # fixed epoch: the plan is a pure function of (state, now)
HOUR = 3600
# Inert stand-ins for the two placeholders the tracked configs expand from.
# Port 9 (discard) on loopback: a load-time string, never a destination — the
# network guard refuses every connect regardless.
LOOPBACK_FORGE = "http://127.0.0.1:9/api/v1"
LOOPBACK_MODEL = "http://127.0.0.1:9/v1/chat/completions"
_ENV_OVERRIDDEN = ("HOME", "FL4WRITE_TELEMETRY", "FL4WRITE_FORGEJO_API_BASE", "FL4WRITE_MODEL_ENDPOINT")
_CREDENTIAL_SUFFIXES = ("_TOKEN", "_KEY", "_SECRET", "_PASSWORD")
SHAPES = (("healthy_quiet", 0.55), ("healthy_active", 0.25), ("bootstrap", 0.10), ("corrupt", 0.10))

LIMITATIONS = [
    "FIXTURE-LIMIT: every timing is bound to this host and these fixtures; none is live capacity.",
    "FIXTURE-LIMIT: per-repo work is the offline slice only (config load + static checks + one "
    "telemetry line). The model call, forge I/O and verify-tests that dominate a live cycle are "
    "absent, so live cycle seconds stay UNKNOWN here.",
    "FIXTURE-LIMIT: the pool is a thread pool under the runner's bound; run-cycle.sh uses processes "
    "(xargs -P). Per-unit p50/p95 are sampled under pool contention (GIL waits included); "
    "pool_speedup_s is one serial pool=1 pass divided by the pooled median wall.",
    "FIXTURE-LIMIT: fleet state is synthetic and seeded; the plan is production logic over fixture "
    "state, not over the operator's state directory.",
    "FIXTURE-LIMIT: 2x/4x replicate the 1x entries under suffixed repo names with their own fixture state.",
    "ESTIMATE: the s2_envelope section is arithmetic on measured inputs, by construction.",
    "UNKNOWN: whether the production cron starts cycles late; the jittered S1 replay is a scenario.",
]


class NetworkAttempted(RuntimeError):
    """A production path tried to open a socket under the offline guard."""


@contextlib.contextmanager
def no_network():
    """Refuse every connect; yield a list that records each attempt."""
    attempts: list[str] = []

    def _blocked(what: str):
        def _fn(*_a, **_k):
            attempts.append(what)
            raise NetworkAttempted(f"offline benchmark refused {what}")
        return _fn

    connect, connect_ex, create_connection, getaddrinfo = (
        socket.socket.connect, socket.socket.connect_ex, socket.create_connection, socket.getaddrinfo)
    socket.socket.connect = _blocked("socket.connect")  # type: ignore[method-assign]
    socket.socket.connect_ex = _blocked("socket.connect_ex")  # type: ignore[method-assign]
    socket.create_connection = _blocked("create_connection")  # type: ignore[assignment]
    socket.getaddrinfo = _blocked("getaddrinfo")  # type: ignore[assignment]
    try:
        yield attempts
    finally:
        socket.socket.connect, socket.socket.connect_ex = connect, connect_ex  # type: ignore[method-assign]
        socket.create_connection, socket.getaddrinfo = create_connection, getaddrinfo  # type: ignore[assignment]


class _CountWarnings(logging.Handler):
    """Counts what `fl4write.config` would warn about: unset credential envs."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.count = 0

    def emit(self, record: logging.LogRecord) -> None:
        self.count += 1


@contextlib.contextmanager
def scratch_environment(home: Path):
    """Point HOME, the telemetry sink and the scheduler state dir at `home`;
    replace the config placeholders and drop credential-shaped variables.
    Everything is restored on exit. Yields (state dir, sink, warning counter)."""
    state = home / ".fl4write"
    state.mkdir(parents=True, exist_ok=True)
    sink = state / "telemetry.jsonl"  # the LEGACY_TELEMETRY location, under scratch
    saved_env = {k: os.environ.get(k) for k in _ENV_OVERRIDDEN}
    removed = {k: os.environ.pop(k) for k in list(os.environ)
               if k.upper().endswith(_CREDENTIAL_SUFFIXES)}
    saved_cache = (telemetry._STREAM, telemetry._STREAM_ENV, tiers.STATE_DIR)
    os.environ["HOME"] = str(home)
    os.environ["FL4WRITE_TELEMETRY"] = str(sink)
    os.environ["FL4WRITE_FORGEJO_API_BASE"] = LOOPBACK_FORGE
    os.environ["FL4WRITE_MODEL_ENDPOINT"] = LOOPBACK_MODEL
    telemetry._STREAM = None
    telemetry._STREAM_ENV = None
    tiers.STATE_DIR = state
    counter = _CountWarnings()
    cfg_log = logging.getLogger("fl4write.config")
    old_level, old_prop = cfg_log.level, cfg_log.propagate
    cfg_log.addHandler(counter)
    cfg_log.setLevel(logging.WARNING)
    cfg_log.propagate = False
    try:
        yield state, sink, counter
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)  # fl4write: allow-MP1: os.environ.pop restores str keys captured from os.environ with None default
            else:
                os.environ[k] = v
        with contextlib.suppress(OSError):  # a cleanup must never replace the in-flight exception
            os.environ.update(removed)
        telemetry._STREAM, telemetry._STREAM_ENV, tiers.STATE_DIR = saved_cache
        cfg_log.removeHandler(counter)
        cfg_log.setLevel(old_level)
        cfg_log.propagate = old_prop


def _point_sink(path: Path) -> None:
    os.environ["FL4WRITE_TELEMETRY"] = str(path)
    telemetry._STREAM = None
    telemetry._STREAM_ENV = None


def load_fleet(repo_root: Path) -> list[dict[str, Any]]:
    """The exact prologue of tiers.main(): load_config, primary binding, the
    GitHub predicate, the write guard. Unparseable configs are kept the way
    the runner keeps them (scheduled hot as a fallback) and counted. Only the
    exception TYPE is recorded — never the message."""
    entries: list[dict[str, Any]] = []
    # The runner's `*.fl4write.yaml` shell glob skips dotfiles; pathlib's does
    # not, so skip them here too (.gate-schema-v3.fl4write.yaml is not a repo).
    for path in sorted(p for p in repo_root.glob("*.fl4write.yaml") if not p.name.startswith(".")):
        try:
            cfg = load_config(path)
            primary = next(b for b in cfg.forges.values() if b.role == "primary")
            github = forge_urls.is_github_base(primary.api_base)
            entries.append({"path": path, "file": path.name, "repo": cfg.repo, "github": github,
                            "write_allowed": writeguard.write_allowed(primary.api_base, cfg.repo),
                            "ok": True})
        except Exception as exc:  # noqa: BLE001 — a bad config is a datum, not a crash  # fl4write: allow-MP1: a benchmark records bad configs
            entries.append({"path": path, "file": path.name, "repo": f"__unparsed__{path.name}",
                            "github": True, "write_allowed": True, "ok": False,
                            "error": type(exc).__name__})
    return entries


def seed_state(state: Path, entries: list[dict[str, Any]], now: float, seed: int) -> dict[str, int]:
    """Write fixture state files for every loadable entry by seeded shape.
    Returns the per-shape counts. An unparseable config gets no state file —
    the CLI fails before it could write one — so it stays a hot fallback.
    Nothing here is read from the operator's state dir."""
    for old in state.glob("*.state.json"):
        old.unlink()
    entries = [e for e in entries if e["ok"]]
    rng = random.Random(seed)
    order = list(range(len(entries)))
    rng.shuffle(order)
    shapes: dict[int, str] = {}
    cursor = 0
    for name, share in SHAPES:
        take = len(entries) if name == SHAPES[-1][0] else cursor + round(len(entries) * share)
        for i in order[cursor:take]:
            shapes[i] = name
        cursor = take
    iso = datetime.fromtimestamp(now - HOUR, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    counts: dict[str, int] = {}
    for i, e in enumerate(entries):
        shape = shapes[i]
        counts[shape] = counts.get(shape, 0) + 1
        if shape == "bootstrap":
            continue
        target = state / f"{e['repo'].replace('/', '__')}.state.json"
        if shape == "corrupt":
            target.write_text("{torn", encoding="utf-8")
        elif shape == "healthy_quiet":
            target.write_text('{"version": 1, "prs": {}}', encoding="utf-8")
        else:
            target.write_text(json.dumps(
                {"version": 1, "prs": {"7": {"last_reviewed_sha": "x"}}, "merged_since": iso}),
                encoding="utf-8")
    return counts


def _pushed_fixture(entries: list[dict[str, Any]], state: Path) -> dict[str, float]:
    """Stands in for the two forge probes (which are network): {owner/name:
    seconds since the last push}. Ages, not epochs, so a repo's tier stays
    put while the replayed clock moves; the 1 h / 30 d figures match the
    classifier's hot and cold borders with room to spare."""
    ages: dict[str, float] = {}
    for e in entries:
        if not e["github"] or not e["ok"]:
            continue
        target = state / f"{e['repo'].replace('/', '__')}.state.json"
        try:
            body = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        ages[e["repo"]] = HOUR if body.get("prs") else 30 * 86400
    return ages


def _pushed_at(ages: dict[str, float], now: float) -> dict[str, float]:
    """The {owner/name: pushed_epoch} mapping `_probe_pushed` would return,
    as of `now`."""
    return {repo: now - age for repo, age in ages.items()}


def scale_entries(base: list[dict[str, Any]], scale: int, duplicates: int) -> list[dict[str, Any]]:
    """1x is the live fleet; 2x/4x add suffixed replicas of each entry."""
    out = [dict(e) for e in base]
    for k in range(1, scale):
        for e in base:
            owner, _, name = e["repo"].partition("/")
            out.append({**e, "file": f"{e['file']}#{k}", "repo": f"{owner}/{name[:58]}-s{k}"})
    for d in range(duplicates):
        if base:
            first = base[d % len(base)]
            out.append({**first, "file": f"{first['file']}#dup{d}"})
    return out


def plan_input(entries: list[dict[str, Any]]) -> tuple[list[tuple[str, str, bool]], int]:
    """(configs for tiers.due, parked count) — the runner's split."""
    parsed = [(e["file"], e["repo"], e["github"]) for e in entries if e["write_allowed"]]
    return parsed, sum(1 for e in entries if not e["write_allowed"])


def plan_once(parsed: list[tuple[str, str, bool]], pushed: dict[str, float], now: float) -> dict[str, Any]:
    buf = io.StringIO()
    t0 = time.perf_counter()
    with contextlib.redirect_stdout(buf):
        due_files = tiers.due(parsed, now=now, pushed_map=pushed)
    alerts = [ln for ln in buf.getvalue().splitlines() if ln.startswith("ALERT: ")]
    return {"due": due_files, "plan_latency_s": time.perf_counter() - t0, "alerts": len(alerts),
            "duplicate_alerts": sum("duplicate config" in a for a in alerts),
            "unknown_alerts": sum("UNKNOWN" in a for a in alerts)}


def _tier_of(entry: dict[str, Any], ages: dict[str, float], now: float) -> str:
    pushed_epoch = now - ages[entry["repo"]] if entry["github"] and entry["repo"] in ages else None
    return tiers.classify(entry["repo"], entry["github"], pushed_epoch, now, known_repos=frozenset())[0]


def s1_no_starvation(parsed, ages, entries, now: float, hours: int, jitter_s: int, seed: int,
                     late: list[int] | None = None) -> dict[str, Any]:
    """Replay `hours` hourly cycles through the production planner and record
    each repo's largest gap between consecutive due occurrences. Cycles start
    on the hour, or up to `jitter_s` late under a seeded schedule; `late`
    overrides the schedule (tests pin the window-skip case with it)."""
    if late is None:
        rng = random.Random(seed)
        late = [rng.randrange(jitter_s + 1) if jitter_s else 0 for _ in range(hours + 1)]
    repo_of = {e["file"]: e["repo"] for e in entries}
    last: dict[str, float] = {}
    gap: dict[str, float] = {}
    for k in range(hours + 1):
        t = now + k * HOUR + late[k]
        for fname in plan_once(parsed, _pushed_at(ages, t), t)["due"]:
            repo = repo_of[fname]
            if repo in last:
                gap[repo] = max(gap.get(repo, 0.0), t - last[repo])
            last[repo] = t
    tier_of_repo = {e["repo"]: _tier_of(e, ages, now) for e in entries}
    by_tier: dict[str, Any] = {}
    for tier, cadence in tiers.TIER_CADENCE_S.items():
        repos = {r for r, tr in tier_of_repo.items() if tr == tier}
        gaps = [g for r, g in gap.items() if r in repos]
        by_tier[tier] = {"repos": len(repos), "never_due": len(repos - last.keys()),
                         "max_gap_s": max(gaps) if gaps else None, "bound_s": cadence + HOUR,
                         "violations": sum(1 for g in gaps if g > cadence + HOUR)}
    return {"hours": hours, "jitter_s": jitter_s, "cycles": hours + 1, "by_tier": by_tier,
            "violations": sum(v["violations"] for v in by_tier.values()),
            "never_due": sum(v["never_due"] for v in by_tier.values())}


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def _dispatch(items: list[Any], pool: int, unit) -> tuple[float, list[float]]:
    wall0 = time.perf_counter()
    if pool <= 1:
        lat = [unit(it) for it in items]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=pool) as ex:
            lat = list(ex.map(unit, items))
    return time.perf_counter() - wall0, lat


def run_workload(due_entries: list[dict[str, Any]], pool: int, repeats: int, work, serial_work) -> dict[str, Any]:
    """Due entries through the bounded pool `repeats` times. Two controls run
    through the same dispatch: a no-op unit (harness overhead) and ONE serial
    pass at pool=1 with `serial_work` (the baseline the pool is compared
    against; it does not emit, so S3 counts stay exact). Per-unit latencies
    are sampled under pool contention, so they are not a speedup measure;
    `pool_speedup_s` is serial wall ÷ pooled wall."""
    def run(unit, workers, n):
        walls, lat = [], []
        for _ in range(n):
            w, sampled = _dispatch(due_entries, workers, unit)
            walls.append(w)
            lat.extend(sampled)
        return {"wall_s_median": sorted(walls)[len(walls) // 2], "wall_s_all": walls,
                "p50_s": _pct(lat, 0.50), "p80_s": _pct(lat, 0.80), "p95_s": _pct(lat, 0.95),
                "max_s": max(lat) if lat else None,
                "throughput_repos_s": (len(lat) / sum(walls)) if sum(walls) else None,
                "sum_unit_latency_s": sum(lat)}
    measured = run(work, pool, repeats)
    measured["control"] = run(_noop, pool, repeats)
    if pool > 1 and due_entries:
        measured["serial_wall_s"] = run(serial_work, 1, 1)["wall_s_median"]
        measured["pool_speedup_s"] = measured["serial_wall_s"] / measured["wall_s_median"]
    else:
        measured["serial_wall_s"], measured["pool_speedup_s"] = None, None
    return measured


def make_work(paths: dict[str, Path], scan_texts: list[tuple[str, str]], stats: dict[str, int],
              *, emit: bool = True) -> Any:
    """The per-repo offline unit: production loader + production static checks
    + (emit=True) the S3 `cycle_repo` event shape. A config the loader refuses
    is a failed cycle (ok=False), counted, never a crash — as the runner
    would see it."""
    lock = threading.Lock()

    def work(entry: dict[str, Any]) -> float:
        t0 = time.perf_counter()
        ok, findings = True, 0
        try:
            load_config(paths[entry["file"].split("#", 1)[0]])
        except Exception:  # noqa: BLE001 — recorded as a failed cycle below  # fl4write: allow-MP1: a benchmark records failed cycles
            ok = False
        findings = sum(len(static_checks.scan_text(text, rel)) for text, rel in scan_texts)
        elapsed = time.perf_counter() - t0
        if emit:
            telemetry.emit("cycle_repo", repo=entry["repo"], duration_s=round(elapsed, 6),
                           findings=findings if ok else -1, ok=ok)
        if not ok:
            with lock:
                stats["failed_cycles"] += 1
        return time.perf_counter() - t0
    return work


def _noop(_entry: dict[str, Any]) -> float:
    return 0.0


def scan_fixture(repo_root: Path, files: int) -> list[tuple[str, str]]:
    """The package's own source as scan input: the `files` largest modules,
    real code, deterministic order."""
    pkg = repo_root / "fl4write"
    ranked = sorted(pkg.glob("*.py"), key=lambda p: (-p.stat().st_size, p.name))
    return [(p.read_text(encoding="utf-8"), f"fl4write/{p.name}") for p in ranked[:files]]


def _parse_lines(path: Path) -> tuple[int, int, list[str]]:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    repos, ok = [], 0
    for ln in lines:
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if isinstance(ev, dict) and ev.get("kind") == "cycle_repo":
            ok += 1
            repos.append(str(ev.get("repo")))
    return len(lines), ok, repos


def s4_threads(scratch: Path, emitters: int, trials: int) -> dict[str, Any]:
    """N threads emit one `cycle_repo` each behind a barrier; a trial passes
    when the file holds exactly N lines, all parseable, all distinct."""
    passed, bad = 0, []
    for trial in range(trials):
        path = scratch / f"s4-threads-{trial}.jsonl"
        _point_sink(path)
        barrier = threading.Barrier(emitters)
        expected = [f"acme/s4-t{trial}-{i}" for i in range(emitters)]

        def one(repo: str, barrier: threading.Barrier = barrier) -> None:
            barrier.wait()
            telemetry.emit("cycle_repo", repo=repo, duration_s=0.0, findings=0, ok=True)

        with concurrent.futures.ThreadPoolExecutor(max_workers=emitters) as ex:
            list(ex.map(one, expected))
        total, ok, repos = _parse_lines(path)
        if total == emitters and ok == emitters and sorted(repos) == sorted(expected):
            passed += 1
        else:
            bad.append({"trial": trial, "lines": total, "parseable": ok})
    return {"emitters": emitters, "trials": trials, "passed": passed, "failed_trials": bad}


_EMIT_SNIPPET = r'''
import socket, sys, time
sys.path.insert(0, sys.argv[1])
def _blocked(*a, **k):
    raise RuntimeError("offline benchmark: network refused")
socket.socket.connect = _blocked
socket.create_connection = _blocked
socket.getaddrinfo = _blocked
from fl4write import telemetry
target = float(sys.argv[3])
while time.time() < target:
    time.sleep(0.001)
telemetry.emit("cycle_repo", repo=sys.argv[2], duration_s=0.0, findings=0, ok=True)
'''


def s4_processes(scratch: Path, repo_root: Path, emitters: int, trials: int) -> dict[str, Any]:
    """The runner's real shape — separate processes — each waiting for one
    shared start instant so the appends collide."""
    passed, bad = 0, []
    for trial in range(trials):
        path = scratch / f"s4-procs-{trial}.jsonl"
        expected = [f"acme/s4-p{trial}-{i}" for i in range(emitters)]
        env = {k: v for k, v in os.environ.items() if not k.upper().endswith(_CREDENTIAL_SUFFIXES)}
        env.update({"HOME": str(scratch), "FL4WRITE_TELEMETRY": str(path)})
        start = time.time() + 1.0
        procs = [subprocess.Popen([sys.executable, "-c", _EMIT_SNIPPET, str(repo_root), repo, repr(start)],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                 for repo in expected]
        for p in procs:
            p.wait(timeout=30)
        total, ok, repos = _parse_lines(path)
        if total == emitters and ok == emitters and sorted(repos) == sorted(expected):
            passed += 1
        else:
            bad.append({"trial": trial, "lines": total, "parseable": ok,
                        "returncodes": [p.returncode for p in procs]})
    return {"emitters": emitters, "trials": trials, "passed": passed, "failed_trials": bad}


def _report_header(args: argparse.Namespace, pool: int) -> dict[str, Any]:
    """The report's fixed part: labels, host, arguments and limitations. No paths."""
    return {
        "schema": SCHEMA,
        "labels": {"MEASURED": "computed offline by production code on fixtures; no model called",
                   "ESTIMATE": "arithmetic on measured inputs; not a live cycle number",
                   "FIXTURE-LIMIT": "bound to this host and these fixtures; no claim of live capacity"},
        "host": {"python": platform.python_version(), "machine": platform.machine(),
                 "cpu_count": os.cpu_count(), "pool": pool, "pool_bound": "min(nproc, requested, 4)"},
        "args": {k: (list(v) if isinstance(v, tuple) else v) for k, v in vars(args).items()
                 if k not in {"repo", "scratch", "out", "quick", "strict"}},
        "limitations": LIMITATIONS,
        "scales": {},
    }


def _fleet_counts(base: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "configs": len(base), "unparseable": sum(1 for e in base if not e["ok"]),
        "github_primary": sum(1 for e in base if e["ok"] and e["github"]),
        "forgejo_primary": sum(1 for e in base if e["ok"] and not e["github"]),
        "parked_by_write_guard": sum(1 for e in base if not e["write_allowed"]),
    }


def _measure_fleet(report: dict[str, Any], repo_root: Path, home: Path, scan_files: int
                   ) -> tuple[list[dict[str, Any]], dict[str, Path], list[tuple[str, str]], int]:
    """The fleet prologue and the work unit, under a scratch HOME.
    Returns (fleet entries, config paths, scan texts, loader warning count)."""
    with scratch_environment(home) as (_state, _sink, warnings):
        base = load_fleet(repo_root)
        paths = {e["file"]: e["path"] for e in base}
        scan = scan_fixture(repo_root, scan_files)
    report["fleet"] = _fleet_counts(base)
    report["work_unit"] = {"scan_files": len(scan), "scan_bytes": sum(len(t) for t, _ in scan),
                           "static_findings_per_unit": sum(
                               len(static_checks.scan_text(t, r)) for t, r in scan)}
    return base, paths, scan, warnings.count


def _s1_replays(parsed, ages, scheduled, args: argparse.Namespace) -> dict[str, Any]:
    return {
        "on_the_hour": s1_no_starvation(parsed, ages, scheduled, NOW, args.s1_hours, 0, args.seed),
        f"start_jitter_{args.s1_jitter_s}s": s1_no_starvation(
            parsed, ages, scheduled, NOW, args.s1_hours, args.s1_jitter_s, args.seed + 1),
    }


def _measure_scale(report: dict[str, Any], root: Path, base, paths, scan, scale: int, args: argparse.Namespace,
                   pool: int, top_scale: int) -> int:
    """One scale under its own scratch HOME. Returns the loader's warning count."""
    home = root / f"scale-{scale}" / "home"
    with scratch_environment(home) as (state, sink, warnings):
        entries = scale_entries(base, scale, args.duplicates)
        shapes = seed_state(state, entries, NOW, args.seed * 100 + scale)
        ages = _pushed_fixture(entries, state)
        pushed = _pushed_at(ages, NOW)
        parsed, parked = plan_input(entries)
        plans = [plan_once(parsed, pushed, NOW) for _ in range(args.plan_repeats)]
        sink.unlink(missing_ok=True)  # the work phase starts from an empty stream
        by_file = {e["file"]: e for e in entries}
        due_entries = [by_file[f] for f in plans[0]["due"]]
        scheduled = [e for e in entries if e["write_allowed"]]
        result: dict[str, Any] = {
            "scale": scale, "configs": len(entries), "shapes": shapes,
            "tiers": {t: sum(1 for e in scheduled if _tier_of(e, ages, NOW) == t)
                      for t in tiers.TIER_CADENCE_S},
            "parked": parked, "due": len(due_entries),
            "duplicate_alerts": plans[0]["duplicate_alerts"],
            "unknown_alerts": plans[0]["unknown_alerts"],
            "plan_latency_p50_s": _pct([p["plan_latency_s"] for p in plans], 0.50),
            "plan_latency_max_s": max(p["plan_latency_s"] for p in plans),
        }
        # S1 replays BEFORE any work runs: planning is derived-only,
        # so with an empty telemetry stream the planner's view of
        # the fleet is exactly the fixture's. (After a cycle, the
        # stream names the repos it scheduled — a bootstrap repo
        # with no state file then reads as UNKNOWN/warm, by design.)
        if scale == top_scale:
            result["s1"] = _s1_replays(parsed, ages, scheduled, args)
        stats = {"failed_cycles": 0}
        work = make_work(paths, scan, stats)
        result["workload"] = run_workload(due_entries, pool, args.repeats, work,
                                          make_work(paths, scan, {"failed_cycles": 0}, emit=False))
        result["control"] = result["workload"].pop("control")
        result["failed_cycles"] = stats["failed_cycles"]
        lines, parseable, _ = _parse_lines(sink)
        result["s3_cycle_repo_events"] = {"emitted": len(due_entries) * args.repeats,
                                          "lines": lines, "parseable": parseable}
        report["scales"][str(scale)] = result
        return warnings.count


def _s2_envelope(report: dict[str, Any], scales: tuple[int, ...], pool: int) -> dict[str, Any]:
    """The spec's formula over measured inputs: the SHAPE of S2, not S2."""
    def offline_p80_s(scale: int) -> float:
        return report["scales"][str(scale)]["workload"]["p80_s"] or 0.0

    due = {str(s): report["scales"][str(s)]["due"] for s in scales}
    return {
        "label": "ESTIMATE",
        "formula": "sum(due) * p80 cycle seconds / pool; alert above 3600; 900 while unknown",
        "from_measured_offline_p80": {str(s): due[str(s)] * offline_p80_s(s) / pool for s in scales},
        "while_unknown_900": {str(s): due[str(s)] * 900 / pool for s in scales},
        "alert_gt_3600": {str(s): due[str(s)] * 900 / pool > HOUR for s in scales},
        "note": "The 900 variant is the spec's placeholder arithmetic, not a measurement.",
    }


def _verdict(report: dict[str, Any], top: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    return {
        "s1_violations_on_the_hour": top["s1"]["on_the_hour"]["violations"],
        "s1_violations_jittered": top["s1"][f"start_jitter_{args.s1_jitter_s}s"]["violations"],
        "s4_threads_passed": report["s4"]["threads"]["passed"] == args.s4_trials,
        "s4_processes_passed": report["s4"]["processes"]["passed"] == args.s4_proc_trials,
        "network_attempts": report["network_attempts"],
        "unparseable_configs": report["fleet"]["unparseable"],
    }


def run(args: argparse.Namespace) -> dict[str, Any]:
    repo_root = Path(args.repo).resolve()
    if not repo_root.is_dir():
        raise SystemExit(f"--repo {repo_root} is not a directory")
    cleanup = args.scratch is None
    root = (Path(tempfile.mkdtemp(prefix="fl4write-offline-scale-")) if cleanup
            else Path(args.scratch).resolve())
    root.mkdir(parents=True, exist_ok=True)
    pool = max(1, min(os.cpu_count() or 4, args.pool_requested, 4))  # run-cycle.sh's bound
    scales = tuple(args.scales)
    report: dict[str, Any] = _report_header(args, pool)
    try:
        with no_network() as attempts:
            base, paths, scan, warnings_total = _measure_fleet(report, repo_root, root / "fleet" / "home",
                                                               args.scan_files)
            for scale in scales:
                warnings_total += _measure_scale(report, root, base, paths, scan, scale, args, pool, max(scales))
            report["credential_env_warnings"] = warnings_total
            with scratch_environment(root / "s4" / "home"):
                report["s4"] = {"threads": s4_threads(root, args.emitters, args.s4_trials),
                                "processes": s4_processes(root, repo_root, args.emitters, args.s4_proc_trials)}
            report["network_attempts"] = len(attempts)
    finally:
        if cleanup:
            shutil.rmtree(root, ignore_errors=True)
    top = report["scales"][str(max(scales))]
    report["s2_envelope"] = _s2_envelope(report, scales, pool)
    report["verdict"] = _verdict(report, top, args)
    return report


def _apply_quick(args: argparse.Namespace) -> None:
    args.scales = (1,)
    args.repeats = 1
    args.plan_repeats = 1
    args.s1_hours = 48
    args.s4_trials = 2
    args.s4_proc_trials = 1
    args.scan_files = 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="offline-scale-bench", description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", required=True, help="checkout root holding *.fl4write.yaml (the runner's glob)")
    ap.add_argument("--out", help="write the JSON report here (default: stdout only)")
    ap.add_argument("--scratch", help="keep scratch HOMEs under this directory (default: temp dir, removed)")
    ap.add_argument("--scales", type=int, nargs="+", default=(1, 2, 4), choices=(1, 2, 4))
    ap.add_argument("--pool-requested", type=int, default=4, help="mirrors FL4WRITE_POOL; still capped at 4")
    ap.add_argument("--repeats", type=int, default=3, help="workload repeats per scale (median wall reported)")
    ap.add_argument("--plan-repeats", type=int, default=5)
    ap.add_argument("--scan-files", type=int, default=2, help="package source files scanned per repo unit")
    ap.add_argument("--duplicates", type=int, default=1, help="duplicate configs to plant (ALERT path)")
    ap.add_argument("--seed", type=int, default=6)
    ap.add_argument("--s1-hours", type=int, default=168)
    ap.add_argument("--s1-jitter-s", type=int, default=300, help="also replay cycles starting up to this late")
    ap.add_argument("--emitters", type=int, default=8)
    ap.add_argument("--s4-trials", type=int, default=20, help="thread-emitter trials")
    ap.add_argument("--s4-proc-trials", type=int, default=5, help="process-emitter trials")
    ap.add_argument("--quick", action="store_true", help="tiny bounded run (tests / smoke)")
    ap.add_argument("--strict", action="store_true", help="exit 2 when a check fails")
    return ap


def _summary(report: dict[str, Any]) -> str:
    v, f = report["verdict"], report["fleet"]
    out = [f"fleet {f['configs']} configs ({f['unparseable']} unparseable, {f['parked_by_write_guard']} parked) | "
           f"pool {report['host']['pool']} of {report['host']['cpu_count']} cpus | "
           f"S1 violations on-the-hour={v['s1_violations_on_the_hour']} "
           f"jittered={v['s1_violations_jittered']} | "
           f"S4 threads {report['s4']['threads']['passed']}/{report['s4']['threads']['trials']} "
           f"processes {report['s4']['processes']['passed']}/{report['s4']['processes']['trials']} | "
           f"network attempts {report['network_attempts']}"]
    for s, r in report["scales"].items():
        w, c = r["workload"], r["control"]
        thr = f"{w['throughput_repos_s']:.0f}" if w["throughput_repos_s"] else "n/a"
        spd = f"pool speedup {w['pool_speedup_s']:.2f}x" if w["pool_speedup_s"] else "pool speedup n/a"
        out.append(f"  {s}x: due {r['due']}/{r['configs']} | plan p50 {(r['plan_latency_p50_s'] or 0) * 1e3:.2f} ms | "
                   f"work p50 {(w['p50_s'] or 0) * 1e3:.1f} ms p95 {(w['p95_s'] or 0) * 1e3:.1f} ms "
                   f"wall {w['wall_s_median']:.3f} s | {spd} | control wall {c['wall_s_median']:.4f} s | {thr} repos/s")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.quick:
        _apply_quick(args)
    report = run(args)
    if args.out:
        tmp = Path(args.out).with_name(Path(args.out).name + ".tmp")
        tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, args.out)  # atomic: a half-written report is worse than none
        print(_summary(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    if args.strict:
        v = report["verdict"]
        ok = (v["s1_violations_on_the_hour"] == 0 and v["s4_threads_passed"] and v["s4_processes_passed"]
              and v["network_attempts"] == 0)
        return 0 if ok else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
