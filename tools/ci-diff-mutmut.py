#!/usr/bin/env python3
"""Per-module security mutation ratchet sourced directly from pyproject.toml."""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from fl4write.telemetry import TelemetryCustodyError
from fl4write.writeguard import OutOfBoundsWrite

GATEKEEPER_MODULE = "fl4write/gatekeeper.py"
GATEKEEPER_MIN_SCORE = 99.0
TOLERANCE = 1.0
DEFAULT_BASELINE = Path("tools/ci-mutation-baseline.json")
DEFAULT_SUMMARY = Path("mutants/mutmut-summary.json")


def load_only_mutate_patterns(pyproject_path: Path = Path("pyproject.toml")) -> tuple[str, ...]:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    pats = data.get("tool", {}).get("mutmut", {}).get("only_mutate", [])
    return tuple(str(p) for p in pats)


def changed_security_files(
    changed_paths: list[str],
    patterns: tuple[str, ...] | None = None,
    *,
    pyproject_path: Path = Path("pyproject.toml"),
) -> list[str]:
    pats = load_only_mutate_patterns(pyproject_path) if patterns is None else patterns
    return sorted(
        p for p in changed_paths
        if p.startswith("fl4write/") and any(fnmatch.fnmatch(p, pat) for pat in pats)
    )


def all_security_files(
    pyproject_path: Path = Path("pyproject.toml"),
    fl4write_dir: Path = Path("fl4write"),
) -> list[str]:
    candidates = [f"fl4write/{p.name}" for p in sorted(fl4write_dir.glob("*.py"))]
    return changed_security_files(candidates, pyproject_path=pyproject_path)


def _git_changed_files(base: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...HEAD"],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed for base {base!r}: {proc.stderr.strip()[:200]}")
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _evaluate_stats(stats_path: Path) -> tuple[float, int, int, int]:
    stats = json.loads(stats_path.read_text(encoding="utf-8"))
    killed = int(stats["killed"])
    survived = int(stats["survived"])
    timeout = int(stats["timeout"])
    decided = killed + survived + timeout
    score = (100.0 * killed / decided) if decided else 0.0
    return score, killed, survived, timeout


def _floor_for(rel: str, baseline_modules: dict[str, float]) -> float:
    if rel == GATEKEEPER_MODULE:
        recorded = baseline_modules.get(rel)
        if recorded is None:
            return GATEKEEPER_MIN_SCORE
        return max(GATEKEEPER_MIN_SCORE, round(float(recorded) - TOLERANCE, 1))
    if rel not in baseline_modules:
        raise KeyError(f"missing mutation baseline for {rel}")
    return max(0.0, round(float(baseline_modules[rel]) - TOLERANCE, 1))


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".mut-base.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _run_selector(selector: str, floor: float | None, label: str) -> dict[str, Any]:
    shutil.rmtree(Path("mutants"), ignore_errors=True)
    subprocess.run(["mutmut", "run", selector], check=True)
    subprocess.run(["mutmut", "export-cicd-stats"], check=True)
    score, killed, survived, timeout = _evaluate_stats(Path("mutants/mutmut-cicd-stats.json"))
    rounded = round(score, 1)
    passed = True if floor is None else rounded >= floor
    print(f"diff-mutmut evidence [{label}]: {rounded:.1f}% ({killed} killed, {survived} survived, {timeout} timeout)")
    if not passed and floor is not None:
        print(f"diff-mutmut FAIL [{label}]: {rounded:.1f}% < {floor:.1f}%", file=sys.stderr)
    return {
        "module": label,
        "score": rounded,
        "killed": killed,
        "survived": survived,
        "timeout": timeout,
        "floor": floor,
        "passed": passed,
    }


def _load_baseline_modules(path: Path) -> dict[str, float]:
    data = json.loads(path.read_text(encoding="utf-8"))
    modules = data.get("modules")
    if not isinstance(modules, dict):
        raise ValueError(f"baseline {path} missing 'modules' object")
    return {str(k): float(v) for k, v in modules.items()}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run mutmut ratchet on protected security modules.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--base", help="Git base ref for diff-scoped PR checks")
    group.add_argument("--all", action="store_true", help="Run all protected security modules")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE, help="Measured baseline JSON path")
    parser.add_argument("--write", action="store_true", help="Stamp measured per-module scores into baseline JSON")
    parser.add_argument("--summary-out", type=Path, default=DEFAULT_SUMMARY, help="Consolidated JSON summary output")
    parser.add_argument("--check-only", action="store_true", help="Report matching target modules without running")
    parser.add_argument("--dry-run", action="store_true", help="Skip executing mutmut even when targets match")
    return parser


def _write_summary(summary_out: Path, results: list[dict[str, Any]]) -> None:
    payload = {
        "tolerance": TOLERANCE,
        "gatekeeper_min_score": GATEKEEPER_MIN_SCORE,
        "modules": results,
    }
    _atomic_write_json(summary_out, payload)


def _execute(
    hits: list[str],
    baseline_path: Path,
    *,
    write: bool,
    summary_out: Path,
) -> int:
    floors: dict[str, float | None] = {}
    if write:
        floors = {rel: (GATEKEEPER_MIN_SCORE if rel == GATEKEEPER_MODULE else None) for rel in hits}
    else:
        baseline_modules = _load_baseline_modules(baseline_path)
        floors = {rel: _floor_for(rel, baseline_modules) for rel in hits}
    results: list[dict[str, Any]] = []
    for rel in hits:
        stem = Path(rel).stem
        results.append(_run_selector(f"fl4write.{stem}.*", floors[rel], rel))
    _write_summary(summary_out, results)
    if write:
        existing: dict[str, float] = {}
        if baseline_path.is_file():
            existing = _load_baseline_modules(baseline_path)
        for item in results:
            existing[str(item["module"])] = float(item["score"])
        _atomic_write_json(baseline_path, {
            "tolerance": TOLERANCE,
            "gatekeeper_min_score": GATEKEEPER_MIN_SCORE,
            "modules": dict(sorted(existing.items())),
        })
    return 0 if all(bool(item["passed"]) for item in results) else 1


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        hits = all_security_files() if args.all else changed_security_files(_git_changed_files(args.base))
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise  # the law: these propagate as themselves, never reported as a tool error
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
        print(f"diff-mutmut ERROR: {exc}", file=sys.stderr)
        return 1
    if args.check_only:
        print(f"changed={len(hits)}")
        if hits:
            print("targets=" + ",".join(hits))
        return 0
    if not hits:
        print("diff-mutmut: skipped (no protected security modules changed)")
        return 0
    if args.dry_run:
        print("diff-mutmut: dry-run targets=" + ",".join(hits))
        return 0
    try:
        return _execute(hits, args.baseline, write=args.write, summary_out=args.summary_out)
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise  # the law: these propagate as themselves, never reported as a tool error
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, RuntimeError) as exc:
        print(f"diff-mutmut ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
