#!/usr/bin/env python3
"""Diff-scoped security mutation gate for PRs touching protected modules."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PROTECTED_MUTATION_TARGETS: frozenset[str] = frozenset({
    "fl4write/gatekeeper.py",
    "fl4write/writeguard.py",
    "fl4write/mergepolicy.py",
    "fl4write/junit_parse.py",
    "fl4write/config_trust.py",
    "fl4write/http_client.py",
    "fl4write/analyzer_gates.py",
    "fl4write/static_checks.py",
})
MIN_MUTATION_SCORE = 99.0


def changed_security_files(changed_paths: list[str]) -> list[str]:
    return sorted(p for p in changed_paths if p in PROTECTED_MUTATION_TARGETS)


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run mutmut when protected security modules changed.")
    parser.add_argument("--base", required=True, help="Git base ref for diff")
    parser.add_argument("--check-only", action="store_true", help="Report whether protected modules changed (no run)")
    parser.add_argument("--dry-run", action="store_true", help="Skip executing mutmut even when targets changed")
    args = parser.parse_args(argv)
    try:
        hits = changed_security_files(_git_changed_files(args.base))
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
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
    print("diff-mutmut: running mutmut for " + ",".join(hits))
    subprocess.run(["mutmut", "run"], check=True)
    subprocess.run(["mutmut", "export-cicd-stats"], check=True)
    score, killed, survived, timeout = _evaluate_stats(Path("mutants/mutmut-cicd-stats.json"))
    print(f"diff-mutmut evidence: {score:.1f}% ({killed} killed, {survived} survived, {timeout} timeout)")
    if score < MIN_MUTATION_SCORE:
        print(f"diff-mutmut FAIL: {score:.1f}% < {MIN_MUTATION_SCORE:.1f}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
