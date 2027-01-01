#!/usr/bin/env python3
"""Bidirectional coverage ratchet and PR diff-coverage gate."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PROTECTED_SECURITY_MODULES: tuple[str, ...] = (
    "fl4write/writeguard.py",
    "fl4write/config_trust.py",
    "fl4write/http_client.py",
    "fl4write/scrub.py",
    "fl4write/mergepolicy.py",
    "fl4write/gatekeeper.py",
    "fl4write/analyzer_gates.py",
    "fl4write/junit_parse.py",
    "fl4write/static_checks.py",
    "fl4write/static_checks_ast.py",
    "fl4write/static_checks_mp1.py",
    "fl4write/config_law.py",
    "fl4write/comorbidity.py",
)
TOLERANCE = 0.15
DIFF_OVERALL_FLOOR = 85.0
DIFF_OVERALL_MIN_LINES = 10
DIFF_SECURITY_FLOOR = 90.0
DIFF_SECURITY_MIN_LINES = 5
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _norm_rel(raw: str) -> str:
    posix = raw.replace("\\", "/")
    idx = posix.find("fl4write/")
    return posix[idx:] if idx >= 0 else posix


def summarize_coverage(cov_data: dict[str, Any]) -> dict[str, Any]:
    """Extract overall percent and minimum protected-security-module percent."""
    overall = round(float(cov_data["totals"]["percent_covered"]), 2)
    by_rel: dict[str, float] = {}
    for raw_path, entry in cov_data.get("files", {}).items():
        by_rel[_norm_rel(raw_path)] = float(entry["summary"]["percent_covered"])
    sec_vals = {m: round(by_rel[m], 2) for m in PROTECTED_SECURITY_MODULES if m in by_rel}
    missing = [m for m in PROTECTED_SECURITY_MODULES if m not in by_rel]
    if missing:
        raise ValueError(f"missing protected modules in coverage JSON: {missing}")
    sec_min = min(sec_vals.values())
    return {
        "overall_pct": overall,
        "security_min_pct": round(sec_min, 2),
        "security_modules": sec_vals,
    }


def compare_baseline(measured: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Fail on regression OR unrecorded improvement (monotonic ceiling)."""
    problems: list[str] = []
    for key in ("overall_pct", "security_min_pct"):
        if key not in baseline:
            problems.append(f"{key}: missing from baseline")
            continue
        got, cap = float(measured[key]), float(baseline[key])
        if got < cap - TOLERANCE:
            problems.append(f"{key}: {got:.2f}% < baseline {cap:.2f}% (-{TOLERANCE:.2f}% tol)")
        elif got > cap + TOLERANCE:
            problems.append(
                f"{key}: {got:.2f}% > baseline {cap:.2f}% — improvement! "
                f"raise baseline with FL4WRITE_STAMP=1 tools/ci-fast.sh"
            )
    return problems


def parse_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Return added/modified new-file line numbers per fl4write/*.py file."""
    changed: dict[str, set[int]] = {}
    cur_file = ""
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            cur_file = rel if rel.startswith("fl4write/") and rel.endswith(".py") else ""
        elif cur_file and line.startswith("@@"):
            m = _HUNK_RE.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2) or "1")
            if count > 0:
                changed.setdefault(cur_file, set()).update(range(start, start + count))
    return changed


def _diff_cov_counts(cov_data: dict[str, Any], changed: dict[str, set[int]]) -> tuple[int, int, int, int]:
    files_map = {_norm_rel(k): v for k, v in cov_data.get("files", {}).items()}
    sec_set = set(PROTECTED_SECURITY_MODULES)
    all_hit = all_tot = sec_hit = sec_tot = 0
    for rel, lines in changed.items():
        entry = files_map.get(rel)
        if entry is None:
            continue
        executed = set(entry.get("executed_lines", ()))
        missed = set(entry.get("missing_lines", ()))
        hit = len(lines & executed)
        tot = hit + len(lines & missed)
        all_hit += hit
        all_tot += tot
        if rel in sec_set:
            sec_hit += hit
            sec_tot += tot
    return all_hit, all_tot, sec_hit, sec_tot


def check_diff_coverage(cov_data: dict[str, Any], diff_text: str) -> list[str]:
    """Gate changed executable lines against overall and security floors."""
    all_hit, all_tot, sec_hit, sec_tot = _diff_cov_counts(cov_data, parse_changed_lines(diff_text))
    problems: list[str] = []
    if all_tot >= DIFF_OVERALL_MIN_LINES:
        pct = 100.0 * all_hit / all_tot
        if pct < DIFF_OVERALL_FLOOR:
            problems.append(f"diff coverage {pct:.1f}% ({all_hit}/{all_tot}) < {DIFF_OVERALL_FLOOR:.1f}%")
    if sec_tot >= DIFF_SECURITY_MIN_LINES:
        pct = 100.0 * sec_hit / sec_tot
        if pct < DIFF_SECURITY_FLOOR:
            problems.append(f"security diff coverage {pct:.1f}% ({sec_hit}/{sec_tot}) < {DIFF_SECURITY_FLOOR:.1f}%")
    return problems


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".cov-base.", suffix=".tmp")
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


def _git_diff(diff_base: str) -> str | None:
    if not diff_base or diff_base.startswith("-"):
        return None
    verify = subprocess.run(
        ["git", "rev-parse", "--verify", f"{diff_base}^{{commit}}"],
        capture_output=True, text=True, timeout=15,
    )
    if verify.returncode != 0:
        return None
    diff = subprocess.run(
        ["git", "diff", "--unified=0", f"{diff_base}...HEAD", "--", "fl4write/"],
        capture_output=True, text=True, timeout=30,
    )
    return diff.stdout if diff.returncode == 0 else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bidirectional coverage ratchet and diff-coverage gate.")
    parser.add_argument("--measured", type=Path, required=True, help="pytest-cov JSON report path")
    parser.add_argument("--baseline", type=Path, default=Path("tools/ci-coverage-baseline.json"))
    parser.add_argument("--write", action="store_true", help="Stamp measured values into baseline JSON")
    parser.add_argument("--diff-base", default=None, help="Git ref for PR diff-coverage check")
    args = parser.parse_args(argv)
    try:
        cov_data = json.loads(args.measured.read_text(encoding="utf-8"))
        measured = summarize_coverage(cov_data)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"coverage ratchet FAIL: unreadable input: {exc}", file=sys.stderr)
        return 1
    if args.write:
        _atomic_write_json(args.baseline, measured)
        print(f"coverage baseline stamped: overall={measured['overall_pct']:.2f}% security_min={measured['security_min_pct']:.2f}%")
        return 0
    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"coverage ratchet FAIL: unreadable baseline: {exc}", file=sys.stderr)
        return 1
    problems = compare_baseline(measured, baseline)
    if args.diff_base:
        diff_text = _git_diff(args.diff_base)
        if diff_text is None:
            problems.append(f"diff-base {args.diff_base!r} could not be resolved or diffed")
        else:
            problems.extend(check_diff_coverage(cov_data, diff_text))
    if problems:
        for msg in problems:
            print(f"coverage ratchet FAIL: {msg}", file=sys.stderr)
        return 1
    print(f"coverage ratchet ok: overall={measured['overall_pct']:.2f}% security_min={measured['security_min_pct']:.2f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
