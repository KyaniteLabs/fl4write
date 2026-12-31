#!/usr/bin/env python3
"""Layer 6 structure ratchet: structure debt may only go down.

Reads the JSON that the shared structure_signals.py prints and compares it with
tools/structure-baseline.json:
  * a count above the baseline (more complex functions, more large files) or a
    duplication percentage above baseline + tolerance FAILS;
  * a count BELOW the baseline also fails, asking you to lower the baseline in
    the same change, so the recorded ceiling always equals reality and a
    later regression cannot hide in slack.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

COUNT_KEYS = ("python_complex_functions", "large_files")
PCT_KEY = "duplicated_lines_pct"
PCT_TOLERANCE = 0.05


def compare(measured: dict, baseline: dict) -> list[str]:
    problems: list[str] = []
    for key in COUNT_KEYS:
        if key not in measured or key not in baseline:
            problems.append(f"{key}: missing from {'measurement' if key not in measured else 'baseline'}")
            continue
        got, cap = int(measured[key]), int(baseline[key])
        if got > cap:
            problems.append(f"{key}: {got} > baseline {cap} (structure debt grew)")
        elif got < cap:
            problems.append(f"{key}: {got} < baseline {cap} — improvement! lower "
                            f"tools/structure-baseline.json {key} to {got} in this change")
    if PCT_KEY not in measured or PCT_KEY not in baseline:
        problems.append(f"{PCT_KEY}: missing")
    else:
        got_pct, cap_pct = float(measured[PCT_KEY]), float(baseline[PCT_KEY])
        if got_pct > cap_pct + PCT_TOLERANCE:
            problems.append(f"{PCT_KEY}: {got_pct} > baseline {cap_pct} (+{PCT_TOLERANCE} tolerance)")
        elif got_pct < cap_pct - PCT_TOLERANCE:
            problems.append(
                f"{PCT_KEY}: {got_pct} < baseline {cap_pct} — improvement! lower "
                f"tools/structure-baseline.json {PCT_KEY} to {got_pct} in this change"
            )
    return problems


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--measured", type=Path, required=True, help="structure_signals.py JSON output")
    p.add_argument("--baseline", type=Path, default=Path("tools/structure-baseline.json"))
    a = p.parse_args(argv)
    try:
        measured = json.loads(a.measured.read_text(encoding="utf-8"))
        baseline = json.loads(a.baseline.read_text(encoding="utf-8"))
        problems = compare(measured, baseline)
    except (OSError, ValueError, TypeError) as exc:
        print(f"structure ratchet FAIL: unreadable input: {exc}", file=sys.stderr)
        return 1
    if problems:
        for msg in problems:
            print(f"structure ratchet FAIL: {msg}", file=sys.stderr)
        return 1
    print("structure ratchet ok: " + ", ".join(f"{k}={measured[k]}" for k in (*COUNT_KEYS, PCT_KEY)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
