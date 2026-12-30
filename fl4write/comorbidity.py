"""Recursive comorbidity fixpoint auditor and CLI over MP1-MP9 static checks."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .static_checks import StaticFinding, scan_repo

# Triggered mechanisms expand twin-hunting to sibling metapatterns sharing root causes.
_MECHANISM_NEIGHBORS: dict[str, tuple[str, ...]] = {
    "MP1": ("MP8",),
    "MP2": ("MP9",),
    "MP3": ("MP6",),
    "MP4": ("MP6",),
    "MP5": ("MP1",),
    "MP6": ("MP3", "MP4"),
    "MP7": ("MP8",),
    "MP8": ("MP1", "MP7"),
    "MP9": ("MP2",),
}
_ALL_PATTERNS = tuple(f"MP{i}" for i in range(1, 10))
_SEV_RANK = {"Critical": 3, "Major": 2, "Minor": 1}


def _dedupe_key(finding: StaticFinding) -> tuple[str, str, int, str]:
    return (finding.pattern_id, finding.path, finding.line, finding.message)


def run_comorbidity_audit(
    root: Path,
    *,
    include_tests_code: bool = False,
    max_rounds: int = 4,
) -> dict[str, Any]:
    """Run recursive twin-hunting rounds until no new metapatterns or findings emerge."""
    resolved = Path(root).resolve()
    active: set[str] = set(_ALL_PATTERNS)
    seen: dict[tuple[str, str, int, str], StaticFinding] = {}
    rounds_run = 0
    for round_no in range(1, max(1, max_rounds) + 1):
        rounds_run = round_no
        batch = scan_repo(resolved, include_tests_code=include_tests_code, patterns=active)
        added = 0
        triggered: set[str] = set()
        for item in batch:
            key = _dedupe_key(item)
            if key not in seen:
                seen[key] = item
                added += 1
                triggered.add(item.pattern_id)
        neighbors: set[str] = set()
        for pid in triggered:
            neighbors.update(_MECHANISM_NEIGHBORS.get(pid, ()))
        if added == 0 or neighbors.issubset(active):
            break
        active.update(neighbors)

    findings = sorted(seen.values(), key=lambda f: (f.pattern_id, f.path, f.line, f.message))
    by_pattern = {pid: 0 for pid in _ALL_PATTERNS}
    by_pattern.update(Counter(f.pattern_id for f in findings))
    by_severity = {"Critical": 0, "Major": 0, "Minor": 0}
    by_severity.update(Counter(f.severity for f in findings))
    return {
        "root": resolved.as_posix(),
        "rounds": rounds_run,
        "total_findings": len(findings),
        "by_pattern": by_pattern,
        "by_severity": by_severity,
        "findings": [f.as_dict() for f in findings],
    }


def _fails_threshold(scorecard: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    min_rank = {"critical": 3, "high": 2, "any": 1}[fail_on]
    return any(_SEV_RANK.get(f["severity"], 0) >= min_rank for f in scorecard["findings"])


def _format_text(scorecard: dict[str, Any]) -> str:
    lines = [
        f"comorbidity audit: {scorecard['root']} "
        f"(rounds={scorecard['rounds']}, total={scorecard['total_findings']})",
        "by_severity: "
        + ", ".join(f"{k}={v}" for k, v in scorecard["by_severity"].items()),
        "by_pattern: "
        + ", ".join(f"{k}={v}" for k, v in scorecard["by_pattern"].items() if v),
    ]
    for item in scorecard["findings"][:50]:
        lines.append(
            f"  [{item['severity']}] {item['pattern_id']} {item['path']}:{item['line']} - {item['message']}"
        )
    if scorecard["total_findings"] > 50:
        lines.append(f"  ... ({scorecard['total_findings'] - 50} more)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run recursive MP1-MP9 comorbidity audit.")
    parser.add_argument("repo_dir", type=Path, help="Directory to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON scorecard")
    parser.add_argument("--include-tests", action="store_true", help="Run code checks inside tests/")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "any", "none"),
        default="high",
        help="Exit 1 when findings at or above this severity exist (default: high)",
    )
    args = parser.parse_args(argv)
    if not args.repo_dir.exists():
        print(f"comorbidity error: directory not found: {args.repo_dir}", file=sys.stderr)
        return 2
    scorecard = run_comorbidity_audit(args.repo_dir, include_tests_code=args.include_tests)
    if args.json:
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    else:
        print(_format_text(scorecard))
    return 1 if _fails_threshold(scorecard, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
