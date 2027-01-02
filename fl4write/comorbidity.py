"""Recursive comorbidity fixpoint auditor and CLI over MP1-MP9 static checks."""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
import textwrap
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from . import static_checks
from .config import RepoConfig
from .models import Finding
from .static_checks import StaticFinding, scan_repo

# Triggered mechanisms expand twin-hunting to sibling metapatterns sharing root causes.
_MECHANISM_NEIGHBORS: dict[str, tuple[str, ...]] = {
    "MP1": ("MP8",), "MP2": ("MP9",), "MP3": ("MP6",), "MP4": ("MP6",),
    "MP5": ("MP1",), "MP6": ("MP3", "MP4"), "MP7": ("MP8",), "MP8": ("MP1", "MP7"), "MP9": ("MP2",),
}
_ALL_PATTERNS = tuple(f"MP{i}" for i in range(1, 10))
_SEV_RANK = {"Critical": 3, "Major": 2, "Minor": 1}
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_RULE_SUMMARIES: dict[str, str] = {
    "MP1": "Silent swallowed exception", "MP2": "Raw urllib transport bypassing proxy/redirect guards",
    "MP3": "Unsafe XML parsing bypassing safe root helper", "MP4": "Unsafe subprocess shell or missing git -- separator",
    "MP5": "Non-atomic stateful artifact write", "MP6": "Unsafe YAML deserialization or eval/exec",
    "MP7": "Forgejo pagination short-page truncation", "MP8": "Fail-open gate or policy default",
    "MP9": "Public-mirror host, path, or secret leak",
}


def _parse_hunk_start(header: str) -> int:
    plus = header.split("+", 1)[1].split(" ", 1)[0] if "+" in header else "1"
    return max(1, int(plus.split(",", 1)[0]))


def _diff_fallback_lines(chunk: str) -> tuple[str, set[int], list[tuple[int, list[str]]]]:
    """Reconstruct line-aligned new-file text and per-hunk slices from a diff chunk."""
    out_lines: list[str] = []
    added: set[int] = set()
    hunks: list[tuple[int, list[str]]] = []
    cur_line = 1
    hunk_start = 1
    hunk_buf: list[str] = []
    for raw in chunk.splitlines():
        if raw.startswith("@@"):
            if hunk_buf:
                hunks.append((hunk_start, hunk_buf))
                hunk_buf = []
            cur_line = _parse_hunk_start(raw)
            hunk_start = cur_line
            if len(out_lines) < cur_line - 1:
                out_lines.extend([""] * ((cur_line - 1) - len(out_lines)))
        elif raw.startswith("+") and not raw.startswith("+++"):
            out_lines.append(raw[1:])
            hunk_buf.append(raw[1:])
            added.add(cur_line)
            cur_line += 1
        elif raw.startswith(" "):
            out_lines.append(raw[1:])
            hunk_buf.append(raw[1:])
            cur_line += 1
    if hunk_buf:
        hunks.append((hunk_start, hunk_buf))
    return "\n".join(out_lines), added, hunks


def _scan_fallback(chunk: str, path: str, guard_exceptions: tuple[str, ...] = (),
                  guard_bases: tuple[str, ...] = ()) -> tuple[list[StaticFinding], set[int]]:
    content, added, hunks = _diff_fallback_lines(chunk)
    hits = static_checks.scan_text(content, path, guard_exceptions=guard_exceptions, guard_bases=guard_bases)
    if not path.endswith(".py"):
        return hits, added
    try:
        ast.parse(content, filename=path)
        return hits, added
    except SyntaxError:
        pass
    seen = {(h.pattern_id, h.path, h.line, h.message) for h in hits}
    for start_line, hlines in hunks:
        dedented = textwrap.dedent("\n".join(hlines))
        for sf in static_checks.scan_text(dedented, path, guard_exceptions=guard_exceptions, guard_bases=guard_bases):
            if sf.pattern_id == "MP9":
                continue
            shifted = replace(sf, line=start_line + sf.line - 1)
            key = _dedupe_key(shifted)
            if key not in seen:
                seen.add(key)
                hits.append(shifted)
    return hits, added


def _static_rule_id(config: RepoConfig) -> str:
    if "security" in config.review:
        return "security"
    if "security-threat" in config.review:
        return "security-threat"
    return "general"


def scan_diff(
    diff_text: str,
    config: RepoConfig,
    *,
    file_loader: Callable[[str], str | None] | None = None,
    whole_file: bool = False,
) -> list[Finding]:
    """Scan changed files in a unified diff for MP1-MP9 findings."""
    guard_exc = tuple(getattr(config, "static_guard_exceptions", ()) or ())
    guard_bases = tuple(getattr(config, "static_guard_bases", ()) or ())

    from .analyzer import _diff_line_spans  # noqa: PLC0415
    from .diff_texts import _diff_path_texts  # noqa: PLC0415

    spans = _diff_line_spans(diff_text)
    chunks = _diff_path_texts(diff_text)
    rule_id = _static_rule_id(config)
    seen: set[tuple[str, int, str]] = set()
    results: list[Finding] = []
    for path, chunk in sorted(chunks.items()):
        if "tests" in Path(path).parts or not static_checks.is_scannable_rel_path(path):
            continue
        loaded = file_loader(path) if file_loader is not None else None
        if loaded is not None:
            hits, allowed_lines = static_checks.scan_text(loaded, path, guard_exceptions=guard_exc, guard_bases=guard_bases), None
        else:
            hits, allowed_lines = _scan_fallback(chunk, path, guard_exc, guard_bases)
        for sf in hits:
            if not whole_file:
                in_span = any(lo <= sf.line <= hi for lo, hi in spans.get(path, []))
                if not in_span and not (allowed_lines and sf.line in allowed_lines):
                    continue
            msg = f"[{sf.pattern_id}] {sf.message}"
            key = (sf.path, sf.line, msg)
            if key not in seen:
                seen.add(key)
                results.append(Finding(rule_id=rule_id, severity=sf.severity, path=sf.path,
                                       line=sf.line, category="Static", message=msg))
    return results


def _dedupe_key(finding: StaticFinding) -> tuple[str, str, int, str]:
    return (finding.pattern_id, finding.path, finding.line, finding.message)


def _repo_suppression_counts(resolved: Path) -> Counter[str]:
    counts: Counter[str] = Counter()
    for path, _rel in static_checks.iter_repo_files(resolved):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw:
            continue
        counts.update(static_checks.count_suppressions(raw.decode("utf-8", errors="ignore")))
    return counts


def run_comorbidity_audit(
    root: Path,
    *,
    include_tests_code: bool = False,
    max_rounds: int = 4,
    guard_exceptions: tuple[str, ...] = (),
    guard_bases: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run recursive twin-hunting rounds until no new metapatterns or findings emerge."""
    resolved = Path(root).resolve()
    active: set[str] = set(_ALL_PATTERNS)
    seen: dict[tuple[str, str, int, str], StaticFinding] = {}
    rounds_run = 0
    for round_no in range(1, max(1, max_rounds) + 1):
        rounds_run = round_no
        batch = scan_repo(resolved, include_tests_code=include_tests_code, patterns=active, guard_exceptions=guard_exceptions, guard_bases=guard_bases)
        added = 0
        triggered: set[str] = set()
        for item in batch:
            key = _dedupe_key(item)
            if key not in seen:
                seen[key] = item
                added += 1
                triggered.add(item.pattern_id)
        neighbors = {n for pid in triggered for n in _MECHANISM_NEIGHBORS.get(pid, ())}
        if added == 0 or neighbors.issubset(active):
            break
        active.update(neighbors)

    findings = sorted(seen.values(), key=lambda f: (f.pattern_id, f.path, f.line, f.message))
    by_pattern = {pid: 0 for pid in _ALL_PATTERNS}
    by_pattern.update(Counter(f.pattern_id for f in findings))
    by_severity = {"Critical": 0, "Major": 0, "Minor": 0}
    by_severity.update(Counter(f.severity for f in findings))
    suppressed_counts = _repo_suppression_counts(resolved)
    return {
        "root": resolved.as_posix(),
        "rounds": rounds_run,
        "total_findings": len(findings),
        "by_pattern": by_pattern,
        "by_severity": by_severity,
        "suppressed": sum(suppressed_counts.values()),
        "suppressed_by_pattern": dict(sorted(suppressed_counts.items())),
        "findings": [f.as_dict() for f in findings],
    }


def _fails_threshold(scorecard: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    min_rank = {"critical": 3, "major": 2, "high": 2, "any": 1}[fail_on]
    return any(_SEV_RANK.get(f["severity"], 0) >= min_rank for f in scorecard["findings"])


def _format_text(scorecard: dict[str, Any]) -> str:
    lines = [
        f"comorbidity audit: {scorecard['root']} "
        f"(rounds={scorecard['rounds']}, total={scorecard['total_findings']}, suppressed={scorecard.get('suppressed', 0)})",
        "by_severity: " + ", ".join(f"{k}={v}" for k, v in scorecard["by_severity"].items()),
        "by_pattern: " + ", ".join(f"{k}={v}" for k, v in scorecard["by_pattern"].items() if v),
    ]
    for item in scorecard["findings"][:50]:
        lines.append(f"  [{item['severity']}] {item['pattern_id']} {item['path']}:{item['line']} - {item['message']}")
    if scorecard["total_findings"] > 50:
        lines.append(f"  ... ({scorecard['total_findings'] - 50} more)")
    return "\n".join(lines)


def to_sarif(scorecard: dict[str, Any]) -> dict[str, Any]:
    """Convert a comorbidity scorecard into a SARIF 2.1.0 document."""
    rules = [{"id": pid, "shortDescription": {"text": _RULE_SUMMARIES[pid]}} for pid in _ALL_PATTERNS]
    results = [
        {"ruleId": str(it["pattern_id"]), "level": "error" if it["severity"] in ("Critical", "Major") else "warning",
         "message": {"text": str(it["message"])}, "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": str(it["path"])}, "region": {"startLine": max(1, int(it["line"]))},
         }}]}
        for it in scorecard["findings"]
    ]
    return {
        "version": "2.1.0",
        "$schema": _SARIF_SCHEMA,
        "runs": [{"tool": {"driver": {"name": "fl4write.comorbidity", "rules": rules}}, "results": results}],
    }


def _proposed_law(repo_dir: Path) -> tuple[str, ...]:
    """What the audited tree's own ``fl4write*.yaml`` proposes as its guard law.
    A proposal only: the tree under audit must not be able to relax its own
    gate (audit E: `static_guard_exceptions: [Exception]` silenced MP1). The
    law that is applied comes from the operator — ``--guard-exceptions`` or
    FL4WRITE_GUARD_EXCEPTIONS — and any difference is reported."""
    import yaml  # noqa: PLC0415

    for cfg_path in sorted(repo_dir.glob("fl4write*.yaml")):
        try:
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        law = data.get("static_guard_exceptions") if isinstance(data, dict) else None
        if isinstance(law, (list, tuple)) and law:
            return tuple(str(x) for x in law)
    return ()


def operator_law(cli_value: str | None, env: str = "FL4WRITE_GUARD_EXCEPTIONS") -> tuple[str, ...]:
    raw = cli_value if cli_value is not None else os.environ.get(env, "")
    law = tuple(x.strip() for x in raw.split(",") if x.strip())
    broad = {"Exception", "BaseException", "BaseExceptionGroup", "ExceptionGroup"}
    return tuple(x for x in law if x.split(".")[-1] not in broad)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run recursive MP1-MP9 comorbidity audit.")
    parser.add_argument("repo_dir", type=Path, help="Directory to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON scorecard (alias for --format json)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Output format")
    parser.add_argument("--include-tests", action="store_true", help="Run code checks inside tests/")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "major", "high", "any", "none"),
        default="high",
        help="Exit 1 when findings at or above this severity exist (default: high/major)",
    )
    parser.add_argument("--guard-exceptions", default=None,
                        help="the operator's guard law for MP1 (comma-separated); default FL4WRITE_GUARD_EXCEPTIONS. "
                             "The audited tree's own fl4write*.yaml is a proposal and is reported, never applied")
    parser.add_argument("--guard-bases", default=None,
                        help="classes that catch a guard by ancestry (comma-separated); default FL4WRITE_GUARD_BASES")
    args = parser.parse_args(argv)
    if not args.repo_dir.exists():
        print(f"comorbidity error: directory not found: {args.repo_dir}", file=sys.stderr)
        return 2
    law = operator_law(args.guard_exceptions)
    proposal = _proposed_law(args.repo_dir)
    if proposal and set(proposal) != set(law):
        print(f"comorbidity: audited tree proposes guard law {list(proposal)}; operator law {list(law)} is applied",
              file=sys.stderr)
    bases = operator_law(args.guard_bases, env="FL4WRITE_GUARD_BASES")
    scorecard = run_comorbidity_audit(args.repo_dir, include_tests_code=args.include_tests,
                                      guard_exceptions=law, guard_bases=bases)
    fmt = "json" if args.json else args.format
    if fmt == "sarif":
        print(json.dumps(to_sarif(scorecard), indent=2, sort_keys=True))
    elif fmt == "json":
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    else:
        print(_format_text(scorecard))
    return 1 if _fails_threshold(scorecard, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
