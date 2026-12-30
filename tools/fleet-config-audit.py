#!/usr/bin/env python3
"""Offline read-only audit of *.fl4write.yaml fleet configurations."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fl4write import static_checks  # noqa: E402

_LOCAL_ENDPOINT_MARKERS = ("127.0.0.1", "localhost", "${FL4WRITE_MODEL_ENDPOINT}")


def _is_local_route(endpoint: str) -> bool:
    return any(marker in endpoint for marker in _LOCAL_ENDPOINT_MARKERS)


def _route_pair(route: object) -> tuple[str, str]:
    if not isinstance(route, dict):
        return ("", "")
    return (str(route.get("model") or ""), str(route.get("endpoint") or ""))


def _audit_one(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        return {"file": path.name, "error": "root YAML is not a mapping", "leaks": []}
    primary = _route_pair(data.get("model"))
    fallback = _route_pair(data.get("fallback_model"))
    model_cfg = data.get("model") if isinstance(data.get("model"), dict) else {}
    fix_cfg = data.get("fix") if isinstance(data.get("fix"), dict) else {}
    leaks = [
        {"line": sf.line, "message": sf.message}
        for sf in static_checks.scan_text(raw, path.name)
        if sf.pattern_id == "MP9"
    ]
    return {
        "file": path.name,
        "primary": primary,
        "fallback": fallback,
        "identical_fallback": bool(primary[1] and primary == fallback),
        "local_missing_diff_cap": bool(
            _is_local_route(primary[1]) and model_cfg.get("max_diff_chars") is None
        ),
        "static_checks_enabled": bool(data.get("static_checks", False)),
        "static_only": bool(data.get("static_only", False)),
        "fix_enabled": bool(fix_cfg.get("enabled", False)),
        "leaks": leaks,
    }


def _route_distributions(rows: list[dict[str, Any]]) -> tuple[dict[str, int], dict[str, int]]:
    primary_counts: Counter[str] = Counter()
    fallback_counts: Counter[str] = Counter()
    for row in rows:
        if "error" in row:
            continue
        primary_counts[f"{row['primary'][0]} @ {row['primary'][1]}"] += 1
        fb = row["fallback"]
        fallback_counts[f"{fb[0]} @ {fb[1]}" if fb[1] else "(none)"] += 1
    return dict(primary_counts.most_common()), dict(fallback_counts.most_common())


def _flag_names(rows: list[dict[str, Any]], key: str) -> list[str]:
    return [r["file"] for r in rows if r.get(key)]


def audit_fleet_configs(repo_dir: Path) -> dict[str, Any]:
    """Summarize fleet config routes, static-check adoption, and hygiene gaps."""
    rows = [_audit_one(path) for path in sorted(repo_dir.glob("*.fl4write.yaml"))]
    valid = [r for r in rows if "error" not in r]
    primary_routes, fallback_routes = _route_distributions(rows)
    return {
        "root": repo_dir.resolve().as_posix(),
        "total_configs": len(rows),
        "parse_errors": _flag_names(rows, "error"),
        "primary_routes": primary_routes,
        "fallback_routes": fallback_routes,
        "static_checks_enabled": sum(1 for r in valid if r["static_checks_enabled"]),
        "static_checks_unset": [r["file"] for r in valid if not r["static_checks_enabled"]],
        "static_only_enabled": sum(1 for r in valid if r["static_only"]),
        "fix_enabled": sum(1 for r in valid if r["fix_enabled"]),
        "identical_fallback": _flag_names(valid, "identical_fallback"),
        "local_missing_diff_cap": _flag_names(valid, "local_missing_diff_cap"),
        "mp9_leaks": [{"file": r["file"], "leaks": r["leaks"]} for r in rows if r.get("leaks")],
    }


def _format_report(summary: dict[str, Any]) -> str:
    lines = [
        f"fleet-config-audit: {summary['root']} (configs={summary['total_configs']})",
        f"static_checks_enabled={summary['static_checks_enabled']}/{summary['total_configs']} "
        f"static_only={summary['static_only_enabled']} fix_enabled={summary['fix_enabled']}",
        f"identical_fallback={len(summary['identical_fallback'])} "
        f"local_missing_diff_cap={len(summary['local_missing_diff_cap'])} "
        f"mp9_leaks={len(summary['mp9_leaks'])} parse_errors={len(summary['parse_errors'])}",
    ]
    for label, count in summary["primary_routes"].items():
        lines.append(f"  primary [{count}]: {label}")
    for label, count in summary["fallback_routes"].items():
        lines.append(f"  fallback [{count}]: {label}")
    for entry in summary["mp9_leaks"][:20]:
        lines.append(f"  MP9 {entry['file']}: {len(entry['leaks'])} hit(s)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline audit of *.fl4write.yaml configs.")
    parser.add_argument("repo_dir", type=Path, help="Repository root containing *.fl4write.yaml")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    parser.add_argument("--fail-on-leak", action="store_true", help="Exit 1 if any MP9 leak is found")
    args = parser.parse_args(argv)
    if not args.repo_dir.is_dir():
        print(f"fleet-config-audit error: directory not found: {args.repo_dir}", file=sys.stderr)
        return 2
    summary = audit_fleet_configs(args.repo_dir)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(_format_report(summary))
    if args.fail_on_leak and summary["mp9_leaks"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
