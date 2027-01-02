"""Opt-in offline entry point: ``python -m fl4write.fidelity score|metrics``.

Reads files the caller names and writes only to stdout or ``--out``. No
network, no model, no repository access, no forge CLI. Exit status is 0 for
scored and unscored alike (the verdict never blocks) and 2 for a usage or
input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import SCHEMA
from .diff import DEFAULT_MAX_DIFF_CHARS, parse_diff
from .metrics import evaluate, require_row, score_row
from .render import render_verdict
from .request import PROPOSED_MAX_REQUEST_CHARS, build_request
from .verdict import EXCLUDED, exclusion, score_pr


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def score_command(args: argparse.Namespace) -> dict[str, Any]:
    seen = parse_diff(_read(args.diff), args.max_diff_chars)
    reason = exclusion(args.author, args.fork, seen.paths)
    if reason:
        return {"schema": SCHEMA, "status": EXCLUDED, "reason": reason}
    body = _read(args.pr_body) if args.pr_body else args.pr_body_text
    request = build_request(_read(args.request) if args.request else None, args.pr_title, body,
                            request_unavailable=args.request_unavailable,
                            max_request_chars=args.max_request_chars)
    emit = None
    if args.telemetry:
        from .. import telemetry
        emit = telemetry.emit
    return score_pr(request, seen, body, group=args.group, slice_mode=args.slice, emit=emit)


def metrics_command(args: argparse.Namespace) -> dict[str, Any]:
    rows = [json.loads(line) for line in _read(args.labels).splitlines() if line.strip()]
    if args.split != "all":
        rows = [row for row in rows if row.get("split") == args.split]
    results: list[dict[str, Any] | BaseException] = []
    for row in rows:
        try:
            require_row(row)
            results.append(score_row(row))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            results.append(exc)  # an error record: counted, never dropped from the denominator
    return {"schema": "fl4write.fidelity-metrics/v1", "split": args.split, **evaluate(rows, results)}


def _path_arg(parser: argparse.ArgumentParser, flag: str, help_text: str, required: bool = False) -> None:
    parser.add_argument(flag, required=required, metavar="FILE", help=help_text + " ('-' reads stdin)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m fl4write.fidelity",
        description="Offline PR-fidelity (#64): does a pull request deliver what its request asked for? "
                    "Deterministic, opt-in, informational only. Never calls a model or a forge.")
    sub = parser.add_subparsers(dest="command", required=True)

    score = sub.add_parser("score", help="score one (request, PR) pair from files")
    _path_arg(score, "--request", "linked issue body; omit when the PR has no linked request")
    score.add_argument("--request-unavailable", action="store_true",
                       help="the linked issue fetch failed: unscored abstention, one telemetry event")
    score.add_argument("--pr-title", default="", help="pull request title")
    _path_arg(score, "--pr-body", "pull request body")
    score.add_argument("--pr-body-text", default="", help="pull request body as text, instead of --pr-body")
    _path_arg(score, "--diff", "unified diff exactly as the reviewer saw it", required=True)
    score.add_argument("--author", default="", help="PR author login; dependency-bot logins are excluded")
    score.add_argument("--fork", action="store_true", help="the PR comes from a fork: excluded")
    score.add_argument("--group", help="multi-PR group id (a shared linked issue)")
    score.add_argument("--slice", choices=("claimed", "all"), default="claimed",
                       help="score the requirements the PR body claims (default) or all of them")
    score.add_argument("--max-request-chars", type=int, default=PROPOSED_MAX_REQUEST_CHARS,
                       help="request text beyond this cap is not scored (PROPOSED 20,000)")
    score.add_argument("--max-diff-chars", type=int, default=DEFAULT_MAX_DIFF_CHARS,
                       help="diff text beyond this cap is treated as truncated")
    score.add_argument("--format", choices=("json", "markdown", "both"), default="json")
    score.add_argument("--out", type=Path, help="also write the JSON verdict here")
    score.add_argument("--telemetry", action="store_true",
                       help="emit the fidelity_unscored event to FL4WRITE_TELEMETRY (off by default)")

    metrics = sub.add_parser("metrics", help="offline rates over a labelled set (JSONL)")
    _path_arg(metrics, "--labels", "labelled pairs, one JSON row per line", required=True)
    metrics.add_argument("--split", choices=("held_out", "calibration", "all"), default="held_out")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "score":
            result = score_command(args)
            text = json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
            if args.format in ("json", "both"):
                sys.stdout.write(text)
            if args.format in ("markdown", "both"):
                sys.stdout.write(render_verdict(result) + "\n")
            if args.out:
                args.out.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(json.dumps(metrics_command(args), indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError) as exc:
        print(f"fidelity: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
