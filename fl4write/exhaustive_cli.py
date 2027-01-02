"""CLI entrypoint helpers for the exhaustive bug-resolution loop."""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import RepoConfig

from .writeguard import OutOfBoundsWrite
from .telemetry import TelemetryCustodyError
from . import scrub
from .exhaustive_core import DEFAULT_CHUNK_CHARS


def _split_command(raw: str) -> list[str]:
    try:
        argv = shlex.split(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid --test-command: {exc}") from exc
    if not argv:
        raise argparse.ArgumentTypeError("--test-command must not be empty")
    return argv


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--state-dir", type=Path, required=True)
    p.add_argument("--config", type=Path)
    p.add_argument("--test-command", type=_split_command, default=None,
                   help="test command carrying {junit}; default: exhaustive.test_command from central config")
    p.add_argument("--max-rounds", type=int, default=1)
    p.add_argument("--round-cap", type=int,
                   help="hard per-repo round cap; default: exhaustive.round_cap (12)")
    p.add_argument("--max-model-calls", type=int,
                   help="per-round model-call bound; default: exhaustive.max_model_calls (64)")
    p.add_argument("--max-output-tokens", type=int,
                   help="per-round reserved output-token bound; default: exhaustive.max_output_tokens (100000)")
    p.add_argument("--chunk-chars", type=int, default=DEFAULT_CHUNK_CHARS)
    p.add_argument("--process-timeout", type=int, default=1800)
    p.add_argument("--test-timeout", type=int, default=3600)
    p.add_argument("--ledger-issue", type=int)
    p.add_argument("--enable-fixes", action="store_true")
    p.add_argument("--desk-adjudications", type=Path,
                   help="explicitly trust source-bound desk decision files in this external directory")
    p.add_argument("--base-branch", help="explicit existing repair target; defaults to the repository default branch")
    p.add_argument("--isolation", choices=("docker", "process"), default="docker",
                   help="Docker is required for automatic fixes; process is for trusted local diagnostics")
    p.add_argument("--test-image", help="immutable image SHA-256 of the installed test runtime")
    p.add_argument("--live-model-tests", action="store_true",
                   help="allow live tests through the shared bounded model transport (Docker only)")
    return p


def resolve_exhaustive_policy(args: argparse.Namespace, config: RepoConfig, *, repo_supplied: bool) -> None:
    from .exhaustive_core import Deferred

    for name in ("round_cap", "max_model_calls", "max_output_tokens"):
        if getattr(args, name, None) is None:
            setattr(args, name, getattr(config.exhaustive, name))
    if getattr(args, "ledger_issue", None) is None:
        args.ledger_issue = config.exhaustive.audit_issue
    if getattr(args, "test_command", None) is None:
        command = config.exhaustive.test_command
        if command is None:
            raise Deferred("--test-command is required when exhaustive.test_command is not configured")
        if repo_supplied and getattr(args, "isolation", "docker") != "docker":
            raise Deferred("in-tree exhaustive.test_command requires Docker isolation; pass --test-command explicitly for process diagnostics")
        args.test_command = _split_command(command)
    if getattr(args, "test_image", None) is None and config.exhaustive.test_image is not None:
        if repo_supplied:
            raise Deferred("in-tree config cannot select host Docker --test-image; configure centrally or pass --test-image")
        args.test_image = config.exhaustive.test_image


def main() -> int:
    from . import exhaustive as _ex

    if len(sys.argv) == 3 and sys.argv[1] == "--trusted-worker":
        try:
            return _ex._worker(Path(sys.argv[2]))
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — CLI worker boundary formats error cleanly
            print(scrub.inline(str(exc), 300), file=sys.stderr)
            return 2
    p = _parser()
    args = p.parse_args()
    for name in (
        "max_rounds",
        "round_cap",
        "max_model_calls",
        "max_output_tokens",
        "chunk_chars",
        "process_timeout",
        "test_timeout",
    ):
        value = getattr(args, name)
        if value is not None and value <= 0:
            p.error(f"--{name.replace('_', '-')} must be positive")
    if args.ledger_issue is not None and args.ledger_issue <= 0:
        p.error("--ledger-issue must be positive")
    return _ex.run(args)
