#!/usr/bin/env python3
"""Single-pass doc-truth verifier for CI.

Replaces the nested second pytest invocation inside
TestMECERound9Pins.test_readme_and_gh_wrap_laws during CI runs:
  1. CI runs `FL4WRITE_DOC_TRUTH_NESTED=1 pytest tests/ -n auto --junitxml=<file>` ONCE.
  2. This script parses the JUnit XML receipt, verifies zero failures/errors and
     non-empty execution, and checks that README.md states the exact measured
     `{passed} passing + {skipped} skipped` count alongside the CLI gh-wrap law.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

GH_WRAP_LAW = "gh {' '.join(args[:2])} unavailable"
# The one stamped count in README.md (bold). --write rewrites exactly this.
STAMP = re.compile(r"\*\*(\d+) passing \+ (\d+) skipped\*\*")


def parse_junit_counts(junit_path: Path) -> tuple[int, int, int, int]:
    """Return (passed, skipped, failures, errors) from a pytest JUnit XML file."""
    try:
        raw = junit_path.read_bytes()
        if re.search(rb"<!(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
            raise ValueError(f"unsupported XML declarations in {junit_path}")
        # fl4write: allow-MP3 (standalone CI helper; DOCTYPE/ENTITY declarations rejected above)
        root = ET.fromstring(raw)  # noqa: S314 — DOCTYPE/ENTITY declarations rejected above
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f"unreadable JUnit report {junit_path}: {exc}") from exc

    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
    else:
        raise ValueError(f"unexpected JUnit root tag: {root.tag!r}")

    if not suites:
        raise ValueError(f"no <testsuite> elements in {junit_path}")

    tests = skipped = failures = errors = 0
    for suite in suites:
        try:
            tests += int(suite.attrib["tests"])
            skipped += int(suite.attrib.get("skipped", 0))
            failures += int(suite.attrib.get("failures", 0))
            errors += int(suite.attrib.get("errors", 0))
        except (KeyError, ValueError) as exc:
            raise ValueError(f"malformed <testsuite> attributes in {junit_path}: {exc}") from exc

    passed = tests - skipped - failures - errors
    return passed, skipped, failures, errors


def verify(junit_path: Path, readme_path: Path, cli_path: Path) -> str:
    """Validate JUnit receipt, README count claim, and CLI gh-wrap law."""
    passed, skipped, failures, errors = parse_junit_counts(junit_path)
    if failures > 0 or errors > 0:
        raise ValueError(
            f"JUnit report is not green: passed={passed} skipped={skipped} "
            f"failures={failures} errors={errors}"
        )
    if passed <= 0:
        raise ValueError(f"JUnit report recorded zero passing tests (skipped={skipped})")

    cli_text = cli_path.read_text(encoding="utf-8")
    if GH_WRAP_LAW not in cli_text:
        raise ValueError(f"CLI gh-wrap law missing from {cli_path}: expected {GH_WRAP_LAW!r}")

    readme_text = readme_path.read_text(encoding="utf-8")
    claim = f"{passed} passing + {skipped} skipped"
    if claim not in readme_text:
        raise ValueError(f"README {readme_path} must state the live count {claim!r}")

    return f"doc-truth ok: {claim} verified against {readme_path.name}"


def stamp(junit_path: Path, readme_path: Path) -> str:
    """Rewrite README's single bold count stamp from a GREEN JUnit receipt.

    Replaces hand-editing the figure (a merge-conflict magnet and a false-receipt
    risk): run the suite with --junitxml, then `--write`. Refuses a red or empty
    receipt, and refuses unless there is exactly ONE stamp to rewrite.
    """
    passed, skipped, failures, errors = parse_junit_counts(junit_path)
    if failures > 0 or errors > 0 or passed <= 0:
        raise ValueError(
            f"refusing to stamp a non-green receipt: passed={passed} skipped={skipped} "
            f"failures={failures} errors={errors}"
        )
    text = readme_path.read_text(encoding="utf-8")
    hits = STAMP.findall(text)
    if len(hits) != 1:
        raise ValueError(f"expected exactly one '**N passing + M skipped**' stamp in {readme_path}, found {len(hits)}")
    claim = f"{passed} passing + {skipped} skipped"
    readme_path.write_text(STAMP.sub(f"**{claim}**", text, count=1), encoding="utf-8")
    return f"doc-truth stamped: {claim} -> {readme_path.name}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify README test-count truth from JUnit XML.")
    parser.add_argument("--junit", type=Path, required=True, help="Path to pytest JUnit XML output")
    parser.add_argument("--readme", type=Path, default=Path("README.md"))
    parser.add_argument("--cli", type=Path, default=Path("fl4write/cli.py"))
    parser.add_argument("--write", action="store_true",
                        help="restamp README's count from the (green) JUnit report, then verify")
    args = parser.parse_args(argv)
    try:
        if args.write:
            print(stamp(args.junit, args.readme))
        msg = verify(args.junit, args.readme, args.cli)
    except (OSError, ValueError) as exc:
        print(f"doc-truth FAIL: {exc}", file=sys.stderr)
        return 1
    print(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
