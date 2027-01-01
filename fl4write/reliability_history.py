"""Historical before/after corpus built from FL4WRITE's own git history.

A case is a real fix commit. The BEFORE window (the top-level function(s)
around the lines the fix changed, at the parent) carries the defect; the
AFTER window (same function(s) at the fix) should draw nothing for it. Labels
are the fix's own changed lines — location is objective, no hand-written
markers; the commit subject's content words are a secondary, grader-only
mechanism bar and are never shown to a model. Windows with private IPs, PEM
material, private hosts or personal identifiers were excluded at build time,
not edited (tools: ~/.local/state/fl4write-offline-20261231/live-qwen4/
build-history.py, receipt in cases.json). The digest pins every case.
"""
from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "history"
# large externally built corpora (tools/build-history-corpus.py) live outside the
# repository; the repository pins their identity in tools/corpora/<source>.json
EXTERNAL_ROOT = Path(os.environ.get("FL4WRITE_HISTORY_CORPUS_DIR", str(Path.home() / ".local" / "share" / "fl4write" / "corpora")))
SCHEMA = "fl4write.reliability-corpus-history/v1"
# A finding counts at the location bar when it sits within this many lines of a
# line the fix changed (the fix often touches the statement above or below the
# faulty one). The mechanism bar needs this many of the subject's content words.
LINE_WINDOW = 2
MIN_MECHANISM_WORDS = 2


def _read(root: Path) -> dict:
    data = json.loads((root / "cases.json").read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise RuntimeError(f"history corpus schema {data.get('schema')!r} != {SCHEMA!r}")
    digest = hashlib.sha256(json.dumps(data["cases"], sort_keys=True).encode()).hexdigest()
    if digest != data["digest"]:
        raise RuntimeError(f"history corpus digest mismatch in {root}: cases.json was edited after the build")
    return data


@lru_cache(maxsize=1)
def _load() -> dict:
    return _read(ROOT)


def external_available(source: str) -> bool:
    return (EXTERNAL_ROOT / source / "cases.json").exists()


def history_digest() -> str:
    return str(_load()["digest"])


def _window(root: Path, case_id: str, side: str) -> str:
    return (root / case_id / f"{side}.py.txt").read_text(encoding="utf-8")


def _case(root: Path, case_id: str, row: dict, side: str) -> dict:
    files = {row["path"]: _window(root, case_id, side)}
    case = {
        "id": f"{case_id}-{side}",
        "origin": f"history {row.get('repo', '')} {row['fix'][:10]} ({side} window)".replace("  ", " ").replace("history  ", "history "),
        "title": "Historical window",
        "files": files,
        "repo": row.get("repo", "fl4write"),
        "fix_commit": row["fix"],
        "language": row.get("language", "Python"),
    }
    if side == "before":
        case["defect_class"] = "history"
        case["planted"] = {
            "path": row["path"],
            "lines": list(row["before_lines"]),
            "line": row["before_lines"][0],
            "mechanism_words": list(row["mechanism_words"]),
            "line_window": LINE_WINDOW,
        }
    else:
        case["after_lines"] = list(row["after_lines"])
    return case


def _pairs(root: Path, cases: dict) -> tuple[list[dict], list[dict]]:
    before = [_case(root, cid, row, "before") for cid, row in sorted(cases.items())]
    after = [_case(root, cid, row, "after") for cid, row in sorted(cases.items())]
    return before, after


def history_cases() -> tuple[list[dict], list[dict]]:
    """The in-tree corpus: (defect cases = BEFORE windows, clean cases = AFTER windows)."""
    return _pairs(ROOT, _load()["cases"])


EXTERNAL_SOURCES = ("swebench", "swebench_multilingual", "swebench_polybench", "multi_swe_bench", "swift_history")


def polyglot_cases() -> tuple[list[dict], list[dict]]:
    """Every built external source in priority order, one case per code: a later
    source's case that repeats an earlier (repository, commit, path) is dropped,
    so the union is MECE by construction (tools/corpora-mece.py verifies)."""
    before: list[dict] = []
    after: list[dict] = []
    seen: set[tuple] = set()
    for source in EXTERNAL_SOURCES:
        if not external_available(source):
            continue
        b, a = external_cases(source)
        import hashlib  # noqa: PLC0415

        def _key(c: dict) -> tuple:
            body = hashlib.sha256(next(iter(c["files"].values())).encode()).hexdigest()
            return (c["repo"], c["fix_commit"], c["planted"]["path"], body)

        kept = {c["id"].rsplit("-", 1)[0] for c in b if _key(c) not in seen}
        for c in b:
            seen.add(_key(c))
        before += [c for c in b if c["id"].rsplit("-", 1)[0] in kept]
        after += [c for c in a if c["id"].rsplit("-", 1)[0] in kept]
    return before, after


@lru_cache(maxsize=4)
def external_cases(source: str) -> tuple[list[dict], list[dict]]:
    """An externally built corpus (e.g. SWE-bench) from FL4WRITE_HISTORY_CORPUS_DIR."""
    root = EXTERNAL_ROOT / source
    if not (root / "cases.json").exists():
        raise RuntimeError(f"external corpus {source!r} not built: {root}/cases.json "
                           f"(tools/build-history-corpus.py --source {source} --out {root.parent})")
    return _pairs(root, _read(root)["cases"])
