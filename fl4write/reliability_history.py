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
_DEFAULT_EXTERNAL_ROOT = EXTERNAL_ROOT


def _external_root() -> Path:
    """Resolve the external corpus root dynamically unless tests monkeypatched EXTERNAL_ROOT."""
    if EXTERNAL_ROOT != _DEFAULT_EXTERNAL_ROOT:
        return EXTERNAL_ROOT
    return Path(os.environ.get("FL4WRITE_HISTORY_CORPUS_DIR", str(Path.home() / ".local" / "share" / "fl4write" / "corpora")))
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
    return (_external_root() / source / "cases.json").exists()


_PIN_DIR = Path(__file__).resolve().parent.parent / "tools" / "corpora"


def source_pin(source: str) -> dict:
    pin = _PIN_DIR / f"{source}.json"
    return json.loads(pin.read_text(encoding="utf-8")) if pin.exists() else {}


def defect_lane_proven(source: str) -> bool:
    """A mined source (no curated validation behind it) joins the defect lane
    only once its labels are proven by the fix's own tests. The pin says so;
    an unproven source's recall numbers would be fiction (Swift: 10 of the
    first 10 sampled fixes had tests that pass on the parent too)."""
    pin = source_pin(source)
    return pin.get("defect_lane", "proven") == "proven"


def history_digest() -> str:
    return str(_load()["digest"])


def _window(root: Path, case_id: str, side: str) -> str:
    return (root / case_id / f"{side}.py.txt").read_text(encoding="utf-8")


def _case(root: Path, case_id: str, row: dict, side: str, source: str = "history") -> dict:
    files = {row["path"]: _window(root, case_id, side)}
    # a case id is qualified by its source: two datasets carry the same upstream
    # PR at different base revisions, and an unqualified id would merge them
    case = {
        "id": f"{source}:{case_id}-{side}",
        "source": source,
        "origin": f"history {row.get('repo', '')} {row['fix'][:10]} ({side} window)".replace("  ", " ").replace("history  ", "history "),
        "title": "Historical window",
        "files": files,
        "repo": row.get("repo", "fl4write"),
        "origin_dir": str(root / case_id),  # where the content came from: the trust decision's input
        "fix_commit": row["fix"],
        "language": row.get("language", "Python"),
        "verified": bool(row.get("verified")),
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


def _pairs(root: Path, cases: dict, source: str = "history") -> tuple[list[dict], list[dict]]:
    before = [_case(root, cid, row, "before", source) for cid, row in sorted(cases.items())]
    after = [_case(root, cid, row, "after", source) for cid, row in sorted(cases.items())]
    return before, after


@lru_cache(maxsize=1)
def _proof() -> dict:
    path = ROOT / "proof.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def history_cases() -> tuple[list[dict], list[dict]]:
    """The in-tree corpus: (defect cases = BEFORE windows, clean cases = AFTER
    windows). Every case carries ``proven``: the fix's own regression test
    fails on the parent and passes on the fix (tools/prove-history-labels.py).
    Unproven cases stay inspectable here and leave the polyglot defect lane."""
    proof = _proof()
    before, after = _pairs(ROOT, _load()["cases"])
    for c in before + after:
        bare = c["id"].split(":", 1)[1].rsplit("-", 1)[0]  # source:case-id-side -> case-id
        verdict = proof.get(bare, {})
        c["proven"] = verdict.get("before") == "fail" and verdict.get("after") == "pass"
    return before, after


EXTERNAL_SOURCES = ("swebench", "swebench_multilingual", "swebench_polybench", "multi_swe_bench", "swift_history")


def polyglot_cases() -> tuple[list[dict], list[dict]]:
    """Every built external source in priority order, one case per code: a later
    source's case that repeats an earlier (repository, commit, path) is dropped,
    so the union is MECE by construction (tools/corpora-mece.py verifies)."""
    before: list[dict] = []
    after: list[dict] = []
    seen: set[tuple] = set()
    import hashlib  # noqa: PLC0415

    def _key(c: dict) -> tuple:
        body = hashlib.sha256(next(iter(c["files"].values())).encode()).hexdigest()
        return (c["repo"], c["fix_commit"], c["planted"]["path"], body)

    def _half(case_id: str) -> str:
        return case_id.rsplit("-", 1)[0]

    sources: list[tuple[list[dict], list[dict]]] = []
    if ROOT.joinpath("cases.json").exists():
        hb, ha = history_cases()
        sources.append(([c for c in hb if c.get("proven", False)], [c for c in ha if c.get("proven", False)]))
    for source in EXTERNAL_SOURCES:
        if external_available(source) and defect_lane_proven(source):
            sources.append(external_cases(source))
    for b, a in sources:
        kept = {_half(c["id"]) for c in b if _key(c) not in seen}
        for c in b:
            seen.add(_key(c))
        before += [c for c in b if _half(c["id"]) in kept]
        after += [c for c in a if _half(c["id"]) in kept]
    return before, after


def external_cases(source: str) -> tuple[list[dict], list[dict]]:
    """An externally built corpus (e.g. SWE-bench) from FL4WRITE_HISTORY_CORPUS_DIR."""
    return _external_cases_at(source, _external_root())


@lru_cache(maxsize=4)
def _external_cases_at(source: str, base_root: Path) -> tuple[list[dict], list[dict]]:
    root = base_root / source
    if not (root / "cases.json").exists():
        raise RuntimeError(f"external corpus {source!r} not built: {root}/cases.json "
                           f"(tools/build-history-corpus.py --source {source} --out {root.parent})")
    data = _read(root)
    cases = data["cases"]
    pin_path = Path(__file__).resolve().parent.parent / "tools" / "corpora" / f"{source}.json"
    if pin_path.exists():
        import hashlib  # noqa: PLC0415

        pin = json.loads(pin_path.read_text(encoding="utf-8"))
        if pin.get("windows_sha256"):
            lines = sorted(f"{cid} {hashlib.sha256((root / cid / 'before.py.txt').read_bytes()).hexdigest()} "
                           f"{hashlib.sha256((root / cid / 'after.py.txt').read_bytes()).hexdigest()}" for cid in cases)
            if hashlib.sha256("\n".join(lines).encode()).hexdigest() != pin["windows_sha256"]:
                raise RuntimeError(f"external corpus {source!r}: window bytes differ from the pin")
    return _pairs(root, cases, source)
