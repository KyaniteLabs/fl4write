#!/usr/bin/env python3
"""Is the real-defect corpus MECE — mutually exclusive, collectively exhaustive —
by language?

Exclusive: every case has exactly one language, taken from the extension of the
file the fix changed, and it equals the language recorded at build time; no
case (repository, commit, path, BEFORE window) appears twice across sources; no
window body is shared by two cases; the same code is never both a BEFORE and an AFTER window,
across sources included.

Collective: every language the builder knows is either covered (cases, sources)
or listed as a gap with the reason; "Other" (an extension outside the table)
is reported, never hidden.

  python3 tools/corpora-mece.py            # checks every corpus present on this machine
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from fl4write.reliability_history import EXTERNAL_ROOT, ROOT as IN_TREE, _read  # noqa: E402

_spec = importlib.util.spec_from_file_location("b", REPO / "tools" / "build-history-corpus.py")
_b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_b)
LANGUAGE_BY_EXT = _b.LANGUAGE_BY_EXT
KNOWN_LANGUAGES = sorted(set(LANGUAGE_BY_EXT.values()))


def corpora() -> dict[str, tuple[Path, dict]]:
    """source -> (root, cases.json) for every corpus present."""
    found: dict[str, tuple[Path, dict]] = {}
    if (IN_TREE / "cases.json").exists():
        found["history"] = (IN_TREE, _read(IN_TREE))
    for pin_path in sorted((REPO / "tools" / "corpora").glob("*.json")):
        source = pin_path.stem
        root = EXTERNAL_ROOT / source
        if (root / "cases.json").exists():
            found[source] = (root, _read(root))
    return found


def check(verbose: bool = True) -> dict:
    """Two passes, so the result does not depend on source order (the first
    version was order-dependent: reversed, it found 17 crossings the forward
    order hid — audit A). Pass one indexes every case, body and label; pass two
    compares everything against everything."""
    problems: list[str] = []
    seen_keys: dict[tuple, str] = {}
    before_bodies: dict[str, str] = {}
    after_bodies: dict[str, str] = {}
    by_language: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    other: collections.Counter = collections.Counter()
    total = 0
    sources = sorted(corpora().items())
    for source, (root, data) in sources:
        for cid, row in data["cases"].items():
            total += 1
            lang = row.get("language") or ("Python" if source == "history" else _b.language_of(row["path"]))
            derived = _b.language_of(row["path"], (root / cid / "before.py.txt").read_text(encoding="utf-8"))
            # a header's C/C++ is judged by content at build time on the WHOLE file;
            # the window may lack the hint, so for .h the recorded C/C++ stands
            header_ok = row["path"].endswith(".h") and lang in ("C", "C++") and derived in ("C", "C++")
            if lang != derived and not header_ok:
                problems.append(f"{source}/{cid}: recorded language {lang!r} != derived {derived!r}")
            if lang == "Other":
                other[row["path"].rsplit(".", 1)[-1]] += 1
            by_language[lang][source] += 1
            tag = f"{source}/{cid}"
            bw = hashlib.sha256((root / cid / "before.py.txt").read_bytes()).hexdigest()
            aw = hashlib.sha256((root / cid / "after.py.txt").read_bytes()).hexdigest()
            key = (row.get("repo", ""), row["fix"], row["path"], bw)
            if key in seen_keys and seen_keys[key] != tag:
                problems.append(f"duplicate case {key[:3]}: {seen_keys[key]} and {tag}")
            seen_keys[key] = tag
            if bw in before_bodies:
                problems.append(f"shared BEFORE body: {tag} and {before_bodies[bw]}")
            if aw in after_bodies:
                problems.append(f"shared AFTER body: {tag} and {after_bodies[aw]}")
            before_bodies.setdefault(bw, tag)
            after_bodies.setdefault(aw, tag)
        for pin_key, pin_value in (data.get("unselected_extensions") or {}).items():
            other[pin_key] += pin_value
    # the same code is never both clean and defective — across sources included
    for aw, after_tag in after_bodies.items():
        if aw in before_bodies and before_bodies[aw] != after_tag:
            problems.append(f"AFTER body is a BEFORE body: {after_tag} and {before_bodies[aw]}")
    gaps = [lang for lang in KNOWN_LANGUAGES if lang not in by_language]
    table = {lang: dict(sources_) for lang, sources_ in sorted(by_language.items(), key=lambda kv: -sum(kv[1].values()))}
    if verbose:
        print(f"MECE check over {total} cases in {len(sources)} corpora")
        print(f"  {'language':12s} {'cases':>6s}  sources")
        for lang, sources_ in table.items():
            print(f"  {lang:12s} {sum(sources_.values()):6d}  {sources_}")
        if other:
            print(f"  {'Other':12s} {sum(other.values()):6d}  by extension {dict(other.most_common(12))}")
        print(f"  gaps (known languages with no case): {gaps or 'none'}")
        print(f"  problems: {len(problems)}")
        for p in problems[:30]:
            print("   ", p)
    return {"total": total, "by_language": table, "other": dict(other), "gaps": gaps, "problems": problems}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--allow-gaps", action="store_true", help="exit 0 even when known languages have no case")
    args = ap.parse_args(argv)
    out = check()
    if out["problems"]:
        return 1
    return 0 if (args.allow_gaps or not out["gaps"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
