#!/usr/bin/env python3
"""Build a real before/after defect corpus from professionally curated sources.

A case is a real fix. The BEFORE window (the top-level function(s) around the
lines the fix changed, at the parent) carries the defect; the AFTER window
(same function(s) at the fix) should draw nothing for it. Labels are the fix's
own changed lines: location is objective, no hand-written markers. The issue
title's content words are a secondary, grader-only mechanism bar and are never
shown to a model. Windows with private IPs, PEM material, private hosts or
personal identifiers are excluded, never edited.

Sources
  swebench   princeton-nlp/SWE-bench (test split, 2,294 merged fix PRs across
             12 popular Python repositories; SWE-bench Verified marks the 500
             whose problem statements were human-validated). Before files come
             from raw.githubusercontent.com at base_commit; the after file is
             the before file with the gold patch applied (git apply).
  fl4write   this repository's own fix commits (tests/fixtures/history).

Usage: python3 tools/build-history-corpus.py --source swebench --out DIR
"""
from __future__ import annotations

import argparse
import ast
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fl4write import static_checks  # noqa: E402

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.M)
# A corpus is MECE by language: every case has exactly one, from the extension
# of the file the fix changed; every source language is listed; "Other" is
# reported, never hidden.
LANGUAGE_BY_EXT = {".py": "Python", ".java": "Java", ".go": "Go", ".rs": "Rust", ".kt": "Kotlin", ".kts": "Kotlin",
                   ".swift": "Swift", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
                   ".hh": "C++", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
                   ".mjs": "JavaScript", ".cjs": "JavaScript", ".php": "PHP", ".rb": "Ruby", ".cs": "C#", ".scala": "Scala"}
# test paths per language family (a fix's test files are never the reviewed file)
_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|testing|testdata|test_fixtures|__tests__|Tests?)/"           # any language: a test directory
    r"|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$"                          # Python
    r"|_test\.go$"                                                                # Go
    r"|_test\.(c|cc|cpp|cxx)$|(^|/)test_[^/]*\.(c|cc|cpp|cxx)$"                 # C / C++
    r"|(^|/)[A-Z][A-Za-z0-9]*(Test|Tests|IT|TestCase)\.java$"                    # Java (case-sensitive: IcebergSplit is source)
    r"|Tests?\.kt$|(^|/)test/"                                                    # Kotlin
    r"|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)(tests?|spec|__tests__)/[^/]*\.[cm]?[jt]sx?$"
    r"|(^|/)(test|tests)[-_./][^/]*\.[cm]?[jt]sx?$"                               # JS/TS incl. test-utils helpers
    r"|Test\.php$|_test\.php$"
    r"|_spec\.rb$|_test\.rb$"
    r"|Tests?\.swift$")
_TEST_FRAMEWORK_IMPORT_RE = re.compile(
    r"from\s+['\"](@testing-library|jest|vitest|mocha|chai|sinon|pytest|unittest)|require\(['\"](@testing-library|jest|vitest|mocha|chai|sinon)")


def looks_like_test_file(path: str, text: str | None) -> bool:
    """Path rules, then content: a JS/TS helper that imports a test framework is test infra."""
    if _TEST_PATH_RE.search(path):
        return True
    return bool(text and language_of(path) in ("JavaScript", "TypeScript") and _TEST_FRAMEWORK_IMPORT_RE.search(text))




# C++ evidence a C header does not carry; `cstdint`/`cstddef` includes and a bare
# `a::b` in a comment were false positives on C libraries (audit chunk 3, zstd)
_CPP_HEADER_HINTS = re.compile(r"\bnamespace\b|\btemplate\s*<|\b(?:std|boost|absl|llvm|clang|folly|fmt|nlohmann|tensorflow|torch)::\w+"
                               r"|#include\s*<(string|vector|map|memory|utility|algorithm|type_traits|functional|iostream|unordered_map|set|array|optional|variant)>"
                               r"|\bclass\s+\w+\s*(?::[^{]*)?\{[^}]*\b(public|private|protected)\s*:|\busing\s+namespace\b")


def language_of(path: str, text: str | None = None) -> str:
    """Language from the extension; a header is classified by its content when
    the text is at hand (audit A: 52 of 56 `.h` selections were C++)."""
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return "Other"
    ext = "." + name.rsplit(".", 1)[-1].lower()
    lang = LANGUAGE_BY_EXT.get(ext, "Other")
    if lang == "C" and ext == ".h" and text is not None and _CPP_HEADER_HINTS.search(text):
        return "C++"
    return lang


def is_source_path(path: str, text: str | None = None) -> bool:
    """A known source language and not a test file (the per-language rules above)."""
    return language_of(path, text) != "Other" and not looks_like_test_file(path, text)


def line_window(src_text: str, changed: list[int]) -> tuple[int, int]:
    """Non-Python windows are line neighbourhoods: the changed lines with 40
    lines of context on each side, capped at MAX_WINDOW. (Only Python gets
    syntactic windows; a parser per language is the follow-up.)"""
    n = len(src_text.splitlines())
    lo, hi = max(1, min(changed) - 40), min(n, max(changed) + 40)
    if hi - lo > MAX_WINDOW:
        c = min(max(min(changed), MAX_WINDOW // 2 + 1), max(n - MAX_WINDOW // 2, 1))
        lo, hi = c - MAX_WINDOW // 2, c + MAX_WINDOW // 2
    return lo, min(hi, n)


SOURCES: dict[str, dict] = {
    "swebench": {"dataset": "princeton-nlp/SWE-bench", "config": "default", "split": "test", "rows": 2294,
                 "id": "instance_id", "patch": "patch", "commit": "base_commit", "title": "problem_statement"},
    "swebench_multilingual": {"dataset": "SWE-bench/SWE-bench_Multilingual", "config": "default", "split": "test",
                              "id": "instance_id", "patch": "patch", "commit": "base_commit", "title": "problem_statement"},
    "swebench_polybench": {"dataset": "AmazonScience/SWE-PolyBench", "config": "default", "split": "test",
                           "id": "instance_id", "patch": "patch", "commit": "base_commit", "title": "problem_statement",
                           "language": "language", "only": ("task_category", "Bug Fix")},
    "multi_swe_bench": {"hf_files": "ByteDance-Seed/Multi-SWE-bench", "id": "instance_id", "patch": "fix_patch",
                        "commit": ("base", "sha"), "title": "title", "max_file_mb": 50},
}
# personal identifiers only; private hosts and IPs are the in-tree MP9 check's job (static_checks)
HOST_RE = re.compile(r"@gmail|@kyanite|simongonzalez" + r"decruz|\.ts\.net", re.I)
# credential shapes in any language (the in-tree MP9 scan is Python-oriented)
CREDENTIAL_RE = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b"                      # AWS access key id
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b"           # GitHub tokens
    r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"         # Slack tokens
    r"|\bsk_live_[0-9A-Za-z]{16,}\b"             # Stripe live keys
    r"|\bAIza[0-9A-Za-z_-]{35}\b"                # Google API keys
    r"|-----BEGIN\ [A-Z\ ]*PRIVATE\ KEY-----"
    r"|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"  # RFC1918
    r"|\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b",    # CGNAT (Tailscale)
    re.X)
STOP = set("fix fixe fixed fixes crash crashes wrong properly instead without after before which their these those about against between through during above below other every either neither always never into onto over under from with that this when where while have has been having were will would should could also more most less least very much many such than then them they there here just only still already once both each any all some none nothing when does doesn don didn issue python errorbug failing fails fail raised raises raise expected actual using used use would could should".split())
SWEBENCH_ROWS = ("https://datasets-server.huggingface.co/rows?dataset=princeton-nlp/{name}"
                 "&config=default&split=test&offset={offset}&length=100")
MAX_WINDOW = 220


def ranges(diff_text: str, side: str) -> list[int]:
    """Line numbers a unified diff really EDITS on one side — deletions on the
    old side, insertions on the new — plus the anchor line of a pure
    insertion (old side) or pure deletion (new side). Hunk-header counts
    include context lines and must not be used (audit B: 36,625 header labels
    against 8,459 real deletions on SWE-bench)."""
    edits: set[int] = set()
    anchors: set[int] = set()
    old = new = 0
    for line in diff_text.splitlines():
        m = HUNK.match(line)
        if m:
            a, b, c, d = m.groups()
            old, new = int(a), int(c)
            if (b or 1) == "0":
                anchors.add(("old", old))
            if (d or 1) == "0":
                anchors.add(("new", new))
            continue
        if line.startswith(("diff --git", "index ", "--- ", "+++ ", "@@", "\\")):
            continue
        if line.startswith("-"):
            edits.add(("old", old))
            old += 1
        elif line.startswith("+"):
            edits.add(("new", new))
            new += 1
        elif line.startswith(" ") or line == "":
            old += 1
            new += 1
    return sorted({ln for which, ln in edits | anchors if which == side})

def _stmt_span(node: ast.stmt) -> tuple[int, int]:
    """(first line, last line) of a statement, decorators included."""
    start = node.lineno
    for dec in getattr(node, "decorator_list", []):
        start = min(start, dec.lineno)
    return start, node.end_lineno or node.lineno


def _enclosing(tree: ast.Module, ln: int) -> ast.stmt | None:
    """The top-level statement whose span contains ln, else the first after it."""
    after = None
    for node in tree.body:
        s, e = _stmt_span(node)
        if s <= ln <= e:
            return node
        if s > ln and (after is None or s < after.lineno):
            after = node
    return after


def window(src_text: str, changed: list[int]) -> tuple[int, int]:
    """A window of WHOLE statements around the changed lines: parseable on its
    own (never cut mid-statement). The enclosing top-level def/class when it
    fits; otherwise whole statements of its body around the change; module-level
    changes take the statement plus its neighbours."""
    tree = ast.parse(src_text)
    spans: list[tuple[int, int]] = []
    for ln in changed:
        top = _enclosing(tree, ln)
        if top is None:
            continue
        s, e = _stmt_span(top)
        if e - s > MAX_WINDOW and isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and top.body:
            inner = [(max(1, ln - 12), min(len(src_text.splitlines()), ln + 12))]
            for st in top.body:
                ss, se = _stmt_span(st)
                if any(ss <= hi and se >= lo for lo, hi in inner):
                    spans.append((ss, se))
        else:
            spans.append((s, e))
    if not spans:
        return 1, min(len(src_text.splitlines()), MAX_WINDOW)
    start, end = min(s for s, _ in spans), max(e for _, e in spans)
    return start, end


def words(title: str) -> list[str]:
    body = title.split("\n", 1)[0]
    body = re.sub(r"\[[^\]]*\]", " ", body)
    return sorted({w for w in re.findall(r"[A-Za-z_]{5,}", body.lower()) if w not in STOP})


def leaky(text: str, path: str) -> bool:
    """Credential shapes, private addresses, PEM blocks and personal identifiers
    in any language (CREDENTIAL_RE, HOST_RE) plus the in-tree MP9 scan. A hit
    excludes the window; nothing is edited."""
    return bool(any(sf.pattern_id == "MP9" for sf in static_checks.scan_text(text, path))
                or CREDENTIAL_RE.search(text) or HOST_RE.search(text) or "[redacted]" in text)


def _issue_key(repo: str, issues: object, title: object) -> str:
    """One reported issue = one defect: the issue number when the dataset
    carries it, else a hash of the normalised title."""
    numbers = re.findall(r"\d{3,}", str(issues or ""))
    if numbers:
        return f"{repo}#{numbers[0]}"
    norm = re.sub(r"\s+", " ", str(title or "")).strip().lower()
    return f"{repo}@{hashlib.sha1(norm.encode()).hexdigest()[:12]}"


def split_patch(patch: str) -> dict[str, str]:
    """{path: single-file diff} from a multi-file unified diff."""
    out: dict[str, str] = {}
    for section in re.split(r"^(?=diff --git )", patch, maxsplit=0, flags=re.MULTILINE):
        m = re.match(r"diff --git a/(\S+) b/(\S+)", section)
        if m:
            out[m.group(2)] = section
    return out


def atomic_write(path: Path, text: str) -> None:
    """MP5: manifests are written through a temporary file and renamed."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def fetch(url: str, retries: int = 4) -> str:
    """GET with retry/backoff (datasets-server rate-limits at 429) and, for the
    Hugging Face file CDN, redirects followed ONLY to https hosts under
    huggingface.co / hf.co — explicit hops, never the product's model route."""
    from fl4write import http_client  # noqa: PLC0415  (no-proxy opener)

    req_headers = {"User-Agent": "fl4write-corpus-builder"}
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with http_client.urlopen(req, timeout=120) as r:
                return r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 502, 503) and attempt < retries - 1:
                time.sleep(15 * (attempt + 1))
                continue
            cur_host = urllib.parse.urlsplit(url).hostname or ""
            is_hf = cur_host == "huggingface.co" or cur_host.endswith(".huggingface.co") or cur_host.endswith(".hf.co")
            if exc.code in (301, 302, 303, 307, 308) and is_hf:
                hop = urllib.parse.urljoin(url, exc.headers.get("Location", ""))
                host = urllib.parse.urlparse(hop).hostname or ""
                if hop.startswith("https://") and (host == "huggingface.co" or host.endswith(".huggingface.co") or host.endswith(".hf.co")):
                    url = hop
                    continue
            raise
    raise OSError(f"fetch failed after {retries} attempts: {url[:80]}")


def apply_patch(path: str, before: str, sub_patch: str) -> str:
    rel = Path(path)
    if not path or rel.is_absolute() or ".." in rel.parts or "\x00" in path:
        raise ValueError(f"unsafe patch path: {path!r}")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d).resolve()
        target = (root / rel).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"patch path escapes scratch root: {path!r}") from exc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(before)
        pf = root / "p.diff"
        pf.write_text(sub_patch)
        r = subprocess.run(["git", "init", "-q", "."], cwd=root, capture_output=True)
        r = subprocess.run(["git", "apply", "--whitespace=nowarn", "p.diff"], cwd=root, capture_output=True, text=True)
        if r.returncode != 0:
            raise ValueError(f"patch does not apply: {r.stderr.strip()[:80]}")
        return target.read_text()


def build_case(spec: dict) -> tuple[dict | None, str | None]:
    """spec: id, path, sub_patch, before (text), optional after (text, when the
    fix is a whole commit rather than a sub-patch). Returns (case_row, None) or
    (None, reason)."""
    try:
        before = spec["before"]
        sub = spec["sub_patch"]
        after = spec["after"] if "after" in spec else apply_patch(spec["path"], before, sub)
        if not is_source_path(spec["path"], before):
            return None, "test infrastructure by content or unknown language"
        if not before.strip() or not after.strip():
            return None, "empty side"
        b_lines, a_lines = ranges(sub, "old"), ranges(sub, "new")
        language = language_of(spec["path"], before)
        win = window if language == "Python" else line_window
        b0, b1 = win(before, b_lines)
        a0, a1 = win(after, a_lines)
        bw = textwrap.dedent("\n".join(before.splitlines()[b0 - 1:b1])) + "\n"
        aw = textwrap.dedent("\n".join(after.splitlines()[a0 - 1:a1])) + "\n"
        if bw == aw:
            return None, "window unchanged"
        if language == "Python":
            for w in (bw, aw):  # a window that is not a parseable module is a broken window
                ast.parse(w)
        for side, w in (("before", bw), ("after", aw)):
            if leaky(w, spec["path"]):
                return None, f"credential/host material in {side}"
        bl = [ln - b0 + 1 for ln in b_lines if b0 <= ln <= b1]
        al = [ln - a0 + 1 for ln in a_lines if a0 <= ln <= a1]
        if not bl:
            return None, "changed lines outside window"
        return {"id": spec["id"], "fix": spec.get("fix", ""), "repo": spec.get("repo", ""), "path": spec["path"],
                "language": language,
                "issue_key": spec.get("issue_key"),
                "before_lines": bl, "after_lines": al, "mechanism_words": words(spec.get("title", "")),
                "before_window": [b0, b1], "after_window": [a0, a1], "verified": bool(spec.get("verified")),
                "before_text": bw, "after_text": aw}, None
    except (SyntaxError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:60]}"


def load_swebench() -> list[dict]:
    rows, offset = [], 0
    while True:
        page = json.loads(fetch(SWEBENCH_ROWS.format(name="SWE-bench", offset=offset)))
        got = page.get("rows", [])
        rows += [r["row"] for r in got]
        if len(got) < 100:
            break
        offset += 100
    verified: set[str] = set()
    try:
        offset = 0
        while True:
            page = json.loads(fetch(SWEBENCH_ROWS.format(name="SWE-bench_Verified", offset=offset)))
            got = page.get("rows", [])
            verified |= {r["row"]["instance_id"] for r in got}
            if len(got) < 100:
                break
            offset += 100
    except OSError:
        pass
    for r in rows:
        r["verified"] = r["instance_id"] in verified
    return rows


def load_rows(source: str) -> list[dict]:
    """Every row of a datasets-server source (paged), or every JSONL row of a
    per-language-directory source (files above max_file_mb are skipped: a 750 MB
    single-repo file is not a corpus, it is an outlier)."""
    spec = SOURCES[source]
    if "dataset" in spec:
        rows, offset = [], 0
        while True:
            page = json.loads(fetch(f"https://datasets-server.huggingface.co/rows?dataset={spec['dataset']}"
                                    f"&config={spec['config']}&split={spec['split']}&offset={offset}&length=100"))
            got = page.get("rows", [])
            rows += [r["row"] for r in got]
            if len(got) < 100:
                break
            offset += 100
        return rows
    hf = spec["hf_files"]
    tree = json.loads(fetch(f"https://huggingface.co/api/datasets/{hf}/tree/main"))
    rows = []
    for top in tree:
        sub = top.get("path", "")
        if sub.startswith(".") or "." in sub.split("/")[-1:]:
            continue
        try:
            files = json.loads(fetch(f"https://huggingface.co/api/datasets/{hf}/tree/main/{sub}"))
        except OSError:
            continue
        for f in files:
            if not f.get("path", "").endswith(".jsonl") or f.get("size", 0) > spec["max_file_mb"] * 1_000_000:
                continue
            text = fetch(f"https://huggingface.co/datasets/{hf}/resolve/main/{f['path']}")
            rows += [dict(json.loads(ln), _language_dir=sub) for ln in text.splitlines() if ln.strip()]
    return rows


def _dig(row: dict, path) -> object:
    if isinstance(path, tuple):
        cur: object = row
        for key in path:
            cur = (cur or {}).get(key) if isinstance(cur, dict) else None
        return cur
    return row.get(path)


UNSELECTED_EXTENSIONS: collections.Counter = collections.Counter()  # "Other": extensions no rule selects, reported in the pin


def specs_from_rows(rows: list[dict], source: str) -> tuple[list[dict], list[tuple[str, str]]]:
    spec = SOURCES[source]
    specs, excluded = [], []
    for r in rows:
        if "only" in spec and r.get(spec["only"][0]) != spec["only"][1]:
            continue  # not a defect fix (feature, refactoring, testing): out of a defect corpus by rule
        patch = _dig(r, spec["patch"]) or ""
        split_files = split_patch(patch)
        for p in split_files:
            if language_of(p) == "Other" and "." in p.rsplit("/", 1)[-1]:
                UNSELECTED_EXTENSIONS["." + p.rsplit(".", 1)[-1].lower()] += 1
        files = {p: d for p, d in split_files.items() if is_source_path(p)}
        if not files:
            excluded.append((str(r.get(spec["id"])), "no non-test source file in patch"))
            continue
        path = max(files, key=lambda p: len(ranges(files[p], "old")) + len(ranges(files[p], "new")))
        if "Binary files" in files[path] or not ranges(files[path], "old"):
            excluded.append((str(r.get(spec["id"])), "binary patch or no hunk"))
            continue
        churn = len(ranges(files[path], "old")) + len(ranges(files[path], "new"))
        if churn > 160:
            excluded.append((str(r.get(spec["id"])), "too large (>160 changed lines)"))
            continue
        repo = r["repo"] if "/" in str(r.get("repo", "")) else f"{r.get('org', '')}/{r.get('repo', '')}"
        commit = str(_dig(r, spec["commit"]) or "")
        case_id = str(r.get(spec["id"]) or f"{r.get('org', '')}__{r.get('repo', '')}-{r.get('number', '')}")
        if case_id.endswith("-") or case_id in ("", "None"):
            excluded.append((case_id, "no instance id"))
            continue
        title = (str(_dig(r, spec["title"]) or "").strip().splitlines() or [""])[0]
        specs.append({"id": case_id, "repo": repo, "fix": commit, "path": path, "sub_patch": files[path],
                      "url": f"https://raw.githubusercontent.com/{repo}/{commit}/{path}", "title": title,
                      "issue_key": _issue_key(repo, r.get("issue_numbers") or r.get("resolved_issues"), title),
                      "verified": False, "declared_language": r.get("language") or r.get("_language_dir")})
    return specs, excluded


def _is_python_source_path(path: str) -> bool:
    return path.endswith(".py") and not re.search(r"(^|/)(tests?|testing|benchmarks?)/|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$", path)


def specs_from_swebench(rows: list[dict]) -> tuple[list[dict], list[tuple[str, str]]]:
    specs, excluded = [], []
    for r in rows:
        files = {p: d for p, d in split_patch(r["patch"]).items() if _is_python_source_path(p)}
        if not files:
            excluded.append((r["instance_id"], "no non-test .py file in patch"))
            continue
        path = max(files, key=lambda p: len(ranges(files[p], "old")) + len(ranges(files[p], "new")))
        if "Binary files" in files[path]:
            excluded.append((r["instance_id"], "binary patch"))
            continue
        churn = len(ranges(files[path], "old")) + len(ranges(files[path], "new"))
        if churn > 160:
            excluded.append((r["instance_id"], "too large (>160 changed lines)"))
            continue
        title = r["problem_statement"].strip().splitlines()[0] if r["problem_statement"].strip() else ""
        specs.append({"id": r["instance_id"], "repo": r["repo"], "fix": r["base_commit"], "path": path,
                      "sub_patch": files[path], "url": f"https://raw.githubusercontent.com/{r['repo']}/{r['base_commit']}/{path}",
                      "title": title, "issue_key": _issue_key(r["repo"], None, r["problem_statement"]),
                      "verified": r["verified"]})
    return specs, excluded


def fetch_before(spec: dict) -> dict:
    try:
        spec["before"] = fetch(spec["url"])
    except OSError as exc:
        spec["before"] = None
        spec["fetch_error"] = f"{type(exc).__name__}"
    return spec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", choices=("swebench", "swebench_multilingual", "swebench_polybench", "multi_swe_bench", "fl4write"), required=True)
    ap.add_argument("--out", type=Path, required=True, help="corpus output directory")
    ap.add_argument("--limit", type=int, default=None, help="build only the first N specs (smoke)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--rows-cache", type=Path, default=None, help="JSONL cache of SWE-bench rows")
    args = ap.parse_args(argv)
    out = args.out / args.source
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_dir():
            shutil.rmtree(old)
    excluded: list[tuple[str, str]] = []
    cases, n_specs, out = _collect(args, out, excluded)
    _collapse_same_code(out, cases, excluded)
    _collapse_across_sources(args, out, cases, excluded)
    _drop_crossings(out, cases, excluded)
    return _finalize(args, out, cases, excluded, n_specs)


def _write_cases(out: Path, specs: list[dict], excluded: list[tuple[str, str]], workers: int) -> dict:
    """Build every spec in parallel and write the cases under out/<case-id>/."""
    cases: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for spec, (case, reason) in zip(specs, pool.map(build_case, specs), strict=True):
            if case is None:
                excluded.append((spec["id"], reason or "unknown"))
                continue
            d = out / case["id"]
            d.mkdir()
            (d / "before.py.txt").write_text(case.pop("before_text"))
            (d / "after.py.txt").write_text(case.pop("after_text"))
            cases[case["id"]] = case
    return cases


def _rows_for(args: argparse.Namespace) -> list[dict]:
    """The source's rows, cached beside the output so a rerun never re-pages."""
    if args.source == "swebench":
        if args.rows_cache and args.rows_cache.exists():
            return [json.loads(ln) for ln in args.rows_cache.read_text().splitlines() if ln.strip()]
        rows = load_swebench()
        if args.rows_cache:
            args.rows_cache.parent.mkdir(parents=True, exist_ok=True)
            args.rows_cache.write_text("\n".join(json.dumps(r) for r in rows))
        return rows
    cache = args.out / f"{args.source}-rows.jsonl"
    if cache.exists():
        return [json.loads(ln) for ln in cache.read_text().splitlines() if ln.strip()]
    rows = load_rows(args.source)
    cache.write_text("\n".join(json.dumps(r) for r in rows))
    return rows


def _collect_registry(args: argparse.Namespace, out: Path, excluded: list[tuple[str, str]]) -> tuple[dict, int]:
    """swebench and the registry sources: rows -> specs -> fetched -> built."""
    rows = _rows_for(args)
    specs, ex = specs_from_swebench(rows) if args.source == "swebench" else specs_from_rows(rows, args.source)
    excluded += ex
    print(f"rows {len(rows)} -> specs {len(specs)}", flush=True)
    if args.limit:
        specs = specs[: args.limit]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        specs = list(pool.map(fetch_before, specs))
    kept = []
    for spec in specs:
        if spec.get("before") is None:
            excluded.append((spec["id"], "fetch " + spec.get("fetch_error", "failed")))
        else:
            kept.append(spec)
    return _write_cases(out, kept, excluded, args.workers), len(specs)


def _fl4write_specs(excluded: list[tuple[str, str]]) -> list[dict]:
    """This repository's own fix commits: a non-test source file and a test,
    <= 80 changed lines; BEFORE from the parent, AFTER from the fix."""
    def git(*a: str) -> str:
        return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout

    specs = []
    for row in git("log", "origin/main", "--format=%H%x09%P%x09%s", "--no-merges").splitlines():
        sha, parents, subject = row.split("\t")
        if not re.match(r"^fix(\(|:)", subject):
            continue
        parent = parents.split()[0]
        cols = [ln.split("\t") for ln in git("diff", "--numstat", parent, sha).strip().splitlines()]
        src = [(pth, int(a), int(d)) for a, d, pth in cols
               if pth.startswith("fl4write/") and pth.endswith(".py") and a != "-"]
        tests = [pth for a, d, pth in cols if pth.startswith("tests/")]
        if not src or not tests:
            continue
        path = max(src, key=lambda t: t[1] + t[2])[0]
        if sum(t[1] + t[2] for t in src) > 80:
            excluded.append((sha, "too large (>80 changed lines across source)"))
            continue
        sub = git("diff", "-U0", parent, sha, "--", path)
        if sub.strip():
            specs.append({"id": f"hist-{sha[:10]}", "repo": "", "fix": sha, "path": path, "sub_patch": sub,
                          "before": git("show", f"{parent}:{path}"), "after": git("show", f"{sha}:{path}"),
                          "title": subject, "verified": False, "tests": tests})
    return specs


def _collect_fl4write(out: Path, excluded: list[tuple[str, str]]) -> tuple[dict, int, Path]:
    out = out.parent / "history"
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_dir():
            shutil.rmtree(old)
    specs = _fl4write_specs(excluded)
    cases = _write_cases(out, specs, excluded, 1)
    for case in cases.values():
        case["tests"] = next(s["tests"] for s in specs if s["id"] == case["id"])
    return cases, len(specs), out


def _collect(args: argparse.Namespace, out: Path, excluded: list[tuple[str, str]]) -> tuple[dict, int, Path]:
    """(every case of the source; specs tried; the directory they were written to)."""
    if args.source == "fl4write":
        return _collect_fl4write(out, excluded)
    cases, n = _collect_registry(args, out, excluded)
    return cases, n, out


def _collapse_same_code(out: Path, cases: dict, excluded: list[tuple[str, str]]) -> None:
    # MECE within a source: the same code is ONE case. Two fixes at the same
    # base state of the same function (two issues, one body) collapse into the
    # case with the larger fix; the others are recorded as its aliases.
    by_body: dict[tuple[str, str], str] = {}
    for cid in sorted(cases):
        key = (cases[cid]["path"], hashlib.sha256((out / cid / "before.py.txt").read_bytes()).hexdigest())
        if key not in by_body:
            by_body[key] = cid
            continue
        keep, drop = by_body[key], cid
        if sum(len(cases[drop]["before_lines"]) for _ in [0]) > len(cases[keep]["before_lines"]):
            keep, drop = drop, keep
            by_body[key] = keep
        cases[keep].setdefault("aliases", []).append(drop)
        excluded.append((drop, f"same code as {keep} (collapsed)"))
        cases.pop(drop)
        shutil.rmtree(out / drop)

def _collapse_across_sources(args: argparse.Namespace, out: Path, cases: dict, excluded: list[tuple[str, str]]) -> None:
    # MECE at the defect level: two PRs for the same reported issue are one
    # defect (audit chunk 3: 24 pairs, 48 cases). Keep the larger fix.
    by_issue: dict[str, str] = {}
    for cid in sorted(cases, key=lambda c: -len(cases[c]["before_lines"])):
        key = cases[cid].get("issue_key")
        if not key:
            continue
        if key in by_issue:
            cases[by_issue[key]].setdefault("aliases", []).append(cid)
            excluded.append((cid, f"same issue as {by_issue[key]} (collapsed)"))
            cases.pop(cid)
            shutil.rmtree(out / cid)
        else:
            by_issue[key] = cid
    # MECE across sources built into the same root: a case already carried by an
    # earlier source (same repository, commit and path, or the same BEFORE body)
    # is not built twice.
    for other in sorted(args.out.parent.glob("*/cases.json")) + sorted(args.out.glob("*/cases.json")):
        if other.resolve() == (out / "cases.json").resolve():
            continue
        prior = json.loads(other.read_text())["cases"]
        prior_keys = {(c.get("repo", ""), c["fix"], c["path"]) for c in prior.values()}
        prior_issues = {c.get("issue_key") for c in prior.values() if c.get("issue_key")}
        prior_bodies = {hashlib.sha256((other.parent / cid / "before.py.txt").read_bytes()).hexdigest()
                        for cid in prior if (other.parent / cid / "before.py.txt").exists()}
        prior_after = {hashlib.sha256((other.parent / cid / "after.py.txt").read_bytes()).hexdigest()
                       for cid in prior if (other.parent / cid / "after.py.txt").exists()}
        for cid in sorted(cases):
            c = cases[cid]
            body = hashlib.sha256((out / cid / "before.py.txt").read_bytes()).hexdigest()
            after_body = hashlib.sha256((out / cid / "after.py.txt").read_bytes()).hexdigest()
            if ((c.get("repo", ""), c["fix"], c["path"]) in prior_keys or body in prior_bodies or body in prior_after
                    or (c.get("issue_key") and c["issue_key"] in prior_issues)):
                excluded.append((cid, f"already carried by {other.parent.name}"))
                cases.pop(cid)
                shutil.rmtree(out / cid)
            elif after_body in prior_bodies:
                # the same code is never both clean (here) and defective (there)
                excluded.append((cid, f"after body is a before body in {other.parent.name}"))
                cases.pop(cid)
                shutil.rmtree(out / cid)

def _drop_crossings(out: Path, cases: dict, excluded: list[tuple[str, str]]) -> None:
    # the same code must never be both clean and defective: an AFTER window whose
    # body is some case's BEFORE window (a later fix touched the same function)
    # is dropped — a finding there would be a false positive for one case and a
    # true positive for another (red team, history benchmark)
    before_bodies = {hashlib.sha256((out / cid / "before.py.txt").read_bytes()).hexdigest() for cid in cases}
    crossed = [cid for cid in cases
               if hashlib.sha256((out / cid / "after.py.txt").read_bytes()).hexdigest() in before_bodies]
    for cid in crossed:
        excluded.append((cid, "after body is a before body (same code labelled clean and defective)"))
        cases.pop(cid)
        shutil.rmtree(out / cid)

def _finalize(args: argparse.Namespace, out: Path, cases: dict, excluded: list[tuple[str, str]], n_specs: int) -> int:
    body = {k: {kk: vv for kk, vv in v.items()} for k, v in cases.items()}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    atomic_write(out / "cases.json", json.dumps(
        {"schema": "fl4write.reliability-corpus-history/v1", "source": args.source, "digest": digest,
         "cases": body, "excluded": [{"id": i, "reason": r} for i, r in excluded]}, indent=1, sort_keys=True))
    if args.source in SOURCES:
        corpora = Path(__file__).resolve().parent / "corpora"
        corpora.mkdir(exist_ok=True)
        by_lang = Counter(c.get("language", "Python") for c in body.values())
        rows_cache = next(iter(args.out.glob(f"{args.source}-rows*.jsonl")), None)
        rows_sha = hashlib.sha256(rows_cache.read_bytes()).hexdigest() if rows_cache else None
        window_lines = sorted(f"{cid} {hashlib.sha256((out / cid / 'before.py.txt').read_bytes()).hexdigest()} "
                              f"{hashlib.sha256((out / cid / 'after.py.txt').read_bytes()).hexdigest()}" for cid in cases)
        windows_sha = hashlib.sha256("\n".join(window_lines).encode()).hexdigest()
        pin = {"source": {**SOURCES[args.source], **({"rows_sha256": rows_sha} if rows_sha else {})},
               "builder": f"tools/build-history-corpus.py --source {args.source}", "built_cases": len(cases), "digest": digest,
               "by_language": dict(sorted(by_lang.items())), "by_repo": dict(sorted(Counter(c.get("repo", "") for c in body.values()).items())),
               "verified_in_built": sum(1 for c in body.values() if c.get("verified")),
               "windows_sha256": windows_sha,  # binds the window bytes, not only the metadata
               "unselected_extensions": dict(UNSELECTED_EXTENSIONS.most_common()),  # "Other", reported
               "excluded": dict(Counter(r.split(":")[0].split(" in ")[0] for _, r in excluded))}
        atomic_write(corpora / f"{args.source}.json", json.dumps(pin, indent=1, sort_keys=True) + "\n")
        print(f"pinned tools/corpora/{args.source}.json: by_language {pin['by_language']}")
    print(f"built {len(cases)} cases, excluded {len(excluded)}; digest {digest[:16]}; reasons: {dict(Counter(r.split(':')[0].split(' in ')[0] for _, r in excluded))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
