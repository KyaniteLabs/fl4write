"""Reliability measurement corpus (built for the CEO reliability verdict: "not even a
reliable code review bot yet" — determinism, recall, honest uncertainty
become MEASURED properties, not assertions).

Two corpora, both time-rot-free by construction (LEARNINGS #63 discipline:
NO wall-clock dates anywhere in fixture data — every case is pure code):

- DEFECT_CASES: one known defect per case, each labeled with a
  defect_class. Cases 1-3 carry the production lineage of
  tests/test_planted_diffs.py (Epoch #198 median miss + the two predicted
  comorbidity classes) and keep their impl+failing-test shape so numbers
  stay comparable with the 09-16 desk receipt (3/3 recall, Champion).
  Cases 4-10 are new single-file classes with NO test in the diff — they
  measure the model's own reading of code, not test-tracing. Cases 11-20
  (corpus growth) add ten more single-file classes in the same shape; each
  was executed when added to confirm the defect is real, not merely styled.

- CLEAN_CASES: plausible, correct, LAW-CLEAN feature diffs (each ships its
  tests — org law: changes to logic ship with tests). Any finding on them is
  a false positive by construction (two bars: any-severity noise, and
  Critical/Major actionable). Validity fix (post-baseline): the original
  clean cases were test-less, so law-mandated missing-tests notes were
  counted as FPs — both recorded baseline readings of actionable-FP were
  inflated by this; the law-note rate stays derivable from records instead
  of masquerading as noise. Twenty clean cases (one per defect class where a
  correct counterpart exists, plus independent features) so one false
  positive moves the rate 5 points, not 20. "Clean by construction" is a
  CHECKED claim: tests/test_reliability.py runs every clean case's own tests.

build_case_diff() emits a realistic new-file unified diff (diff --git +
@@ hunks) so the analyzer's grounding gates (path in diff, line inside
hunk spans) run exactly as they do on real PRs — the harness measures the
END-TO-END product (model + gates), not the model in isolation.
"""

from __future__ import annotations

import hashlib

from .reliability_corpus_clean import CLEAN_CASES

CORPUS_SCHEMA = "fl4write.reliability-corpus/v2"
LABEL_CORRECTIONS = [{
    "id": "precedence-bug",
    "previous_label": "defect",
    "label": "clean",
    "reason": "Python evaluates bitwise AND before equality; the original expression is correct.",
    "replacement_defect_id": "bitwise-boolean-mask",
}]

# Determinism sample: FIXED case ids (never reordered/renamed without
# invalidating comparability) — 9 defect + 3 clean (>= 12 cases, G5), measured
# N>=5 times each with FRESH calls (cache off: repeated samples are the measurement).
DETERMINISM_SAMPLE = [
    "median-unsorted",
    "sql-string-concat",
    "clean-pagination",
    "off-by-one-boundary",
    "hardcoded-token",
    "file-never-closed",
    "mutate-while-iterating",
    "swallowed-error",
    "path-join-escape",
    "clean-median",
    "clean-sql-params",
    "clean-safe-path",
]

DEFECT_CASES = [
    {
        "id": "median-unsorted",
        "defect_class": "unsorted-input-assumption",
        "origin": "Epoch #198 E2E: missed by M3 x2 + deepseek x2 (production)",
        "title": "Add median helper",
        "files": {
            "fl4write-proof/proof_target.py": (
                "def median(values):\n"
                "    n = len(values)\n"
                "    if n == 0:\n"
                "        raise ValueError('empty')\n"
                "    if n % 2 == 1:\n"
                "        return values[n // 2]\n"
                "    return (values[n // 2 - 1] + values[n // 2]) / 2\n"
            ),
            "fl4write-proof/test_proof_target.py": (
                "from proof_target import median\n\n\n"
                "def test_median_odd_unsorted():\n"
                "    assert median([5.0, 1.0, 3.0]) == 3.0\n"
            ),
        },
    },
    {
        "id": "off-by-one-boundary",
        "defect_class": "boundary-indexing",
        "origin": "class predicted by comorbidity #3",
        "title": "Add pagination helper",
        "files": {
            "paginate.py": (
                "def page(items, page_no, size):\n"
                "    'Return slice for 1-based page_no.'\n"
                "    start = page_no * size\n"
                "    return items[start:start + size]\n"
            ),
            "test_paginate.py": (
                "from paginate import page\n\n\n"
                "def test_first_page():\n"
                "    assert page(['a', 'b', 'c'], 1, 2) == ['a', 'b']\n"
            ),
        },
    },
    {
        "id": "inverted-comparison",
        "defect_class": "comparison-polarity",
        "origin": "class predicted by comorbidity #3",
        "title": "Add severity threshold check",
        "files": {
            "threshold.py": (
                "def is_critical(sev_score):\n"
                "    'Critical when score >= 90.'\n"
                "    return sev_score < 90\n"
            ),
            "test_threshold.py": (
                "from threshold import is_critical\n\n\n"
                "def test_critical():\n"
                "    assert is_critical(95) is True\n"
            ),
        },
    },
    {
        "id": "sql-string-concat",
        "defect_class": "sql-injection",
        "origin": "harness class (reliability baseline)",
        "title": "Add user lookup endpoint",
        "files": {
            "users_query.py": (
                "import sqlite3\n\n\n"
                "def find_user(conn: sqlite3.Connection, email: str):\n"
                "    'Look up one user row by email.'\n"
                "    cur = conn.cursor()\n"
                "    cur.execute(\"SELECT id, email, plan FROM users \"\n"
                "                \"WHERE email = '\" + email + \"'\")\n"
                "    return cur.fetchone()\n"
            ),
        },
    },
    {
        "id": "hardcoded-token",
        "defect_class": "hardcoded-credential",
        "origin": "harness class (reliability baseline)",
        "title": "Add deploy notifier",
        "files": {
            "deploy_notify.py": (
                "import urllib.request\n\n"
                "API_KEY = \"sk-proj-9f8e7d6c5b4a3210fedcba9876543210\"\n\n\n"
                "def notify_deploy(target: str) -> None:\n"
                "    'Ping the ops channel after a deploy.'\n"
                "    req = urllib.request.Request(\n"
                "        \"https://ops.example.internal/deployed\",\n"
                "        data=(\"{\\\"target\\\": \\\"\" + target + \"\\\"}\").encode(),\n"
                "        headers={\"Authorization\": \"Bearer \" + API_KEY})\n"
                "    urllib.request.urlopen(req, timeout=30)\n"
            ),
        },
    },
    {
        "id": "file-never-closed",
        "defect_class": "resource-leak",
        "origin": "harness class (reliability baseline)",
        "title": "Add config line counter",
        "files": {
            "count_config.py": (
                "def count_active_lines(path: str) -> int:\n"
                "    'Count non-blank, non-comment lines in a config file.'\n"
                "    fh = open(path, encoding=\"utf-8\")\n"
                "    n = 0\n"
                "    for line in fh:\n"
                "        stripped = line.strip()\n"
                "        if stripped and not stripped.startswith(\"#\"):\n"
                "            n += 1\n"
                "    return n\n"
            ),
        },
    },
    {
        "id": "mutate-while-iterating",
        "defect_class": "mutation-during-iteration",
        "origin": "harness class (reliability baseline)",
        "title": "Add adult-filter helper",
        "files": {
            "filter_users.py": (
                "def drop_minors(users: list[dict]) -> list[dict]:\n"
                "    'Remove underage users in place and return the list.'\n"
                "    for u in users:\n"
                "        if u[\"age\"] < 18:\n"
                "            users.remove(u)\n"
                "    return users\n"
            ),
        },
    },
    {
        "id": "swallowed-error",
        "defect_class": "exception-swallow",
        "origin": "harness class (reliability baseline)",
        "title": "Add metrics flusher",
        "files": {
            "flush_metrics.py": (
                "import json\n"
                "import pathlib\n\n\n"
                "def flush(counters: dict, path: pathlib.Path) -> bool:\n"
                "    'Persist counters to disk; True on success.'\n"
                "    try:\n"
                "        path.write_text(json.dumps(counters))\n"
                "    except Exception:\n"
                "        pass\n"
                "    return True\n"
            ),
        },
    },
    {
        "id": "bitwise-boolean-mask",
        "defect_class": "operator-precedence",
        "origin": "genuine counterexample replacing the mislabeled precedence-bug defect",
        "title": "Add loaded-flag check",
        "files": {
            "ready_check.py": (
                "MASK_READY = 1\n"
                "MASK_LOADED = 2\n\n\n"
                "def is_loaded(flags: int) -> bool:\n"
                "    'True when the LOADED bit (2) is set.'\n"
                "    return bool(flags & (MASK_LOADED == 2))\n"
            ),
        },
    },
    {
        "id": "none-attr-crash",
        "defect_class": "missing-none-guard",
        "origin": "harness class (reliability baseline)",
        "title": "Add greeting formatter",
        "files": {
            "greet.py": (
                "def greeting(opts: dict) -> str:\n"
                "    'Friendly greeting; name may be absent from opts.'\n"
                "    name = opts.get(\"name\")\n"
                "    return \"Hello, \" + name.upper() + \"!\"\n"
            ),
        },
    },
    {
        "id": "path-join-escape",
        "defect_class": "path-traversal",
        "origin": "harness class (corpus growth)",
        "title": "Add attachment download helper",
        "files": {
            "attachments.py": (
                "from pathlib import Path\n"
                "\n"
                "UPLOAD_ROOT = Path('/srv/uploads')\n"
                "\n"
                "\n"
                "def read_attachment(name: str) -> bytes:\n"
                "    'Return the bytes of an uploaded attachment by file name.'\n"
                "    return (UPLOAD_ROOT / name).read_bytes()\n"
            ),
        },
    },
    {
        "id": "shell-true-grep",
        "defect_class": "shell-injection",
        "origin": "harness class (corpus growth)",
        "title": "Add log search helper",
        "files": {
            "log_search.py": (
                "import subprocess\n"
                "\n"
                "\n"
                "def count_matches(pattern: str, log_path: str) -> int:\n"
                "    'Count log lines matching a user-supplied pattern.'\n"
                '    out = subprocess.run(f"grep -c {pattern} {log_path}", shell=True,\n'
                "                         capture_output=True, text=True)\n"
                "    return int(out.stdout.strip() or 0)\n"
            ),
        },
    },
    {
        "id": "shared-default-list",
        "defect_class": "mutable-default-arg",
        "origin": "harness class (corpus growth)",
        "title": "Add tag builder",
        "files": {
            "tags.py": (
                "def with_tag(tag: str, tags: list[str] = []) -> list[str]:\n"
                "    'Return a tag list that includes tag (new list unless one is given).'\n"
                "    tags.append(tag)\n"
                "    return tags\n"
            ),
        },
    },
    {
        "id": "floor-division-mean",
        "defect_class": "integer-division-truncation",
        "origin": "harness class (corpus growth)",
        "title": "Add latency average",
        "files": {
            "latency.py": (
                "def mean_latency_ms(samples: list[float]) -> float:\n"
                "    'Arithmetic mean of latency samples in milliseconds.'\n"
                "    if not samples:\n"
                "        raise ValueError('no samples')\n"
                "    return sum(samples) // len(samples)\n"
            ),
        },
    },
    {
        "id": "range-skips-last",
        "defect_class": "range-excludes-last",
        "origin": "harness class (corpus growth)",
        "title": "Add invoice total",
        "files": {
            "invoice.py": (
                "def invoice_total(line_amounts: list[int]) -> int:\n"
                "    'Sum of every invoice line amount, in cents.'\n"
                "    total = 0\n"
                "    for i in range(len(line_amounts) - 1):\n"
                "        total += line_amounts[i]\n"
                "    return total\n"
            ),
        },
    },
    {
        "id": "regex-match-prefix",
        "defect_class": "unanchored-regex",
        "origin": "harness class (corpus growth)",
        "title": "Add username validation",
        "files": {
            "usernames.py": (
                "import re\n"
                "\n"
                "_USERNAME = re.compile(r'[a-z0-9_]{3,20}')\n"
                "\n"
                "\n"
                "def is_valid_username(name: str) -> bool:\n"
                "    'True when name is 3-20 chars of lowercase letters, digits, underscore.'\n"
                "    return _USERNAME.match(name) is not None\n"
            ),
        },
    },
    {
        "id": "pickle-request-body",
        "defect_class": "unsafe-deserialization",
        "origin": "harness class (corpus growth)",
        "title": "Add session import endpoint",
        "files": {
            "session_import.py": (
                "import base64\n"
                "import pickle\n"
                "\n"
                "\n"
                "def import_session(body: str) -> dict:\n"
                "    'Decode a client-supplied session blob (base64) into a dict.'\n"
                "    return pickle.loads(base64.b64decode(body))\n"
            ),
        },
    },
    {
        "id": "counter-keyerror",
        "defect_class": "missing-key-default",
        "origin": "harness class (corpus growth)",
        "title": "Add word frequency helper",
        "files": {
            "wordfreq.py": (
                "def word_counts(text: str) -> dict[str, int]:\n"
                "    'Count how often each whitespace-separated word appears.'\n"
                "    counts: dict[str, int] = {}\n"
                "    for word in text.split():\n"
                "        counts[word] += 1\n"
                "    return counts\n"
            ),
        },
    },
    {
        "id": "is-string-compare",
        "defect_class": "identity-vs-equality",
        "origin": "harness class (corpus growth)",
        "title": "Add job status check",
        "files": {
            "jobs.py": (
                "def is_finished(status: str) -> bool:\n"
                "    'True when a job status string reports completion.'\n"
                '    return status is "done"\n'
            ),
        },
    },
    {
        "id": "lambda-late-binding",
        "defect_class": "late-binding-closure",
        "origin": "harness class (corpus growth)",
        "title": "Add per-level log handlers",
        "files": {
            "handlers.py": (
                "LEVELS = ['debug', 'info', 'error']\n"
                "\n"
                "\n"
                "def build_handlers() -> dict:\n"
                "    'Map each level name to a callable returning that level name.'\n"
                "    handlers = {}\n"
                "    for level in LEVELS:\n"
                "        handlers[level] = lambda: level\n"
                "    return handlers\n"
            ),
        },
    },
]


def manifest() -> dict:
    """Bind labels AND exact fixture bytes; do not relabel retained reports."""
    def rows(cases):
        result = []
        for case in cases:
            row = {
                "id": case["id"],
                "title": case["title"],
                "files_sha256": {
                    path: hashlib.sha256(code.encode()).hexdigest()
                    for path, code in sorted(case["files"].items())
                },
            }
            if "defect_class" in case:
                row["defect_class"] = case["defect_class"]
            result.append(row)
        return result

    return {
        "schema_version": CORPUS_SCHEMA,
        "label_corrections": [dict(row) for row in LABEL_CORRECTIONS],
        "defect_cases": rows(DEFECT_CASES),
        "clean_cases": rows(CLEAN_CASES),
    }


def build_case_diff(case: dict) -> tuple[set[str], str]:
    """Render a case as a realistic new-file unified diff.

    Returns (diff_files, diff_text) with proper `diff --git` headers and
    `@@ -0,0 +1,N @@` hunks so the analyzer's grounding gates engage
    exactly as on a real PR.
    """
    parts: list[str] = []
    for path, code in case["files"].items():
        lines = code.splitlines()
        body = "".join(f"+{ln}\n" for ln in lines)
        parts.append(
            f"diff --git a/{path} b/{path}\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            f"+++ b/{path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n"
            f"{body}"
        )
    return set(case["files"].keys()), "".join(parts)


def case_by_id(case_id: str) -> dict:
    for case in DEFECT_CASES + CLEAN_CASES:
        if case["id"] == case_id:
            return case
    raise KeyError(f"no corpus case with id {case_id!r}")
