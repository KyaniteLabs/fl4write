"""Source-contradiction ceiling: scope of the answer (scrutiny 2027-01-01).

Each refuted form has a twin on code where the claim is TRUE and the file does
not contradict it. Those twins keep their severity here; the fixture-shaped
false positives still demote. All examples are unseen: none is a corpus case
and none names a corpus path. The answer comes from the syntax tree of the
whole new file, never from a fragment or from text that merely looks like code.

Runs through the real product path (analyze -> grounding -> ceilings).
"""

from __future__ import annotations

import json

import pytest

from fl4write import config as cfg
from fl4write.analyzer import analyze
from fl4write.models import PullRequest

RAW = {
    "repo": "example/unseen",
    "forges": {
        "github": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GHT"},
    },
    "model": {"endpoint": "http://model/v1", "model": "test", "key_env": "MK"},
    "review": {"security": "mitigations verified", "api-services": "inputs bounded"},
    "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
}


def _severity(monkeypatch: pytest.MonkeyPatch, diff: str, paths: set[str], path: str, line: int,
              message: str) -> str:
    item = {"rule_id": "security", "severity": "Major", "path": path, "line": line, "message": message}
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    doc = analyze(PullRequest(forge="github", number=7, repo="example/unseen", head_sha="0" * 40),
                  paths, diff, cfg.RepoConfig.model_validate(RAW))
    assert len(doc.findings) == 1  # grounded; only the ceiling may act
    return doc.findings[0].severity


def _new_file(path: str, body: str) -> str:
    lines = body.splitlines()
    head = [f"diff --git a/{path} b/{path}", "--- /dev/null", f"+++ b/{path}", f"@@ -0,0 +1,{len(lines)} @@"]
    return "\n".join(head + [f"+{ln}" for ln in lines]) + "\n"


# --- 1. two calls of one name, and only one is bounded: the claim is true of the other ---

TWO_CALLS = (
    "def run(query):\n"
    "    return pool.execute(query, timeout=15)\n"
    "\n"
    "def run_raw(query):\n"
    "    return pool.execute(query)\n"
)
# the same shape as a real change: the guarded call is context in one hunk,
# the unguarded one is added in another
TWO_HUNKS = (
    "diff --git a/worker.py b/worker.py\n--- a/worker.py\n+++ b/worker.py\n"
    "@@ -1,3 +1,3 @@\n def run(query):\n     return pool.execute(query, timeout=15)\n \n"
    "@@ -9,3 +9,3 @@\n def run_raw(query):\n-    return legacy_exec(query)\n+    return pool.execute(query)\n"
)


def test_an_unguarded_twin_call_is_not_answered_by_the_guarded_one(monkeypatch) -> None:
    msg = "pool.execute is invoked without a timeout."
    assert _severity(monkeypatch, _new_file("worker.py", TWO_CALLS), {"worker.py"}, "worker.py", 5, msg) == "Major"


def test_the_twin_call_in_another_hunk_keeps_its_severity(monkeypatch) -> None:
    msg = "`pool.execute` is invoked without a timeout."
    assert _severity(monkeypatch, TWO_HUNKS, {"worker.py"}, "worker.py", 10, msg) == "Major"


def test_the_guarded_call_beside_an_unguarded_one_is_not_refuted_either(monkeypatch) -> None:
    # the hunk holds both; it does not say which one the finding means
    msg = "`pool.execute` is invoked without a timeout."
    assert _severity(monkeypatch, _new_file("worker.py", TWO_CALLS), {"worker.py"}, "worker.py", 2, msg) == "Major"


def test_the_single_guarded_call_still_demotes(monkeypatch) -> None:
    body = "def run(query):\n    return pool.execute(query, timeout=15)\n"
    msg = "`pool.execute` is invoked without a timeout."
    assert _severity(monkeypatch, _new_file("worker.py", body), {"worker.py"}, "worker.py", 2, msg) == "Minor"


# --- 2. a bound per call does not bound what a loop around it accumulates ---

LOOP = (
    "def slurp(resp):\n"
    "    chunks = []\n"
    "    while True:\n"
    "        chunk = resp.read(65536)\n"
    "        if not chunk:\n"
    "            break\n"
    "        chunks.append(chunk)\n"
    "    return b''.join(chunks)\n"
)


def test_a_claim_about_accumulation_is_not_answered_by_the_per_call_bound(monkeypatch) -> None:
    msg = "`resp.read()` is called in a loop that buffers the entire response in memory with no size limit."
    assert _severity(monkeypatch, _new_file("slurp.py", LOOP), {"slurp.py"}, "slurp.py", 4, msg) == "Major"


def test_the_single_bounded_read_still_demotes(monkeypatch) -> None:
    body = "def drain(conn):\n    return conn.recv(4096)\n"
    msg = "`conn.recv()` pulls the whole datagram into memory with no size limit."
    assert _severity(monkeypatch, _new_file("drain.py", body), {"drain.py"}, "drain.py", 2, msg) == "Minor"


# --- 3. a parenthetical that names the weakness, not the code ---

RETRY = (
    "def send_with_retry(target, payload):\n"
    "    for attempt in range(3):\n"
    "        try:\n"
    "            return target.post(payload)\n"
    "        except ConnectionError:\n"
    "            continue\n"
    "    raise Exhausted('retry budget spent')\n"
)
SWAP = (
    "def replace(path, data):\n"
    "    if path.is_file():\n"
    "        path.write_bytes(data)\n"
)


@pytest.mark.parametrize("path, body, line, message", [
    ("retry.py", RETRY, 2, "The retry loop has no backoff (`tight_loop`) and hammers a struggling downstream."),
    ("swap.py", SWAP, 3, "The check and the write are never one operation (`toctou`), so the path can be swapped in between."),
], ids=["pattern-label", "weakness-class"])
def test_a_parenthetical_label_is_not_a_quote_of_the_hunk(monkeypatch, path, body, line, message) -> None:
    assert _severity(monkeypatch, _new_file(path, body), {path}, path, line, message) == "Major"


def test_a_parenthetical_body_the_hunk_lacks_still_demotes(monkeypatch) -> None:
    body = (
        "class StrictDecoder(json.JSONDecoder):\n"
        "    def decode(self, s):\n"
        "        raise ValueError('duplicate key')\n"
    )
    msg = "StrictDecoder inherits the permissive decoder but overrides nothing (`pass`), so duplicate keys win."
    assert _severity(monkeypatch, _new_file("decode.py", body), {"decode.py"}, "decode.py", 1, msg) == "Minor"


def test_a_literal_quote_against_a_dynamic_loop_bound_is_not_refuted(monkeypatch) -> None:
    # Scrutiny expected Minor here. Under the syntax-tree proof the claim is
    # not refuted, for two independent reasons: the loop's bound is
    # `retries + 1`, a value computed elsewhere, which conflicts with no
    # quoted literal; and the sentence asserts a second claim ("never raises")
    # that refuting the quote would not answer.
    body = (
        "def run_with_retry(fn, retries):\n"
        "    for attempt in range(1, retries + 1):\n"
        "        try:\n"
        "            return fn()\n"
        "        except OSError:\n"
        "            continue\n"
    )
    msg = "run_with_retry gives up after 3 attempts (range(1, 4)) and never raises."
    assert _severity(monkeypatch, _new_file("retry.py", body), {"retry.py"}, "retry.py", 2, msg) == "Major"


def test_a_literal_quote_the_one_real_loop_contradicts_still_demotes(monkeypatch) -> None:
    body = (
        "def run_with_retry(fn):\n"
        "    for attempt in range(1, 4):\n"
        "        try:\n"
        "            return fn()\n"
        "        except OSError:\n"
        "            continue\n"
        "    raise Exhausted('retry budget spent')\n"
    )
    msg = "run_with_retry gives up after 199 attempts (range(1, 200))."
    assert _severity(monkeypatch, _new_file("retry.py", body), {"retry.py"}, "retry.py", 2, msg) == "Minor"


def test_a_number_in_a_descriptive_parenthetical_is_not_a_quote(monkeypatch) -> None:
    body = "def page(items, limit):\n    return items[:limit]\n"
    msg = "The page size is never capped (a hostile client sends `take(10000)` in one request), so one call buffers it all."
    assert _severity(monkeypatch, _new_file("page.py", body), {"page.py"}, "page.py", 2, msg) == "Major"


# --- 4. no hunk text to answer from: fail open ---

def test_code_in_another_file_does_not_answer_the_claim(monkeypatch) -> None:
    diff = (_new_file("worker.py", "def run(query):\n    return pool.execute(query)\n")
            + _new_file("pool.py", "def exec(q):\n    return conn.execute(q, timeout=15)\n"))
    msg = "`pool.execute` is invoked without a timeout."
    assert _severity(monkeypatch, diff, {"worker.py", "pool.py"}, "worker.py", 2, msg) == "Major"


def test_a_call_whose_guard_sits_outside_the_hunk_is_not_refuted(monkeypatch) -> None:
    diff = ("diff --git a/reader.py b/reader.py\n--- a/reader.py\n+++ b/reader.py\n@@ -4,1 +4,2 @@\n"
            "+    return pool.execute(\n+        query)\n")
    msg = "`pool.execute` is invoked without a timeout."
    item = {"rule_id": "security", "severity": "Major", "path": "reader.py", "line": 4, "message": msg}
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    doc = analyze(PullRequest(forge="github", number=7, repo="example/unseen", head_sha="0" * 40),
                  {"reader.py"}, diff, cfg.RepoConfig.model_validate(RAW))
    assert [f.severity for f in doc.findings] == ["Major"]
