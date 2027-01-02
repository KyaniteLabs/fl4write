"""Source-contradiction ceiling (2026-12-31 v3 replay).

Grounding checked WHERE a finding points and never WHAT it says: on the clean
replay cases the model posted Majors naming code the hunk does not have
(`resp.read()` beside `resp.read(65536)`, "without a timeout" beside
`timeout=30`). The same sentences are true on the defect twins, so every
refuted claim below has a twin on unguarded code that must keep its severity.
All examples are unseen: none is a corpus case, and none names a corpus path.

Each case runs through the real product path (analyze -> grounding -> ceilings).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from fl4write import config as cfg
from fl4write.analyzer import analyze
from fl4write.models import PullRequest

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rep_r = _load("ci_replay_ratchet_source_contradiction", "tools/ci-replay-ratchet.py")

RAW = {
    "repo": "example/unseen",
    "forges": {
        "github": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GHT"},
    },
    "model": {"endpoint": "http://model/v1", "model": "test", "key_env": "MK"},
    "review": {"security": "mitigations verified", "api-services": "inputs bounded"},
    "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
}


def _config(**over) -> cfg.RepoConfig:
    return cfg.RepoConfig.model_validate({**RAW, **over})


def _new_file(path: str, body: str) -> str:
    lines = body.splitlines()
    head = [f"diff --git a/{path} b/{path}", "--- /dev/null", f"+++ b/{path}", f"@@ -0,0 +1,{len(lines)} @@"]
    return "\n".join(head + [f"+{ln}" for ln in lines]) + "\n"


def _severity(monkeypatch: pytest.MonkeyPatch, diff: str, path: str, message: str,
              severity: str = "Major", rule: str = "security") -> str:
    item = {"rule_id": rule, "severity": severity, "path": path, "line": 1, "message": message}
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    doc = analyze(PullRequest(forge="github", number=7, repo="example/unseen", head_sha="0" * 40),
                  {path}, diff, _config())
    assert len(doc.findings) == 1  # grounded; only the ceiling may act
    return doc.findings[0].severity


WORKER = "def run(query):\n    return pool.execute(query, timeout=15)\n"
DRAIN = "def drain(conn):\n    return conn.recv(4096)\n"
RETRY = "def run_with_retry(fn, retries):\n    for attempt in range(1, retries + 1):\n        try:\n            return fn()\n        except OSError:\n            continue\n    raise Exhausted('retry budget spent')\n"
DECODER = (
    "class StrictDecoder(json.JSONDecoder):\n"
    "    def decode(self, s):\n"
    "        raise ValueError('duplicate key')\n"
)


# --- refuted: the hunk holds what the finding calls absent -------------------

REFUTED = [
    # 1. a guard the finding calls absent is an argument of the call it names (backticked)
    ("worker.py", WORKER,
     "`pool.execute` is invoked without a timeout. A stuck lock holder blocks the worker indefinitely."),
    # ...and the same claim with the name written bare: the check must not depend on backticks
    ("worker.py", WORKER,
     "pool.execute is invoked without a timeout. A stuck lock holder blocks the worker indefinitely."),
    # ...and the guard named in backticks
    ("worker.py", WORKER, "pool.execute runs without a `timeout`."),
    # a guard that is a flag is on as a literal True
    ("worker.py", "def run(cmd):\n    return pool.run(cmd, check=True)\n",
     "pool.run is called without a check, so a failure reads as success."),
    # 2. a call called unbounded, written without the bound the source passes
    ("drain.py", DRAIN,
     "`conn.recv()` pulls the whole datagram into memory with no size limit."),
    ("retry.py", RETRY, "run_with_retry stops after 9 attempts (range(1, 10))."),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=15, check=True)\n",
     "pool.execute runs with no timeout and no check."),
    ("drain.py", "def drain(conn):\n    return conn.recv(4096, timeout=5)\n",
     "`conn.recv()` reads the entire datagram with no size limit and no timeout."),
    # 3. parenthetical code the file does not have: a body
    ("decode.py", DECODER,
     "StrictDecoder inherits the permissive decoder but overrides nothing (`pass`), so duplicate keys win."),
]


@pytest.mark.parametrize("path, body, message", REFUTED,
                         ids=["guard-present-backticked", "guard-present-bare", "guard-named-in-backticks",
                              "flag-present-true", "bound-dropped", "dynamic-quote-absent",
                              "both-guards-present", "bound-and-timeout", "snippet-absent"])
def test_claim_the_hunk_contradicts_is_not_actionable(monkeypatch, path, body, message) -> None:
    assert _severity(monkeypatch, _new_file(path, body), path, message) == "Minor"


def test_a_contradicted_critical_lands_on_minor_directly(monkeypatch) -> None:
    msg = "`pool.execute` is invoked without a timeout."
    assert _severity(monkeypatch, _new_file("worker.py", WORKER), "worker.py", msg, severity="Critical") == "Minor"


def test_a_minor_is_left_alone(monkeypatch) -> None:
    msg = "pool.execute is invoked without a timeout."
    assert _severity(monkeypatch, _new_file("worker.py", WORKER), "worker.py", msg, severity="Minor") == "Minor"


# --- not refuted: each is the twin of a refuted form on code that lacks the guard,

KEPT = [
    ("reader.py", "def read(url):\n    resp = _build_safe_opener().open(url, timeout=10)\n    return resp.read(65536)\n",
     "`resp.read()` reads the entire response body with no size limit and no deadline.", "one-of-two-refuted"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=15, check=True)\n",
     "pool.execute runs with no timeout because no check exists.", "multi-absence-non-conjunction"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=15, check=True)\n",
     "pool.execute and helper.run execute with no timeout and no check.", "multi-absence-multi-subject"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=15, check=False)\n",
     "pool.execute runs with no timeout and no check.", "second-guard-off"),
    ("retry.py", RETRY,
     "run_with_retry stops after 9 attempts (range(1, 10)). Never validates the payload.", "quote-second-sentence"),
    ("retry.py", "def retry(retries):\n    r = range\n    for i in r(1, retries + 1):\n        pass\n",
     "run_with_retry stops after 9 attempts (range(1, 10)).", "range-aliased"),
    # 1. the call really has no timeout
    ("worker.py", "def run(query):\n    return pool.execute(query)\n",
     "`pool.execute` is invoked without a timeout. A stuck lock holder blocks the worker indefinitely.",
     "no-guard"),
    # the guard is named but switched off
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=None)\n",
     "`pool.execute` is invoked without a timeout.", "guard-none"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=0)\n",
     "`pool.execute` is invoked without a timeout.", "guard-zero"),
    ("worker.py", "def run(query):\n    return pool.run(query, check=False)\n",
     "pool.run is called without a check, so a failure reads as success.", "guard-false"),
    # a time limit is on only as a literal finite positive number of seconds: a
    # string, a bool and an infinite float each leave the call without a timeout
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout='disabled')\n",
     "pool.execute is invoked without a timeout.", "timeout-is-a-string"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=True)\n",
     "pool.execute is invoked without a timeout.", "timeout-is-true"),
    ("worker.py", "def run(query):\n    return pool.execute(query, timeout=1e999)\n",
     "pool.execute is invoked without a timeout.", "timeout-is-infinite"),
    # a string is not read as switching a flag on either
    ("worker.py", "def run(cmd):\n    return pool.run(cmd, check='disabled')\n",
     "pool.run is called without a check, so a failure reads as success.", "flag-is-a-string"),
    # the guard is on another call in the same file
    ("worker.py", "def run(url):\n    sock.settimeout(5)\n    return opener.open(url).read()\n",
     "`opener.open` is invoked without a timeout.", "guard-on-another-call"),
    # the guard is only in a comment
    ("worker.py", "def run(cmd):\n    # timeout=30\n    return subprocess.run(cmd, check=True)\n",
     "subprocess.run is invoked without a timeout.", "guard-in-comment"),
    # "no encoding validation": the head is not the first word
    ("worker.py", "def load(path):\n    return open(path, encoding='utf-8').read()\n",
     "`open` parses the document with no encoding validation.", "two-word-absence"),
    # a hedge is a what-if, not a claim about this hunk
    ("worker.py", WORKER,
     "If a caller bypasses the wrapper, pool.execute runs without a timeout.", "hedged"),
    # 2. the read really is unbounded
    ("drain.py", "def drain(conn):\n    return conn.recv()\n",
     "`conn.recv()` pulls the whole datagram into memory with no size limit.", "unbounded-true"),
    # the positive integer is an identifier, not a bound: only a read or a recv takes a size
    ("loader.py", "def load(key):\n    return loader.fetch(7)\n",
     "loader.fetch() loads the entire object into memory with no size limit.", "id-is-not-a-bound"),
    # the bounded read is the element of a comprehension or a generator
    # expression: it runs once per iteration, like the body of a loop
    ("drain.py", "def drain(conn, peers):\n    return [conn.recv(4096) for _ in peers]\n",
     "`conn.recv()` pulls the whole datagram into memory with no size limit.", "bound-in-a-comprehension"),
    ("drain.py", "def drain(conn, peers):\n    return b''.join(conn.recv(4096) for _ in peers)\n",
     "`conn.recv()` pulls the whole datagram into memory with no size limit.", "bound-in-a-generator-expression"),
    # the omitted argument is a variable, not a bound: `name()` may just be a mention
    ("drain.py", "def drain(conn, size):\n    return conn.recv(size)\n",
     "`conn.recv()` returns the whole datagram with no error handling.", "argument-is-a-variable"),
    # the absence claim is about something else
    ("drain.py", DRAIN,
     "`conn.recv()` returns raw bytes with no decoding before the parser sees them.", "absence-unrelated"),
    # 3. an illustration between parentheses is not the code's content
    ("reader.py", "def read_config(path):\n    return open(path).read()\n",
     "read_config trusts the file (e.g. `open(path).read()`), so a symlink escapes the base directory.",
     "illustrated-parenthetical"),
    # library tags the loader honors are not a claim about this hunk
    ("loader.py", "def load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n",
     "`yaml.load(text, Loader=yaml.Loader)` honors arbitrary tags (`!!python/name:os.system`, "
     "`!!python/object:apply`) and constructs what they name.", "library-tags"),
    # a number in prose between parentheses is not a call argument
    ("drain.py", "def drain(conn, budget):\n    return conn.recv(budget)\n",
     "drain stalls for 30 s (30 seconds per read) before it fails.", "prose-number"),
    # the parenthetical is in the hunk
    ("retry.py", RETRY,
     "run_with_retry swallows OSError on every attempt (except OSError: continue), so a dead host looks clean.",
     "snippet-present"),
    # the quoted loop bound conflicts with nothing: the loop runs over `retries + 1`, a value
    # computed elsewhere, and the sentence asserts a second claim ("never raises") that
    # refuting the quote would not answer. (Expected Minor while a text scan read any
    # differing integer as a refutation.)
    ("retry.py", RETRY,
     "run_with_retry gives up after 3 attempts (range(1, 4)) and never raises.", "literal-against-dynamic-bound"),
    # the thing the finding calls absent IS the backticked word: an absence is not a content claim
    ("worker.py", "def run(url):\n    return urllib.request.urlopen(url).read()\n",
     "`urlopen` never sets a `timeout`, so a stalled server blocks the worker.", "absent-guard-named"),
    # compound absences sharing one absence keyword must abstain
    ("http.py", "def get(url):\n    return requests.get(url, timeout=10)\n",
     "requests.get fails without timeout or auth.", "compound-or-absence"),
    ("http.py", "def get(url):\n    return requests.get(url, timeout=10)\n",
     "requests.get fails without timeout and retries.", "compound-and-absence"),
    ("http.py", "def get(url):\n    return requests.get(url, timeout=10)\n",
     "requests.get fails without timeout, retries, or backoff.", "compound-list-absence"),
    # decoupled unbounded check must not fire on an unrelated missing check
    ("drain.py", "def drain(resp):\n    return resp.read(65536)\n",
     "resp.read() reads the entire response body with no auth check.", "unbounded-unrelated-absence"),
    ("drain.py", "def drain(resp):\n    return resp.read(65536)\n",
     "resp.read() reads the entire response body with no size limit or rate limit.", "unbounded-compound-absence"),
    # non-timeout time-limit guards reject boolean True
    ("http.py", "def get(url):\n    return requests.get(url, read_timeout=True)\n",
     "requests.get is invoked without read_timeout.", "read-timeout-bool"),
    ("http.py", "def get(url):\n    return requests.get(url, deadline=True)\n",
     "requests.get is invoked without deadline.", "deadline-bool"),
]


@pytest.mark.parametrize("path, body, message, ident", KEPT, ids=[c[3] for c in KEPT])
def test_the_unguarded_twin_keeps_its_severity(monkeypatch, path, body, message, ident) -> None:
    assert _severity(monkeypatch, _new_file(path, body), path, message) == "Major"


def test_a_true_critical_keeps_its_severity(monkeypatch) -> None:
    body = "def load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n"
    msg = "`yaml.load(text, Loader=yaml.Loader)` constructs arbitrary Python objects."
    assert _severity(monkeypatch, _new_file("loader.py", body), "loader.py", msg, severity="Critical") == "Critical"


def test_a_hypothetical_input_in_a_definite_sentence_is_not_a_misquote(monkeypatch) -> None:
    body = "def probe(fn):\n    try:\n        return fn()\n    except Exception:\n        pass\n"
    msg = "`except Exception: pass` swallows every failure. Concrete scenario: `probe(lambda: 1/0)` returns None."
    assert _severity(monkeypatch, _new_file("probe.py", body), "probe.py", msg) == "Major"


def test_a_guard_on_a_removed_line_is_not_the_source(monkeypatch) -> None:
    diff = ("diff --git a/reader.py b/reader.py\n--- a/reader.py\n+++ b/reader.py\n@@ -4,1 +4,1 @@\n"
            "-    return resp.read(65536)\n+    return resp.read()\n")
    msg = "`resp.read()` pulls the whole response into memory with no size limit."
    item = {"rule_id": "security", "severity": "Major", "path": "reader.py", "line": 4, "message": msg}
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    doc = analyze(PullRequest(forge="github", number=7, repo="example/unseen", head_sha="0" * 40),
                  {"reader.py"}, diff, _config())
    assert [f.severity for f in doc.findings] == ["Major"]


def test_no_hunk_text_for_the_path_fails_open(monkeypatch) -> None:
    # whole-file mode hands the ceilings no per-path hunk: nothing to check against
    from fl4write import analyzer_gates
    from fl4write.models import Finding

    finding = Finding(rule_id="security", severity="Major", path="worker.py", line=1,
                      message="pool.execute is invoked without a timeout.")
    analyzer_gates._apply_source_contradiction_ceiling([finding], {})
    assert finding.severity == "Major"


def test_hostile_numbers_never_crash_and_prove_nothing() -> None:
    # int() refuses a run of more than 4,300 digits. The message and the hunk
    # header are untrusted text: neither may raise out of the ceiling, and
    # neither says anything about the file.
    from fl4write import analyzer_gates
    from fl4write.models import Finding

    too_long = "9" * 5000
    quoted = Finding(rule_id="security", severity="Major", path="retry.py", line=1,
                     message=f"run_with_retry gives up after 3 attempts (range(1, {too_long})).")
    worker = Finding(rule_id="security", severity="Major", path="worker.py", line=1,
                     message="pool.execute is invoked without a timeout.")
    hostile_count = _new_file("worker.py", WORKER).replace("+1,2 @@", f"+1,{too_long} @@")
    analyzer_gates._apply_source_contradiction_ceiling(
        [quoted, worker], {"retry.py": _new_file("retry.py", RETRY), "worker.py": hostile_count})
    assert [quoted.severity, worker.severity] == ["Major", "Major"]


# --- the replay measures what the product does ---------------------------------

def _lane(timeout_arg: str) -> bool:
    body = f"def run(query):\n    return pool.execute(query{timeout_arg})\n"
    record = {"case_id": "unseen-worker", "findings": [
        {"rule_id": "security", "severity": "Major", "path": "worker.py", "line": 1,
         "message": "pool.execute is invoked without a timeout."}]}
    cases = {"unseen-worker": {"files": {"worker.py": body}}}
    return rep_r._replay_lane([record], cases, rep_r._eval_config())[0]["actionable"]


def test_replay_lane_hands_the_ceilings_the_hunk() -> None:
    # the product path checks the claim against the hunk; the replay must see the same
    assert _lane(", timeout=15") is False
    assert _lane("") is True
