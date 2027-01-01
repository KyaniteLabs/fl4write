"""Source-contradiction ceiling: what the syntax-tree proof answers, and what it refuses to.

The proof reads the WHOLE of a newly added Python file and answers one claim about one
named subject. Every refusal below is a true finding that a text scan demoted: a string
that spells a guard's name, a keyword nested in an argument, a bound mixed with an
unbounded read, a fragment of a modified file, a truncated hunk, a call inside a loop,
a value computed elsewhere, a second claim in the same message. All examples are unseen:
none is a corpus case and none names a corpus path.

Each case calls the ceiling with the per-path text the product path builds
(`_diff_path_texts`), so the diff shape under test is the real one; the two product-path
tests at the end pin that the ceiling sees exactly that text.
"""

from __future__ import annotations

import ast
import json
import time

import pytest

from fl4write import analyzer_gates
from fl4write import config as cfg
from fl4write.analyzer import analyze
from fl4write.diff_texts import _diff_path_texts
from fl4write.models import Finding, PullRequest

RAW = {
    "repo": "example/unseen",
    "forges": {
        "github": {"role": "primary", "api_base": "https://api.github.com", "token_env": "GHT"},
    },
    "model": {"endpoint": "http://model/v1", "model": "test", "key_env": "MK"},
    "review": {"security": "mitigations verified", "api-services": "inputs bounded"},
    "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
}

GUARDED = "def run(query):\n    return pool.execute(query, timeout=15)\n"
NO_TIMEOUT = "`pool.execute` is invoked without a timeout."
UNBOUNDED = "`resp.read()` pulls the whole response into memory with no size limit."
OVERRIDES_NOTHING = ("StrictDecoder inherits the permissive decoder but overrides nothing (`pass`), "
                     "so duplicate keys win.")
WITH_METHOD = ("class StrictDecoder(json.JSONDecoder):\n"
               "    def decode(self, s):\n"
               "        raise ValueError('duplicate key')\n")
HARD_CAP = "fetch_all is hard-capped at 9 pages (range(1, 10)), so it can return at most 450 rows."


def _chunk(diff: str, path: str) -> str:
    """The per-path text the product path hands the ceilings for ``path``."""
    return _diff_path_texts(diff)[path]


def _new_file(path: str, body: str) -> str:
    lines = body.splitlines()
    head = [f"diff --git a/{path} b/{path}", "--- /dev/null", f"+++ b/{path}", f"@@ -0,0 +1,{len(lines)} @@"]
    return "\n".join(head + [f"+{ln}" for ln in lines]) + "\n"


def _modified(path: str, added: str, old: str = "    return 0") -> str:
    """One hunk of a file that already existed: the fragment a real change shows."""
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -3,1 +3,1 @@\n"
            f"-{old}\n+{added}\n")


def _severity(path: str, path_text: str, message: str, *, severity: str = "Major") -> str:
    finding = Finding(rule_id="security", severity=severity, path=path, line=1, message=message)
    analyzer_gates._apply_source_contradiction_ceiling([finding], {path: path_text})
    return finding.severity


def _after_new_file(path: str, body: str, message: str) -> str:
    return _severity(path, _chunk(_new_file(path, body), path), message)


# --- 1. only a complete new file is a source ------------------------------------

def test_a_fragment_of_a_modified_file_proves_nothing() -> None:
    # the reported failure: ANY partial fragment, here `return 1`, lacks the code a
    # class-`pass` or a `range` claim names, and a text scan read that lack as a refutation
    for path, message in (("decode.py", OVERRIDES_NOTHING), ("pager.py", HARD_CAP)):
        assert _severity(path, _chunk(_modified(path, "    return 1"), path), message) == "Major"


def test_a_guard_visible_in_a_fragment_does_not_speak_for_the_file() -> None:
    diff = _modified("worker.py", "    return pool.execute(query, timeout=15)", old="    return pool.execute(query)")
    assert _severity("worker.py", _chunk(diff, "worker.py"), NO_TIMEOUT) == "Major"


@pytest.mark.parametrize("break_text", [
    lambda d: d.replace("+1,2 @@", "+1,3 @@"),        # the header counts a line that never arrives
    lambda d: d.replace("+1,2 @@", "+1,1 @@"),        # more lines arrive than the header counts
    lambda d: d[:d.index("+++") + 40],                # cut inside the hunk header
    lambda d: d + "+    x = 1\n",                     # a line beyond the counted hunk
    lambda d: d + "@@ -3,0 +4,1 @@\n+    x = 1\n",     # a second hunk in a file created from nothing
    lambda d: d.replace("--- /dev/null", "--- a/worker.py"),  # a file that existed before
    lambda d: d.replace("+++ b/worker.py", "+++ /dev/null"),   # a deletion
    lambda d: d[:d.index("@@")],                      # no hunk at all
    lambda d: d.replace("-0,0 +1,2 @@", "-1,0 +2,2 @@"),      # the hunk does not start from nothing
    lambda d: d.replace("-0,0 +1,2 @@", "-1,0 +1,2 @@"),      # ...not even when only the old start moves
    lambda d: d.replace("+1,2 @@", "+1,3 @@").replace(        # a context line inside the counted hunk
        "+def run(query):\n", "+def run(query):\n     x = 1\n"),
    lambda d: d.split("\n", 1)[0] + "\nBinary files /dev/null and b/worker.py differ\n",
], ids=["count-too-high", "count-too-low", "cut-in-header", "line-beyond-hunk", "second-hunk",
        "not-a-new-file", "deletion", "no-hunk", "binary", "hunk-not-from-nothing", "old-start-moved",
        "context-line-inside"])
def test_text_that_is_not_one_complete_hunk_from_nothing_proves_nothing(break_text) -> None:
    assert _severity("worker.py", _chunk(break_text(_new_file("worker.py", GUARDED)), "worker.py"), NO_TIMEOUT) == "Major"


@pytest.mark.parametrize("path", ["worker.txt", "worker", "worker.pyi", "worker.yaml"], ids=lambda p: p)
def test_only_python_is_read(path) -> None:
    assert _after_new_file(path, GUARDED, NO_TIMEOUT) == "Major"


@pytest.mark.parametrize("shape_text", [
    lambda d: d,                                                      # the plain hunk
    lambda d: d + "\\ No newline at end of file\n",                   # the last line lacks a newline
    lambda d: d.replace("\n--- /dev/null", "\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null"),
], ids=["plain", "no-trailing-newline", "extended-headers"])
def test_a_complete_new_file_is_read_whatever_surrounds_its_hunk(shape_text) -> None:
    assert _severity("worker.py", _chunk(shape_text(_new_file("worker.py", GUARDED)), "worker.py"), NO_TIMEOUT) == "Minor"


def test_text_without_a_destination_header_is_not_a_new_file() -> None:
    diff = ("diff --git a/worker.py b/worker.py\n--- /dev/null\nnot-a-header\n@@ -0,0 +1,2 @@\n"
            + "".join(f"+{ln}\n" for ln in GUARDED.splitlines()))
    assert _severity("worker.py", _chunk(diff, "worker.py"), NO_TIMEOUT) == "Major"


def test_missing_source_is_not_proof() -> None:
    finding = Finding(rule_id="security", severity="Major", path="worker.py", line=1, message=NO_TIMEOUT)
    chunk = _chunk(_new_file("worker.py", GUARDED), "worker.py")
    for path_texts in ({}, {"worker.py": ""}, {"other.py": chunk}):
        analyzer_gates._apply_source_contradiction_ceiling([finding], path_texts)
        assert finding.severity == "Major"


# --- 2. source that cannot be read proves nothing --------------------------------

@pytest.mark.parametrize("body", [
    "def run(query:\n    return pool.execute(query, timeout=15)\n",
    "x = 1\x00\n",
    "x = " + "(" * 100_000 + "1" + ")" * 100_000,
    "x = " + "[" * 100_000 + "]" * 100_000,
    "x = " + "not " * 100_000 + "1",
    "x = " + "lambda: " * 50_000 + "1",
    "x = " + "+".join("'a'" for _ in range(20_000)),
    "x = a" + ".a" * 100_000,
], ids=["malformed", "null-byte", "deep-parens", "deep-lists", "not-chain", "lambda-chain",
        "long-concat", "attribute-chain"])
def test_source_that_cannot_be_parsed_proves_nothing_and_costs_no_hang(body) -> None:
    started = time.monotonic()
    assert _after_new_file("worker.py", body, NO_TIMEOUT) == "Major"
    assert time.monotonic() - started < 10  # a generous bound: the point is that it returns


@pytest.mark.parametrize("error", [SyntaxError, ValueError, MemoryError, RecursionError],
                         ids=lambda e: e.__name__)
def test_every_way_the_parser_refuses_a_file_is_an_abstention(monkeypatch: pytest.MonkeyPatch, error) -> None:
    def refuse(source: str) -> ast.AST:
        raise error("unreadable")

    monkeypatch.setattr(analyzer_gates.ast, "parse", refuse)
    assert _after_new_file("worker.py", GUARDED, NO_TIMEOUT) == "Major"


# --- 3. a guard the finding calls absent -----------------------------------------

@pytest.mark.parametrize("body", [
    "def run(query):\n    return pool.execute(query, 'timeout')\n",
    'def run(query):\n    return pool.execute(query, "timeout=30")\n',
    "def run(query):\n    return pool.execute(make_query(timeout=15))\n",
    "def run(query):\n    return pool.execute(query, timeout=config.timeout)\n",
    "def run(query):\n    return pool.execute(query, timeout=15 * 2)\n",
    "def run(query):\n    return pool.execute(query, timeout=-1)\n",
    "def run(query):\n    return pool.execute(query, **options)\n",
    "def run(query):\n    runner = pool.execute\n    return runner(query)\n",
    "def run(query):\n    return pool.execute(query, timeout=30)\n\n\ndef raw(q):\n    return conn.execute(q)\n",
    "def run(query):\n    return get_pool().execute(query)\n\n\ndef again(q):\n    return pool.execute(q, timeout=30)\n",
    "def run(query):\n    runner = pool.execute\n    return pool.execute(query, timeout=30)\n",
], ids=["string-argument", "string-spelling-the-guard", "keyword-nested-in-an-argument", "dynamic-value",
        "computed-value", "negative-value", "star-kwargs", "taken-as-a-value", "same-method-on-another-object",
        "method-on-an-unresolved-object", "called-and-taken-as-a-value"])
def test_a_guard_the_call_itself_does_not_pass_is_not_proven(body) -> None:
    assert _after_new_file("worker.py", body, NO_TIMEOUT) == "Major"


@pytest.mark.parametrize("timeout, expected", [(", timeout=10", "Minor"), ("", "Major")],
                         ids=["guarded", "unguarded"])
def test_a_name_two_attributes_deep_is_resolved_in_order(timeout, expected) -> None:
    body = f"def fetch(url):\n    return urllib.request.urlopen(url{timeout}).read()\n"
    message = "`urllib.request.urlopen` is invoked without a timeout."
    assert _after_new_file("fetch.py", body, message) == expected


@pytest.mark.parametrize("message", [
    "pool.execute is invoked without a timeout and without a retry cap.",
    "pool.execute is invoked without a timeout. The result is never checked.",
    "`pool.execute` and `pool.exec` are invoked without a timeout.",
    "The query is invoked without a timeout.",
], ids=["two-absences", "absence-in-a-second-sentence", "two-subjects", "no-subject"])
def test_a_message_with_several_claims_or_no_subject_is_left_alone(message) -> None:
    assert _after_new_file("worker.py", GUARDED, message) == "Major"


@pytest.mark.parametrize("body", [
    "def load(path):\n    reader = open\n    return open(path, encoding='utf-8').read()\n",
    "def load(path):\n    return open(path, encoding='').read()\n",
    # a string is not read as a guard switched on: what `'utf-8'` or `'disabled'`
    # means is not the tree's to read; the one literal that switches a flag on is
    # True (the proof's first version refuted this one)
    "def load(path):\n    return open(path, encoding='utf-8').read()\n",
], ids=["plain-name-taken-as-a-value", "empty-string-guard", "string-guard"])
def test_a_plain_name_taken_as_a_value_or_an_empty_or_string_literal_is_no_guard(body) -> None:
    assert _after_new_file("loader.py", body, "`open` reads the file without an encoding.") == "Major"


@pytest.mark.parametrize("body, message", [
    ("def run(cmd):\n    return pool.run(cmd, check=True)\n",
     "pool.run is called without a check, so a failure reads as success."),
    ("def run(a):\n    return pool.execute(a, timeout=30)\n\n\ndef again(b):\n    return pool.execute(b, timeout=60)\n",
     "pool.execute is invoked without a timeout."),
], ids=["boolean-guard", "every-call-guarded"])
def test_every_call_passing_the_guard_as_its_own_keyword_is_refuted(body, message) -> None:
    assert _after_new_file("worker.py", body, message) == "Minor"


# --- 4. a bound the finding calls dropped ----------------------------------------

@pytest.mark.parametrize("body", [
    "def slurp(resp, n):\n    return resp.read(65536) if n else resp.read(-1)\n",
    "def slurp(resp):\n    return resp.read(-1)\n",
    "def slurp(resp):\n    return resp.read(0)\n",
    "def slurp(resp):\n    return resp.read(None)\n",
    "def slurp(resp, n):\n    return resp.read(65536) if n else resp.read()\n",
    "def slurp(resp, size):\n    return resp.read(size)\n",
    "def slurp(resp):\n    return resp.read(size=65536)\n",
    "def slurp(resp, parts):\n    return b''.join(resp.read(65536) for _ in parts)\n",
    "def slurp(resp, n):\n    chunks = []\n    while n:\n        chunks.append(resp.read(65536))\n        n -= 1\n    return chunks\n",
    "def slurp(resp):\n    return resp.read(65536)\n\n\ndef read_all(f):\n    return f.read()\n",
], ids=["mixed-bounds", "negative-bound", "zero-bound", "none-bound", "mixed-with-unbounded", "dynamic-bound",
        "keyword-bound", "generator-accumulates", "while-loop-accumulates", "same-method-on-another-object"])
def test_a_bound_that_is_not_a_literal_positive_first_argument_proves_nothing(body) -> None:
    assert _after_new_file("slurp.py", body, UNBOUNDED) == "Major"


def test_a_call_inside_a_loop_accumulates_whatever_bounds_one_call() -> None:
    body = ("def slurp(resp):\n    chunks = []\n    while True:\n"
            "        chunk = resp.read(65536)\n        if not chunk:\n            break\n"
            "        chunks.append(chunk)\n    return b''.join(chunks)\n")
    assert _after_new_file("slurp.py", body, UNBOUNDED) == "Major"


def test_a_bound_inside_another_calls_arguments_is_still_a_bound() -> None:
    body = "def slurp(resp):\n    return save(resp.read(65536), data=resp.read(65536))\n"
    assert _after_new_file("slurp.py", body, UNBOUNDED) == "Minor"


def test_a_call_not_written_as_dropping_the_bound_is_left_alone() -> None:
    assert _after_new_file("slurp.py", "def slurp(resp):\n    return resp.read(65536)\n",
                           "`resp.read` buffers the whole body with no size limit.") == "Major"


# --- 5. a class the finding says overrides nothing --------------------------------

@pytest.mark.parametrize("body", [
    "class StrictDecoder(json.JSONDecoder):\n    pass\n",
    "class StrictDecoder(json.JSONDecoder):\n    limit = 10\n",
    "class Other(json.JSONDecoder):\n    def decode(self, s):\n        raise ValueError('x')\n",
    "class Loose(json.JSONDecoder):\n    pass\n\n\n" + WITH_METHOD,
    WITH_METHOD + "\n\ndef make():\n"
    "    class StrictDecoder(json.JSONDecoder):\n        def decode(self, s):\n            return s\n",
], ids=["body-is-pass", "overrides-no-method", "named-class-not-in-file", "pass-elsewhere-in-file",
        "class-defined-twice"])
def test_a_class_claim_needs_its_named_class_to_really_override(body) -> None:
    assert _after_new_file("decode.py", body, OVERRIDES_NOTHING) == "Major"


@pytest.mark.parametrize("body, message", [
    (WITH_METHOD, "The decoder class inherits the permissive decoder but overrides nothing (`pass`)."),
    (WITH_METHOD + "\n\nclass Loose(json.JSONDecoder):\n    def decode(self, s):\n        return s\n",
     "StrictDecoder and Loose inherit the permissive decoder but override nothing (`pass`)."),
    (WITH_METHOD, "StrictDecoder overrides nothing. Its body is `pass`."),
    (WITH_METHOD, "StrictDecoder inherits the permissive decoder (itself a no-op), so duplicate keys win."),
    (WITH_METHOD, "The body of StrictDecoder is `pass`."),
], ids=["no-class-named", "two-classes-named", "quote-apart-from-the-absence", "quote-is-not-a-body",
        "quote-without-an-absence"])
def test_a_class_claim_without_exactly_one_named_class_and_its_pass_quote_is_left_alone(body, message) -> None:
    assert _after_new_file("decode.py", body, message) == "Major"


@pytest.mark.parametrize("body", [
    WITH_METHOD + "\n\n# pass\n",
    WITH_METHOD + "\n\nDOC = 'the body is pass'\n",
    "class StrictDecoder(json.JSONDecoder):\n    async def decode(self, s):\n        raise ValueError('x')\n",
], ids=["pass-only-in-a-comment", "pass-only-in-a-string", "async-method"])
def test_a_named_class_that_really_overrides_is_refuted(body) -> None:
    assert _after_new_file("decode.py", body, OVERRIDES_NOTHING) == "Minor"


def test_a_base_class_named_but_not_defined_in_the_file_is_not_a_second_subject() -> None:
    body = ("class NoRedirectHandler(urllib.request.HTTPRedirectHandler):\n"
            "    def redirect_request(self, req, fp, code, msg, headers, newurl):\n"
            "        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)\n")
    msg = "NoRedirectHandler subclasses HTTPRedirectHandler but overrides nothing (`pass`), so redirects are followed."
    assert _after_new_file("fetch.py", body, msg) == "Minor"


# --- 6. a loop bound the finding quotes -------------------------------------------

def _pager(loop: str, extra: str = "") -> str:
    return (f"def fetch_all(call, max_pages=200):\n    rows = []\n    for page in {loop}:\n"
            f"        rows.append(call(page))\n    return rows\n{extra}")


@pytest.mark.parametrize("loop, extra", [
    ("range(1, 10)", ""),
    ("range(0, 9)", ""),
    ("range(1, max_pages + 1)", ""),
    ("range(-5, 10)", ""),
    ("range(1, 10, 2)", ""),
    ("pages", ""),
    ("range(1, 200)", "\n\nLIMITS = range(1, 10)\n"),
    ("range(1, 200)", "\n\nTWO = [x for x in range(5, 9)]\n"),
    ("range(stop=10)", ""),
], ids=["the-quote-is-the-loop", "same-extent-off-by-one", "dynamic-bound", "negative-bound", "three-arguments",
        "no-loop-over-the-call", "quote-is-real-code-elsewhere", "two-loops-over-the-call",
        "keyword-argument-in-loop-call"])
def test_a_quoted_loop_bound_that_may_be_true_is_not_refuted(loop, extra) -> None:
    assert _after_new_file("pager.py", _pager(loop, extra), HARD_CAP) == "Major"


@pytest.mark.parametrize("body, message", [
    (_pager("range(1, 200)"), HARD_CAP),
    ("def take_all(items):\n    return [i for i in range(1, 200)]\n",
     "take_all is capped at 9 items (range(1, 10))."),
    ("def page(items):\n    for item in take(50):\n        yield item\n",
     "page is capped at 10000 items (take(10000))."),
    (_pager("range(0, 200)"), HARD_CAP),
    (_pager("range(10, 10)"), HARD_CAP),
    (_pager("range(10)"), "fetch_all is hard-capped at 9 pages (range(9)), so it can return at most 450 rows."),
], ids=["literal-conflict", "comprehension-loop", "one-argument-cap", "zero-start-literal", "empty-range",
        "one-argument-range"])
def test_a_real_loop_whose_extent_contradicts_the_quote_is_refuted(body, message) -> None:
    assert _after_new_file("pager.py", body, message) == "Minor"


def test_an_alias_of_another_objects_method_does_not_hide_the_named_call() -> None:
    body = "def run(query):\n    runner = get_pool().execute\n    return pool.execute(query, timeout=30)\n"
    assert _after_new_file("worker.py", body, NO_TIMEOUT) == "Minor"


@pytest.mark.parametrize("body, message", [
    ("def page(items, limit):\n    return items[:limit]\n",
     "The page size is never capped (a hostile client sends `take(10000)` in one request), so one call buffers it all."),
    ("def page(items, limit):\n    return items[:limit]\n",
     "page can request a huge page (`take(10000)`), so one call buffers it all."),
    (_pager("range(1, 200)"), HARD_CAP + " Any dataset larger than that is truncated with no error."),
], ids=["descriptive-parenthetical", "quote-without-a-loop", "second-claim-in-another-sentence"])
def test_a_number_that_is_not_a_refuted_loop_quote_is_left_alone(body, message) -> None:
    assert _after_new_file("page.py", body, message) == "Major"


# --- 7. one parse per file, none without a claim ----------------------------------

def _counting_parse(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    real = ast.parse

    def counted(source: str) -> ast.AST:
        seen.append(source)
        return real(source)

    monkeypatch.setattr(analyzer_gates.ast, "parse", counted)
    return seen


def test_a_file_is_parsed_once_however_many_findings_cite_it(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _counting_parse(monkeypatch)
    chunk = _chunk(_new_file("worker.py", GUARDED), "worker.py")
    findings = [Finding(rule_id="security", severity="Major", path="worker.py", line=i + 1, message=NO_TIMEOUT)
                for i in range(50)]
    analyzer_gates._apply_source_contradiction_ceiling(findings, {"worker.py": chunk})
    assert [f.severity for f in findings] == ["Minor"] * 50
    assert len(seen) == 1


def test_each_file_is_parsed_for_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _counting_parse(monkeypatch)
    paths = ("worker.py", "sync.py")
    diff = _new_file("worker.py", GUARDED) + _new_file("sync.py", "def sync():\n    subprocess.run(c, timeout=30)\n")
    findings = [Finding(rule_id="security", severity="Major", path=p, line=1, message=NO_TIMEOUT) for p in paths]
    analyzer_gates._apply_source_contradiction_ceiling(findings, _diff_path_texts(diff))
    assert len(seen) == 2


def test_nothing_is_parsed_without_a_checkable_claim_or_above_a_minor(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(source: str) -> ast.AST:
        raise AssertionError("parsed without a claim")

    monkeypatch.setattr(analyzer_gates.ast, "parse", refused)
    chunk = _chunk(_new_file("worker.py", GUARDED), "worker.py")
    messages = ["`pool.execute` builds the query by string concatenation.",
                "If a caller bypasses the wrapper, pool.execute runs without a timeout."]
    for message in messages:
        assert _severity("worker.py", chunk, message) == "Major"
    assert _severity("worker.py", chunk, NO_TIMEOUT, severity="Minor") == "Minor"


# --- 8. the product path hands the ceiling that same text -------------------------

def _product_severity(monkeypatch: pytest.MonkeyPatch, diff: str, path: str, line: int, message: str) -> str:
    item = {"rule_id": "security", "severity": "Major", "path": path, "line": line, "message": message}
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr", system=None, **kw: json.dumps({"findings": [item]}),
    )
    doc = analyze(PullRequest(forge="github", number=7, repo="example/unseen", head_sha="0" * 40),
                  {path}, diff, cfg.RepoConfig.model_validate(RAW))
    assert len(doc.findings) == 1  # grounded; only the ceiling may act
    return doc.findings[0].severity


def test_product_path_a_string_or_nested_keyword_is_not_the_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    for body in ("def run(query):\n    return pool.execute(query, 'timeout')\n",
                 "def run(query):\n    return pool.execute(make_query(timeout=15))\n"):
        assert _product_severity(monkeypatch, _new_file("worker.py", body), "worker.py", 2, NO_TIMEOUT) == "Major"


def test_product_path_a_mixed_bound_and_a_fragment_keep_their_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    mixed = "def slurp(resp, n):\n    return resp.read(65536) if n else resp.read(-1)\n"
    assert _product_severity(monkeypatch, _new_file("slurp.py", mixed), "slurp.py", 2, UNBOUNDED) == "Major"
    assert _product_severity(monkeypatch, _modified("decode.py", "    return 1"), "decode.py", 3,
                             OVERRIDES_NOTHING) == "Major"
    assert _product_severity(monkeypatch, _modified("pager.py", "    return 1"), "pager.py", 3, HARD_CAP) == "Major"


def test_product_path_the_two_provable_forms_still_demote(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _product_severity(monkeypatch, _new_file("worker.py", GUARDED), "worker.py", 2, NO_TIMEOUT) == "Minor"
    assert _product_severity(monkeypatch, _new_file("decode.py", WITH_METHOD), "decode.py", 1,
                             OVERRIDES_NOTHING) == "Minor"
