"""Deterministic, seeded fuzz/property tests for the untrusted-text parsers.

Every case draws from a fixed-seed ``random.Random`` so a failure replays
byte-for-byte; no Hypothesis dependency, no wall-clock randomness. The whole
module is budgeted to run in about a second.
"""
from __future__ import annotations

import random
import time

import pytest

from fl4write import analyzer, diff_texts, mergepolicy, scrub, writeguard
from fl4write.exhaustive_core import NonGreen, _junit

N = 150  # adversarial inputs per property (floor is 100)


def _rng(tag: str) -> random.Random:
    return random.Random(f"lane3:{tag}")


def _join(rng: random.Random, fragments: list[str], lo: int, hi: int) -> str:
    return "".join(rng.choice(fragments) for _ in range(rng.randint(lo, hi)))


# --------------------------------------------------------------- diff_texts

DIFF_FRAGMENTS = [
    "diff --git a/a.py b/a.py\n", "diff --git a/dir/b.py b/dir/b.py\n", 'diff --git "a/sp ace.py" "b/sp ace.py"\n',
    "diff --git a/x b/y\n", "diff --git \n", "--- a/a.py\n", "+++ b/a.py\n", "+++ b/a.py\t2020\n",
    '+++ "b/q\\tuote.py"\n', '+++ "b/unterminated\n', "rename from old.py\n", "rename to new.py\n",
    "copy to cp.py\n", "@@ -1,2 +1,2 @@\n", "+added line\n", "-removed line\n", " context\n",
    "GIT binary patch\n", "Binary files a/i.png and b/i.png differ\n", "\r\n", "\r", "\u2028", "\u2029",
    "diff --git a/inj b/inj\u2028", "\x00", "\n", "+++ /dev/null\n", "new file mode 100644\n",
]


def test_diff_path_texts_never_raises_and_returns_str_map():
    rng = _rng("diff")
    for _ in range(N):
        out = diff_texts._diff_path_texts(_join(rng, DIFF_FRAGMENTS, 0, 14))
        assert isinstance(out, dict)
        assert all(isinstance(k, str) and k and isinstance(v, str) for k, v in out.items())


def test_diff_path_texts_unicode_separators_cannot_mint_paths():
    rng = _rng("diff-sep")
    for i in range(N):
        sep = rng.choice(["\u2028", "\u2029", "\x0b", "\x0c", "\x85"])
        body = f"+x{sep}diff --git a/forged{i}.py b/forged{i}.py{sep}+++ b/forged{i}.py"
        out = diff_texts._diff_path_texts(f"diff --git a/real{i}.py b/real{i}.py\n+++ b/real{i}.py\n{body}\n")
        assert set(out) == {f"real{i}.py"}


def test_diff_path_texts_roundtrip_of_wellformed_diffs():
    rng = _rng("diff-wf")
    for _ in range(N):
        names = [f"d{rng.randint(0, 3)}/f{i}_{rng.randint(0, 99)}.py" for i in range(rng.randint(1, 5))]
        sep = rng.choice(["\n", "\r\n"])
        parts = [f"diff --git a/{n} b/{n}{sep}--- a/{n}{sep}+++ b/{n}{sep}@@ -1 +1 @@{sep}+marker::{n}{sep}"
                 for n in names]
        out = diff_texts._diff_path_texts("".join(parts))
        assert set(out) == set(names)
        for n in set(names):
            assert f"+marker::{n}" in out[n]
            others = [m for m in set(names) if m != n]
            assert not any(f"+marker::{o}\n" in out[n] + "\n" for o in others)


# -------------------------------------------------------------------- scrub

SCRUB_FRAGMENTS = [
    "a", "Z9", " ", "_-./+=", ":", "'", '"', "`", "<", ">", "!", "[", "]", "(", ")", "\n", "\r", "\t", "\x00",
    "\x1b[31m", "\u202e", "\u200b", "\u2028", "\ufeff", "<!--", "-->", "<!-- hidden", "![x](http://e.invalid/x.png)",
    "![x][r]\n[r]: http://e.invalid/i.png", "data:text/html;base64,AAAA", "javascript:alert(1)",
    "[a](javascript:x)", "<script>", "</style>", "<svg onload=a()>", "<img src=x onerror=a()>",
    '<div style="display:none">', "<span hidden>", "sk-", "ghp_", "AKIA", "glpat-", "token=", "password: ",
    "Authorization: Bearer ", "https://u:pw@host/", "eyJhbGciOi.eyJzdWIi.sig", "AbCdEf0123456789xyzXYZ",
]


def test_scrub_is_idempotent_and_output_is_clean():
    rng = _rng("scrub")
    for _ in range(N):
        raw = _join(rng, SCRUB_FRAGMENTS, 0, 30)
        once = scrub.scrub(raw)
        assert scrub.scrub(once) == once
        scrub.assert_clean(once)


def test_scrub_non_text_is_empty_string():
    for value in (None, 0, 1.5, b"bytes", ["a"], {"a": 1}, object()):
        assert scrub.scrub(value) == ""


def test_redact_credentials_idempotent_and_removes_planted_secrets():
    rng = _rng("redact")
    prefixes = ["ghp_", "gho_", "sk-", "AKIA", "glpat-", "xoxb-", "npm_", "pypi-"]
    for _ in range(N):
        secret = rng.choice(prefixes) + "".join(rng.choice("abcdefXYZ0123456789") for _ in range(rng.randint(8, 40)))
        prose = _join(rng, ["hello ", "world ", "the key is ", "\n", "see: ", "- "], 0, 6)
        text = f"{prose}{secret} {prose}"
        red = scrub.redact_credentials(text)
        assert secret not in red and "[redacted]" in red
        assert scrub.redact_credentials(red) == red
        raw = _join(rng, SCRUB_FRAGMENTS, 0, 25)
        once = scrub.redact_credentials(raw)
        assert scrub.redact_credentials(once) == once


def test_redact_credentials_assignments_hide_the_value_not_the_key():
    rng = _rng("assign")
    for _ in range(N):
        key = rng.choice(["password", "PASSWORD", "api_key", "API-KEY", "Token", "client_secret", "access-key"])
        value = "".join(rng.choice("abc123XYZ") for _ in range(rng.randint(6, 20)))
        joiner = rng.choice([":", "=", " = ", ": "])
        quote = rng.choice(["", '"', "'"])
        # Balanced quotes only: an UNTERMINATED quote ('password: "abc123') leaks a
        # short value today (scrub.py is outside this lane); see LINEAGE-RECONCILIATION.md.
        text = f"{key}{joiner}{quote}{value}{quote}"
        red = scrub.redact_credentials(text)
        assert value not in red
        assert red.lower().startswith(key.lower())


def test_redact_credentials_non_text_returned_unchanged():
    for value in (None, 7, b"x", ["a"], ""):
        assert scrub.redact_credentials(value) == value


def _best_of(fn, arg, runs=2):
    best = float("inf")
    for _ in range(runs):
        start = time.perf_counter()
        fn(arg)
        best = min(best, time.perf_counter() - start)
    return best


# Shapes whose regex paths are known to be linear. Pathological shapes that are
# not (repeated "<!--" / "![](x") are tracked in docs/LINEAGE-RECONCILIATION.md.
LINEAR_SHAPES = ["a", "a.", "ab/", "token=a ", "A1_-", "9", "sk-ab"]


@pytest.mark.parametrize("shape", LINEAR_SHAPES)
def test_scrub_redact_assert_clean_scale_linearly(shape):
    small, big = shape * 1500, shape * 12000  # 8x larger input
    for fn in (scrub.scrub, scrub.redact_credentials, scrub.assert_clean):
        arg_small = scrub.scrub(small) if fn is scrub.assert_clean else small
        arg_big = scrub.scrub(big) if fn is scrub.assert_clean else big
        t_small, t_big = _best_of(fn, arg_small), _best_of(fn, arg_big)
        # Linear => ~8x; quadratic => ~64x. 30x + a noise floor separates them.
        assert t_big <= 30 * t_small + 0.05, f"{fn.__name__} non-linear on {shape!r}: {t_small:.4f}s -> {t_big:.4f}s"


# ------------------------------------------------------------- extract_json

JSON_FRAGMENTS = [
    '{"findings":[]}', '{"findings":[{"a":1}]}', '{"fixed_content":"x"}', "<think>", "</think>", "</think >",
    "<think>{draft}</think>", "{", "}", "[", "]", '"', "\\u0066", '{"findings"', ":", ",", " ", "\n", "```json\n",
    "```", "\ufeff", "> ", '{"findings":[],"findings":[]}', "garbage", '{"a":{"b":{', "null", "1e999", "\x00",
]


def test_extract_json_returns_dict_or_valueerror_only():
    rng = _rng("json")
    accepted = 0
    for _ in range(N):
        raw = _join(rng, JSON_FRAGMENTS, 0, 12)
        for key in (None, "findings", "fixed_content"):
            try:
                out = analyzer.extract_json(raw, key)
            except ValueError:
                continue
            accepted += 1
            assert isinstance(out, dict)
    assert accepted >= 1  # the generator is not vacuously rejecting everything


def test_extract_json_accepts_clean_envelopes_amid_noise():
    rng = _rng("json-ok")
    for i in range(N):
        envelope = '{"findings": [], "n": %d}' % i
        pre = rng.choice(["", "Here you go:\n", "```json\n", "\n\n"])
        post = rng.choice(["", "\n```", "\nthanks"])
        out = analyzer.extract_json(pre + envelope + post, "findings")
        assert out == {"findings": [], "n": i}


def test_extract_json_refuses_distinct_duplicate_envelopes():
    rng = _rng("json-dup")
    for i in range(N):
        a, b = f'{{"findings": [], "v": {i}}}', f'{{"findings": [], "v": {i + 1}}}'
        sep = rng.choice(["\n", " then ", "\n\n---\n"])
        with pytest.raises(ValueError):
            analyzer.extract_json(a + sep + b, "findings")


def test_extract_json_deep_nesting_is_valueerror_not_recursionerror():
    for depth in (2000, 20000, 60000):
        for raw in ("[" * depth, '{"a":' * depth + "1", '{"findings":' * depth):
            with pytest.raises(ValueError):
                analyzer.extract_json(raw, "findings")


# -------------------------------------------------------------------- _junit

def _write(tmp_path, text, name="j.xml"):
    path = tmp_path / name
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8", "replace"))
    return path


XML_FRAGMENTS = [
    "<testsuite>", "</testsuite>", "<testsuites>", "</testsuites>", '<testcase name="a" classname="c"/>',
    '<testcase name="a" classname="c"><failure/></testcase>', '<testcase name=" "/>', "<skipped/>", "<properties/>",
    "<x/>", '<testsuite tests="1">', '<?xml version="1.0"?>', "<!DOCTYPE a>", "<!ENTITY e 'x'>", "&amp;",
    '<a xmlns="u">', "garbage", "\x00", '<testsuite tests="99999999999999">',
]


def test_junit_random_markup_only_ever_raises_nongreen(tmp_path):
    rng = _rng("junit")
    for _ in range(N):
        path = _write(tmp_path, _join(rng, XML_FRAGMENTS, 0, 8))
        try:
            ids, green, digest = _junit(path)
        except NonGreen:
            continue
        assert isinstance(ids, set) and isinstance(green, bool) and len(digest) == 64


def test_junit_random_bytes_only_ever_raises_nongreen(tmp_path):
    rng = _rng("junit-bytes")
    for _ in range(N):
        raw = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
        with pytest.raises(NonGreen):
            _junit(_write(tmp_path, raw))


def test_junit_green_flag_matches_generated_outcomes(tmp_path):
    rng = _rng("junit-wf")
    for _ in range(N):
        outcomes = [rng.choice(["", "", "", "failure", "error", "skipped"]) for _ in range(rng.randint(1, 8))]
        cases = "".join(f'<testcase classname="c" name="t{i}">{f"<{o}/>" if o else ""}</testcase>'
                        for i, o in enumerate(outcomes))
        declared = "" if rng.random() < 0.5 else f' tests="{len(outcomes)}"'
        ids, green, digest = _junit(_write(tmp_path, f"<testsuite{declared}>{cases}</testsuite>"))
        assert ids == {f"c::t{i}" for i in range(len(outcomes))}
        assert green is (not any(outcomes))
        assert len(digest) == 64


def test_junit_lying_aggregates_and_duplicate_ids_are_refused(tmp_path):
    rng = _rng("junit-lie")
    for _ in range(N):
        n = rng.randint(1, 6)
        cases = "".join(f'<testcase classname="c" name="t{i}"/>' for i in range(n))
        wrong = n + rng.randint(1, 5)
        with pytest.raises(NonGreen):
            _junit(_write(tmp_path, f'<testsuite tests="{wrong}">{cases}</testsuite>'))
        dup = '<testcase classname="c" name="t0"/>'
        with pytest.raises(NonGreen):
            _junit(_write(tmp_path, f"<testsuite>{cases}{dup}</testsuite>"))


def test_junit_declarations_symlinks_and_oversize_refused(tmp_path):
    for decl in ("<!DOCTYPE a>", "<!doctype a>", "<!ENTITY e 'x'>"):
        with pytest.raises(NonGreen):
            _junit(_write(tmp_path, f'{decl}<testsuite><testcase classname="c" name="a"/></testsuite>'))
    good = _write(tmp_path, '<testsuite><testcase classname="c" name="a"/></testsuite>', "good.xml")
    link = tmp_path / "link.xml"
    link.symlink_to(good)
    with pytest.raises(NonGreen):
        _junit(link)
    with pytest.raises(NonGreen):
        _junit(tmp_path / "missing.xml")


# ------------------------------------------------------ repo_from_api_path

PATH_FRAGMENTS = [
    "/repos/", "/repos/o/r", "/", "..", "%2e%2e", "%252e%252e", "\\", "//", "://", "?", "#", " ", "\x00", "\n",
    "http://h.invalid/repos/o/r/pulls", "o", "r", "%2F", ".", "é", "/repos//r", "/repos/o/r/pulls/1", "\x7f", "%00",
]


def test_repo_from_api_path_fails_closed_on_arbitrary_input():
    rng = _rng("rfap")
    for _ in range(N):
        raw = _join(rng, PATH_FRAGMENTS, 0, 7)
        out = writeguard.repo_from_api_path(raw)
        assert out is None or writeguard._valid_repo_name(out)
        if out is not None:
            owner, name = out.split("/")
            assert owner not in (".", "..") and name not in (".", "..")


def test_repo_from_api_path_extracts_wellformed_and_rejects_hostile():
    rng = _rng("rfap-wf")
    for _ in range(N):
        owner = rng.choice(["acme", "Kyanite-Labs", "o.w_n", "a1"])
        name = rng.choice(["widget", "re.po", "r_2", "x-y"])
        tail = rng.choice(["", "/pulls", "/pulls/3/comments", "?page=2", "#frag", "/issues/9"])
        assert writeguard.repo_from_api_path(f"/repos/{owner}/{name}{tail}") == f"{owner}/{name}"
        hostile = rng.choice([
            f"/repos/{owner}/../{name}", f"/repos/{owner}/%2e%2e/{name}", f"/repos/{owner}/%252e%252e/{name}",
            f"//evil.invalid/repos/{owner}/{name}", f"/repos/{owner}\\{name}", f"/repos/{owner}/{name}\x00",
            f"/repos/{owner}/{name}\n/x", f"/repos/{owner}%2F..%2F{name}", f"/orgs/{owner}/{name}", "",
        ])
        assert writeguard.repo_from_api_path(hostile) is None, hostile


def test_repo_from_api_path_non_str_is_none():
    for value in (None, 0, b"/repos/o/r", ["/repos/o/r"], {}):
        assert writeguard.repo_from_api_path(value) is None


# ------------------------------------------------- _changes_gate_config

GATE_KEYS = ["repo", "forges", "fix", "post_merge", "enabled", "merge_own_prs", "token_env", "api_base",
             "endpoint", "test_cmd", "verify_tests", "gatekeeper", "bot_login", "gate", "trusted_authors", "risk",
             "post-merge", "api-base"]
BENIGN_LINES = ["review:", "  rule-a: be kind", "tone: balanced", "# a comment", "path_filters:", "  - docs/**",
                "concurrency: 2", "signature_vote_n: 3"]


def _patch(*lines: str) -> dict:
    return {"status": "modified", "patch": "\n".join(("--- a/x.fl4write.yaml", "+++ b/x.fl4write.yaml",
                                                      "@@ -1,9 +1,9 @@", *lines))}


def test_changes_gate_config_non_modified_or_empty_fails_closed():
    rng = _rng("gate-closed")
    for _ in range(N):
        record = {"status": rng.choice(["added", "removed", "renamed", "copied", "changed", "", None, 3]),
                  "patch": _patch(rng.choice(BENIGN_LINES).join(["+", ""]))["patch"]}
        assert mergepolicy._changes_gate_config(record) is True
        bad_patch = {"status": "modified", "patch": rng.choice([None, "", 5, b"x", ["+a"], {}])}
        assert mergepolicy._changes_gate_config(bad_patch) is True
    assert mergepolicy._changes_gate_config({}) is True


def test_changes_gate_config_flags_any_gate_key_edit():
    rng = _rng("gate-key")
    for _ in range(N):
        key = rng.choice(GATE_KEYS)
        indent = " " * rng.choice([0, 0, 2, 4])
        prefix = rng.choice(["+", "-"])
        noise = [rng.choice([" ", "+", "-"]) + rng.choice(BENIGN_LINES) for _ in range(rng.randint(0, 4))]
        lines = noise + [f"{prefix}{indent}{key}: value"] + noise
        assert mergepolicy._changes_gate_config(_patch(*lines)) is True, lines


def test_changes_gate_config_benign_edits_pass_and_garbage_never_raises():
    rng = _rng("gate-benign")
    for _ in range(N):
        lines = [rng.choice(["+", "-", " "]) + rng.choice(BENIGN_LINES) for _ in range(rng.randint(1, 8))]
        assert mergepolicy._changes_gate_config(_patch(*lines)) is False, lines
    for _ in range(N):
        raw = _join(rng, ["+", "-", " ", "\n", "@@", "gate:", "{", "&a", "*a", "?", "<<:", "\\x41", "\t", "\x00", "k: v"],
                    1, 20)
        assert isinstance(mergepolicy._changes_gate_config({"status": "modified", "patch": raw}), bool)


def test_changes_gate_config_fails_closed_on_yaml_tricks():
    rng = _rng("gate-trick")
    tricks = ["+x: {a: 1}", "+x: &anchor 1", "+x: *anchor", "+<<: *base", "+? complex", "+\"\\x67ate\": 1",
              "+  k: [{a: b}]"]
    for _ in range(N):
        lines = [rng.choice(["+", "-", " "]) + rng.choice(BENIGN_LINES) for _ in range(rng.randint(0, 4))]
        lines.insert(rng.randint(0, len(lines)), rng.choice(tricks))
        assert mergepolicy._changes_gate_config(_patch(*lines)) is True, lines


def test_each_property_draws_at_least_a_hundred_inputs():
    assert N >= 100


def test_scrub_unclosed_comment_and_image_openers_stay_linear_and_unclosed_quote_redacts():
    t0 = time.monotonic()
    out_c = scrub.scrub("<!--" * 16_000)
    out_i = scrub.scrub("![](x" * 16_000)
    elapsed = time.monotonic() - t0
    assert "<!--" not in out_c
    assert len(out_i) > 0
    assert elapsed < 1.0, f"unclosed-opener scrub took {elapsed:.2f}s"

    redacted = scrub.redact_credentials('API-KEY:"2YZ2Y2bXc12Zab')
    assert "2YZ2Y2bXc12Zab" not in redacted
    assert redacted == 'API-KEY:"[redacted]'
    assert scrub.redact_credentials('password = "abcdef"') == 'password = "[redacted]"'
