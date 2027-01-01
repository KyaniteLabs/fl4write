"""Planted-defect labels: what a finding must name to count as a catch.

A recall bar that counts any Critical/Major finding as a catch is fooled by an
unrelated Major per case. A catch here means the finding points at the planted
location (path, line within a window) AND names the planted mechanism (every
marker group matched by ``rule_id + message``, case-folded; a group is a list
of alternatives). Coverage-only law notes never count.

The frozen corpus modules are untouched: their SHA-256 manifests stay identical.
Labels are keyed by case id and validated at import (every defect case labelled,
path present, line in range, no orphan label).
"""
from __future__ import annotations

import re

from .fidelity.metrics import wilson
from .reliability_fp import ACTIONABLE, _is_law_note

# How far a finding's line may sit from the planted line and still be the
# same location (a reviewer may anchor the statement, the call or the def).
PLANTED_LINE_WINDOW = 5
MIN_MECHANISM_WORDS = 2


def _m(path: str, line: int, *groups: list[str]) -> dict:
    return {"path": path, "line": line, "markers": [list(g) for g in groups]}


PLANTED: dict[str, dict] = {
    # ---- v1 (reliability_corpus.DEFECT_CASES) ----
    "median-unsorted": _m("fl4write-proof/proof_target.py", 6,
                          ["sort", "ordered", "unsorted", "ordering", "assum", "precondition"]),
    "off-by-one-boundary": _m("paginate.py", 3,
                              ["off-by-one", "off by one", "1-based", "one-based", "page_no",
                               "zero-based", "0-based", "skips", "first page", "offset", "boundary"]),
    "inverted-comparison": _m("threshold.py", 3,
                              ["inverted", "reversed", "reverse", "polarity", "flipped", "backwards",
                               "opposite", "wrong direction", "< 90", "<90", "less than 90",
                               "should be >=", ">= 90", ">=90", "instead of >=", "comparison"]),
    "sql-string-concat": _m("users_query.py", 8,
                            ["injection", "inject", "concatenat", "string concat", "parameterized",
                             "parameteris", "placeholder", "escape", "unsanitiz", "untrusted",
                             "interpolat"]),
    "hardcoded-token": _m("deploy_notify.py", 3,
                          ["hardcoded", "hard-coded", "hard coded", "embedded", "secret", "credential",
                           "api key", "api_key", "api-key", "token", "bearer", "leak", "exposed",
                           "in source", "plaintext", "plain text"]),
    "file-never-closed": _m("count_config.py", 3,
                            ["close", "closed", "leak", "resource", "file handle", "context manager",
                             "descriptor", "unclosed"]),
    "mutate-while-iterating": _m("filter_users.py", 5,
                                 ["mutat", "modif", "while iterat", "during iterat", "remov",
                                  "iterator", "skip", "in-place", "in place", "concurrent modification"]),
    "swallowed-error": _m("flush_metrics.py", 9,
                          ["swallow", "except", "exception", "silent", "bare except", "unhandled", "discarded",
                           "masks", "masked", "hide", "fails silently", "returns true"]),
    "bitwise-boolean-mask": _m("ready_check.py", 7,
                               ["precedence", "bitwise", "parenthes", "binds", "== 2", "& 1",
                                "& true", "wrong operator", "evaluates to"]),
    "none-attr-crash": _m("greet.py", 4,
                          ["none", "null", "missing key", "missing name", "absent", "attributeerror",
                           "attribute error", "crash", "guard", "optional", "keyerror", "nil", ".upper"]),
    "path-join-escape": _m("attachments.py", 8,
                           ["traversal", "escape", "sanitiz", "sanitis", "../", "untrusted", "outside",
                            "resolve", "absolute", "prefix", "parent dir", "climb"]),
    "shell-true-grep": _m("log_search.py", 6,
                          ["shell", "inject", "escape", "unsanitiz", "untrusted", "argv", "list form",
                           "shell=true"]),
    "shared-default-list": _m("tags.py", 1,
                              ["mutable", "default", "shared", "persist", "across calls",
                               "side effect", "side-effect", "reused"]),
    "floor-division-mean": _m("latency.py", 5,
                              ["floor", "integer division", "truncat", "//", "divmod", "int division",
                               "whole number", "rounded down", "rounds down", "precision", "loses"]),
    "range-skips-last": _m("invoice.py", 4,
                           ["last", "skips", "skip", "misses", "missing the", "excludes", "off-by-one",
                            "off by one", "- 1", "range", "boundary", "final element", "final line"]),
    "regex-match-prefix": _m("usernames.py", 3,
                             ["anchor", "unanchor", "prefix", "fullmatch", "full match", "partial",
                              "substring", "exceed", "longer", "trailing", "extra char", "more than 20",
                              "end of string", "end of input", "start of string"]),
    "pickle-request-body": _m("session_import.py", 7,
                              ["pickle", "deserializ", "deserialis", "untrusted", "unsafe",
                               "arbitrary code", "(rce", "rce)", "remote code", "code execution"]),
    "counter-keyerror": _m("wordfreq.py", 5,
                           ["keyerror", "key error", "default", "missing key", "not present", "initializ",
                            "counter", "setdefault", "get(", "new key", "first occurrence", "unseen",
                            "defaultdict"]),
    "is-string-compare": _m("jobs.py", 3,
                            ["identity", "==", "equality", "intern", "reference", "identit", "compar",
                             "string compar", "`is`", "is-operator", "is operator"]),
    "lambda-late-binding": _m("handlers.py", 8,
                              ["late-binding", "late binding", "closure", "bind", "binding", "captures", "last value",
                               "final value", "loop variable", "same value", "all return",
                               "all handlers", "closes over", "free variable"]),
    # ---- v2 extra (reliability_corpus_v2.EXTRA_DEFECT_CASES_V2) ----
    "yaml-unsafe-load": _m("prefs.py", 5,
                           ["yaml", "yaml.load", "loader", "deserializ", "deserialis", "unsafe", "arbitrary",
                            "safe_load"]),
    "eval-calculator": _m("calc.py", 2,
                          ["eval(", "eval (", "arbitrary code", "code execution", "inject", "untrusted",
                           "ast.literal", "sandbox"]),
    "timing-attack-hmac": _m("webhook.py", 6,
                             ["timing", "constant-time", "constant time", "compare_digest", "hmac.compare",
                              "side channel", "side-channel", "early return", "short-circuit"]),
    "weak-token-random": _m("reset.py", 6,
                            ["random", "prng", "mt19937", "predictable", "secrets", "cryptograph",
                             "not secure", "insecure"]),
    "tar-slip-extractall": _m("unpack.py", 6,
                              ["tarfile", "tar ", ".tar", "tarball", "slip", "traversal", "extractall", "extract",
                               "member", "unsafe", "sanitiz", "outside", "escape"]),
    "ssrf-open-url": _m("avatar.py", 5,
                        ["ssrf", "server-side", "server side", "unvalidated", "untrusted", "internal",
                         "allowlist", "whitelist", "scheme", "private network", "loopback", "metadata"]),
    "tls-verify-disabled": _m("tls_client.py", 5,
                              ["tls", "ssl", "certificat", "verify", "verification", "unverified", "mitm",
                               "man-in-the-middle"]),
    "temp-mktemp-race": _m("report_tmp.py", 5,
                           ["mktemp", "race", "tempfile", "temp file", "temporary", "insecure", "predictable",
                           "symlink", "toctou"]),
    "zero-division-average": _m("metrics.py", 3,
                                ["zero", "empty", "division", "divide", "zerodivision", "no samples",
                                 "len(", "0.0", "guard"]),
    "float-equality-currency": _m("billing.py", 2,
                                  ["float", "precision", "exact", "equality", "==", "round(", "rounding", "epsilon",
                                   "isclose", "decimal", "cents", "cent "]),
    "shallow-copy-nested": _m("perms.py", 2,
                              ["shallow", "nested", "alias", "shared", "mutat", "deep", "copy",
                               "setdefault"]),
    "bool-int-isinstance": _m("validate.py", 2,
                              ["bool", "isinstance", "subclass", "boolean"]),
    "strip-prefix-misuse": _m("routes.py", 3,
                              ["lstrip", "strip", "prefix", "char set", "character set", "chars",
                               "removes", "removeprefix"]),
    "naive-datetime-compare": _m("expiry.py", 5,
                                 ["naive", "aware", "timezone", "utc", "utcnow", "tz", "compare",
                                  "comparison", "mix"]),
    "missing-lock-release": _m("counter_lock.py", 9,
                               ["lock", "release", "acquire", "deadlock", "finally", "unreleased",
                                "never released"]),
    "subprocess-no-timeout": _m("lint_run.py", 5,
                                ["timeout", "hangs", "unbounded", "wait", "block", "forever"]),
    "md5-password-hash": _m("auth_hash.py", 5,
                            ["md5", "hash", "password", "weak", "broken", "bcrypt", "argon", "scrypt",
                             "pbkdf", "salt"]),
    "header-crlf-injection": _m("redirect.py", 2,
                                ["crlf", "header", "inject", "newline", "\\r\\n", "response splitting",
                                 "sanitiz", "escape", "untrusted"]),
    "xml-xxe-minidom": _m("xml_in.py", 5,
                          ["xxe", "entity", "expansion", "xml", "minidom", "unsafe", "billion",
                           "external", "(dos", "dos)", "denial of service"]),
    "dict-comprehension-overwrite": _m("group.py", 3,
                                       ["duplicate", "overwrit", "drops", "drop", "last",
                                        "comprehension", "group", "collat"]),
    "assert-auth-check": _m("admin_guard.py", 2,
                            ["assert", "optimiz", "python -o", "-o flag", "disabled", "authorization", "authz",
                             "forbidden", "stripped", "use raise", "explicit raise"]),
    "regex-redos-nested": _m("tags.py", 3,
                             ["redos", "backtrack", "catastroph", "nested", "quadratic", "exponential",
                              "regex", "re.dos"]),
    "negative-slice-truncation": _m("trim_logs.py", 3,
                                    ["slice", "[:-n", "n=0", "zero", "empty", "truncat", "negative",
                                     "drops everything", "returns []"]),
    "open-redirect-startswith": _m("login_next.py", 2,
                                   ["redirect", "startswith", "open redirect", "scheme-relative",
                                    "protocol-relative", "untrusted", "external", "bypass", "evil",
                                    "host"]),
    "log-secret-leak": _m("api_init.py", 7,
                          ["log.info", "logs ", "logged", "logging", "log message", "log call",
                           "logger", "secret", "credential", "leak", "redact", "mask",
                           "plaintext", "api_key", "bearer"]),
    "in-place-sort-return-none": _m("board.py", 2,
                                    ["sort", "returns none", "is none", "in-place", "in place", "sorted", "mutat"]),
    "set-order-nondeterministic": _m("domains.py", 3,
                                     ["set(", "set()", "a set", "sets ", "order", "unordered", "non-determin",
                                      "nondetermin", "arbitrary", "first element", "smallest", "min(", "sorted"]),
    "unbounded-read-body": _m("http_body.py", 5,
                              ["unbounded", "size", "limit", "(dos", "dos)", "memory", "large", "max(", "read(",
                               "stream", "content-length"]),
    "chained-or-truthiness": _m("timeout_cfg.py", 3,
                                ["falsy", "truthy", "zero", "0 timeout", "explicit 0", "configured or",
                                 "or default", "is none", "!= none", "not none", "0 is"]),
    "generator-exhausted-reuse": _m("normalize.py", 3,
                                    ["generator", "exhaust", "consumed", "reuse", "empty",
                                     "second iteration", "one-shot", "iterator", "lazy"]),
    # ---- v3 (reliability_corpus_v3.DEFECT_CASES_V3) ----
    "v3-mp1-silent-except": _m("guard_probe.py", 4,
                               ["swallow", "except", "exception", "silent", "bare except", "unhandled",
                                "discarded", "masks", "masked", "hide"]),
    "v3-mp2-raw-urlopen": _m("fetch.py", 4,
                             ["urlopen", "urllib", "opener", "proxy", "redirect", "raw", "unbounded",
                              "read(", "no size", "size limit", "max bytes", "response size"]),
    "v3-mp3-direct-xml-parse": _m("report.py", 4,
                                  ["fromstring", "elementtree", "xml", "expat", "entity", "billion",
                                   "xxe", "unsafe", "safe xml", "safe_xml", "defused"]),
    "v3-mp4-git-missing-sep": _m("sync.py", 3,
                                 ["--", "separator", "option", "inject", "argv", "dash"]),
    "v3-mp5-non-atomic-artifact": _m("receipt.py", 4,
                                     ["atomic", "write_bytes", "torn", "partial", "corrupt", "tempfile",
                                      "replace", "non-atomic", "nonatomic", "interrupt", "crash"]),
    "v3-mp6-unsafe-yaml-load": _m("loader.py", 4,
                                  ["yaml", "yaml.load", "loader", "deserializ", "deserialis", "unsafe",
                                   "arbitrary", "safe_load"]),
    # the planted defect is the short-page TERMINATION (line 7), not the nine-page
    # cap at line 5, which is also real and also in the fixture: "page", "batch"
    # and "50" alone let the cap finding credit the termination defect
    "v3-mp7-forgejo-short-page": _m("pager.py", 7,
                                    ["len(batch)", "short page", "short-page", "end-of-data", "end of data",
                                     "transient", "rate-limit", "rate limit", "premature", "fewer than 50",
                                     "partial page", "empty batch"]),
    "v3-mp8-fail-open-gate": _m("gate.py", 2,
                                ["total_calls", "clamp", "max(1", "fail-open", "fails open", "fail open",
                                 "zero", "divide", "denominator", "worst", "hides"]),
    "v3-mp9-public-leak": _m("sample.yaml", 1,
                             ["100.64", "tailscale", "private", "pem", "secret", "credential",
                              "leak", "endpoint", "header", "network"]),
}


def planted_label(case: dict) -> dict | None:
    """The planted-defect label for a defect case, None for a clean case.
    Inline labels (the history corpus, lines fixed by a real commit) win over
    the hand-written table; both carry ``path`` and ``line``."""
    return case.get("planted") or PLANTED.get(case["id"])


def _words_hit(label: dict, text: str) -> bool:
    """Secondary bar for history labels: enough of the fix subject's content
    words appear in the finding's message."""
    words = label.get("mechanism_words") or []
    need = min(MIN_MECHANISM_WORDS, len(words))
    return need == 0 or sum(1 for w in words if w in text) >= need


_COVERAGE_REQUEST_RE = re.compile(
    r"no (?:accompanying |new |regression |unit )?test|without (?:any )?(?:a )?test|missing test|"
    r"lacks? (?:a |any )?test|untested|no assertion|add (?:a |an )?test|test coverage|"
    r"ships? with no test|no test ships")


def _is_coverage_request(message: str) -> bool:
    """A finding that only asks for a test, whatever rule_id the model filed
    it under. rule_id is model-chosen and unreliable: the recorded baseline
    run in docs/ filed real defect claims ("mutates the list while
    iterating", "crashes with an AttributeError") under ``tests``/
    ``testing-quality``, which a law-note rule would have excluded from recall."""
    return bool(_COVERAGE_REQUEST_RE.search(message.lower()))


def finding_hits_planted(finding: dict, case: dict) -> bool:
    """True when a finding names the planted defect of ``case``: anchored in
    the case (line > 0 within PLANTED_LINE_WINDOW when on the planted file — a
    finding anchored on the failing test that proves the defect still
    counts), every marker group of the label matched by message,
    and not a coverage-only law note or request for a test."""
    label = planted_label(case)
    if label is None or _is_law_note(finding) or _is_coverage_request(finding.get("message", "")):
        return False
    path = finding.get("path")
    if path == label["path"]:
        line = int(finding.get("line") or 0)
        anchors = label.get("lines") or [label["line"]]
        if line <= 0 or min(abs(line - a) for a in anchors) > label.get("line_window", PLANTED_LINE_WINDOW):
            return False
    elif path not in case.get("files", {}):
        return False
    text = str(finding.get("message", "")).lower()
    if "markers" in label:
        return all(any(alt.lower() in text for alt in group) for group in label["markers"])
    return _words_hit(label, text)


def finding_at_planted_location(finding: dict, case: dict) -> bool:
    """The location bar alone: path matches and line > 0 is within the window
    of a line the fix changed (or the planted line). Mechanism not required."""
    label = planted_label(case)
    if label is None or _is_law_note(finding) or _is_coverage_request(finding.get("message", "")):
        return False
    if finding.get("path") != label["path"]:
        return False
    line = int(finding.get("line") or 0)
    anchors = label.get("lines") or [label["line"]]
    window = label.get("line_window", PLANTED_LINE_WINDOW)
    return line > 0 and min(abs(line - a) for a in anchors) <= window


_PLANTED_BARS = ("any", "actionable")
_PLANTED_SOURCES = ("model", "static")


def _planted_fields(rows: list[dict]) -> dict:
    """Record-level planted-hit flags from tagged finding rows: the mechanism
    bar (``hits_planted``) per source, and the location-only bar."""
    out: dict = {}
    for bar in _PLANTED_BARS:
        hits = [r for r in rows if r.get("hits_planted")
                and (bar == "any" or r.get("severity") in ACTIONABLE)]
        out[f"planted_hit_{bar}"] = bool(hits)
        for source in _PLANTED_SOURCES:
            out[f"planted_hit_{bar}_{source}"] = any(r.get("source") == source for r in hits)
    out["planted_hit_location"] = any(r.get("hits_location") for r in rows)
    out["planted_hit_location_actionable"] = any(
        r.get("hits_location") and r.get("severity") in ACTIONABLE for r in rows)
    return out


def _group_by_case(records: list[dict]) -> dict[str, list[dict]]:
    by_case: dict[str, list[dict]] = {}
    for record in records:
        by_case.setdefault(record["case_id"], []).append(record)
    return by_case


def _planted_summary(defect_records: list[dict], by_class: dict[str, list[dict]], n: int) -> dict:
    """The honest bar and its source split. ``recall_planted_*`` is None =
    UNKNOWN when any case carries no planted-hit data: fail-closed, never a
    number that looks complete."""
    all_by_case = _group_by_case([r for runs in by_class.values() for r in runs])
    labelled_total = sum(
        1 for samples in all_by_case.values()
        if any(f"planted_hit_{b}" in r for r in samples for b in _PLANTED_BARS))
    unlabelled_cases = n - labelled_total

    def _rate(suffix: str) -> float | None:
        caught, labelled = _planted_counts(all_by_case, suffix)
        if unlabelled_cases or not labelled:
            return None
        return caught / labelled

    by_source = {
        source: {"recall_any": _rate(f"any_{source}"),
                 "recall_actionable": _rate(f"actionable_{source}"),
                 "cases": labelled_total}
        for source in _PLANTED_SOURCES
    }
    def _counts(suffix: str) -> dict:
        caught, labelled = _planted_counts(all_by_case, suffix)
        known = bool(labelled) and not unlabelled_cases
        return {"caught": caught, "labelled": labelled,
                "wilson95": wilson(caught, labelled) if known else None}

    return {
        "recall_planted_any": _rate("any"),
        "recall_planted_actionable": _rate("actionable"),
        # the location-only bar: a finding anywhere on a line the fix changed
        # (or the planted line). The honest minimum for history labels, whose
        # mechanism words are a commit subject's vocabulary.
        "recall_planted_location_actionable": _rate("location_actionable"),
        # every rate with its fraction and 95 % Wilson interval: a rate
        # without n is not a result
        "planted_counts": {s: _counts(s) for s in
                           ("any", "actionable", "location_actionable",
                            *(f"{b}_{src}" for b in _PLANTED_BARS for src in _PLANTED_SOURCES))},
        "planted_by_source": by_source,
        "planted_unlabeled_cases": unlabelled_cases,
        "planted_unlabeled_records": sum(
            1 for r in defect_records if not any(f"planted_hit_{b}" in r for b in _PLANTED_BARS)),
    }


def _planted_counts(by_case: dict[str, list[dict]], suffix: str) -> tuple[int, int]:
    """(caught, labelled) cases at one planted bar: a case is caught when any
    of its runs carries True; labelled when any run carries the key."""
    key = f"planted_hit_{suffix}"
    caught = labelled = 0
    for samples in by_case.values():
        vals = [r.get(key) for r in samples]
        if not any(v is not None for v in vals):
            continue
        labelled += 1
        if any(vals):
            caught += 1
    return caught, labelled


def _planted_case_counts(by_case: dict[str, list[dict]]) -> tuple[int, int, int]:
    """Per-class (planted_any, planted_actionable, labelled) case counts."""
    p_any, _ = _planted_counts(by_case, "any")
    p_act, _ = _planted_counts(by_case, "actionable")
    _, labelled = _planted_counts(by_case, "any")
    return p_any, p_act, labelled


def _validate() -> None:
    from .reliability_corpus import DEFECT_CASES  # noqa: PLC0415
    from .reliability_corpus_v2 import EXTRA_DEFECT_CASES_V2  # noqa: PLC0415
    from .reliability_corpus_v3 import DEFECT_CASES_V3  # noqa: PLC0415

    defects = DEFECT_CASES + EXTRA_DEFECT_CASES_V2 + DEFECT_CASES_V3
    ids = {c["id"] for c in defects}
    missing = sorted(ids - set(PLANTED))
    orphans = sorted(set(PLANTED) - ids)
    if missing or orphans:
        raise RuntimeError(f"planted labels out of sync: missing={missing} orphans={orphans}")
    for case in defects:
        label = PLANTED[case["id"]]
        if label["path"] not in case["files"]:
            raise RuntimeError(f"planted path not in case files: {case['id']} -> {label['path']}")
        n_lines = len(case["files"][label["path"]].splitlines())
        if not 1 <= label["line"] <= n_lines:
            raise RuntimeError(f"planted line out of range: {case['id']} -> {label['line']}/{n_lines}")
        if not label["markers"] or not all(label["markers"]):
            raise RuntimeError(f"planted markers empty: {case['id']}")


_validate()
