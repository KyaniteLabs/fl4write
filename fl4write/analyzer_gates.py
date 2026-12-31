"""Semantic severity gates for grounded findings (split from analyzer.py).

Pure text gates (self-contradiction, failure-claim and coverage-gap scans)
plus the deterministic post-grounding severity ceilings: the testing-quality
Critical ceiling (L1-B5), the coverage-note ceiling, the secrets literal
gate (L1-B3) and the no-scenario Critical demotion (L1-B1). They log on the
analyzer's logger so the audit trail is unchanged; ``fl4write.analyzer``
re-exports the names tests and siblings import.
"""

from __future__ import annotations

import logging
import math
import re

from . import scrub
from .config import RepoConfig
from .models import VERIFIED_SECRET_CATEGORY, Finding

log = logging.getLogger("fl4write.analyzer")


# L1-B4 severity-integrity gate (adjudicated 2026-09-03, council consult CTO+CS;
# Sol delegate-audit fix + UltraQA round-1 escape pass): pass/no-failure
# phrases only refute the finding when they are the message's TERMINAL
# conclusion AND the body asserts no concrete breakage anywhere — a finding
# that ends "the test passes. No issue." refutes itself, while "…the retry
# loop has no backoff and hammers the API; the rest of the diff is clean"
# states a real defect with a clean tail and must survive.
_CONTRADICT_TERMINAL = (
    r"\bno (failing test( found)?|issue|problems?|failure|defect|change needed|bug|problem)\b[^.!?\n]*[.!;]*$",
    r"\b(tests?|checks?|everything)(\s+all)?\s+(pass|passes|passed)\b[^.!?\n]*[.!;]*$",
    # F13-A6-follow-on: 'would pass' refutes only as a SHORT terminal clause —
    # an unbounded tail swallowed continuing real defects ("…would pass
    # locally, but CI never runs it: … failure.")
    r"\b(would|should|will) pass\b[^.!?\n]{0,60}[.!;]*$",
    r"\bassertion is correct\b[^.!?\n]*[.!;]*$",
    r"\b(is|are) consistent\b[^.!?\n]*[.!;]*$",
    r"\bnot a (failure|bug|defect)\b[^.!?\n]*[.!;]*$",
    r"\b(could not|cannot) reproduce\b[^.!?\n]*[.!;]*$",
    r"\bthis is fine\b[^.!?\n]*[.!;]*$",
    r"\bnothing (wrong|bad|broken|suspicious)\b[^.!?\n]*[.!;]*$",
    r"\beverything checks? out\b[^.!?\n]*[.!;]*$",
    r"\b(diff|code|change|patch|implementation) (is|looks) (clean|fine|safe|correct|good)\b[^.!?\n]*[.!;]*$",
)
# Concrete-breakage assertions that make a clean-looking tail legitimate.
# (UltraQA round 2, Sol audit: bare "missing" is not concrete — "missing test
# is not a bug… This is fine." must still drop.)
_DEFECT_ASSERT_RE = re.compile(
    r"\b(fail(s|ed|ing|ure)?|break(s|ing)?|broke(n)?|crash(es|ed)?|corrupt(s|ed|ion)?|"
    r"vulnerab\w*|exploit\w*|inject\w*|leak(s|ed|ing)?|bypass\w*|unauthor\w*|deadlock|"
    r"regress\w*|unsafe|XSS|SSRF|RCE|traversal|exfiltr\w*|refus\w*|wrong(ly)?|"
    r"incorrect\w*|backdoor|unbounded|TOCTOU|silently|race condition|"
    r"no (validation|auth|backoff|limit|rate limit|timeout|bounds?|cap)\b)",
    re.IGNORECASE)
# All-clear clauses in "no X" form; stripped before the defect scan so a
# refutation's own words ("No failure found", "no change needed") cannot count
# as concrete-breakage evidence. MECE round-5 (glm F5-A01 follow-on): plural
# "issues", "bugs", and "nothing IS wrong" forms are refutations too — leaving
# "wrong" in the remainder made the bounded head guard keep vacuous messages.
_REFUTATION_SPAN_RE = re.compile(
    r"\b(?:no (?:failing test(?: found)?|issues?|problems?|failure|defect|change needed|bugs?|problem)"
    r"|not a (?:failure|bug|defect)|nothing (?:is |looks |seems )?(?:wrong|bad|broken|suspicious))"
    r"\b[^.!?\n]*[.!;]?")
# F9-A07: NEGATED defect clauses are refutations too — "does not fail or
# crash", "no credible scenario ... remote exploitation" must not count as
# positive breakage evidence in contradiction or scenario gates
_NEGATED_DEFECT_SPAN_RE = re.compile(
    r"(?:\b(?:does|do|did|will|would|can|could|should|must|need(?:s)?|is|are) not\b"
    r"|\bnever\b)"
    r"[^.!?\n]{0,80}?\b(?:fail\w*|crash\w*|exploit\w*|leak\w*|bypass\w*|"
    r"throw\w*|vulnerab\w*|break\w*|corrupt\w*|error\w*|remote|unauthor\w*)\b"
    r"(?:(?!\b(?:but|yet|however|though)\b)[^.!?\n])*[.!;]?"
    r"|\bno (?:(?:credible|real|actual|known|possible|realistic) )?"
    r"(?:scenario|way|path|means|route|possibility|risk|chance|vector)"
    r"[^.!?\n]{0,120}?\b(?:exploit\w*|execution|leak\w*|bypass\w*|access|crash\w*|"
    r"fail\w*|remote|risk)\b"
    r"(?:(?!\b(?:but|yet|however|though)\b)[^.!?\n])*[.!;]?")
# F11-A4: the tempered tails stop a negated clause from swallowing a later
# POSITIVE conjunction — "does not fail, but can crash under malformed
# input." must keep "can crash" as concrete-breakage evidence


_CONTRACTIONS = {
    "doesn\'t": "does not", "don\'t": "do not", "can\'t": "can not",
    "cannot": "can not", "won\'t": "will not", "couldn\'t": "could not",
    "shouldn\'t": "should not", "isn\'t": "is not", "aren\'t": "are not",
    "didn\'t": "did not", "wouldn\'t": "would not", "mustn\'t": "must not",
    "needn\'t": "need not", "hasn\'t": "has not", "haven\'t": "have not",
}


def _normalize_negations(text: str) -> str:
    """F10-A02: fused negations ('doesn\'t fail', 'cannot crash') must join
    the clause-level refutation scan. F12-A7: typographic apostrophes
    (U+2019) are the same quote — normalize them first or "doesn’t fail"
    bypassed every gate."""
    low = text.lower().replace("\u2019", "'").replace("\u2018", "'")
    for k, v in _CONTRACTIONS.items():
        low = low.replace(k, v)
    return low


_FAILURE_VERB_RE = re.compile(
    r"\b(fail(s|ed|ing|ure)?s?|break(s|ing)?|broke(n)?)\b")


# Coverage-verb constructions ("the tests fail to COVER/exercise the new
# branch") are NOT failure claims (UltraQA round 1, ADV-02; round-2 qualifier
# variants per Sol audit: "fails to adequately cover", "failed to fully
# exercise"); genuine failure verbs ("failed to compile/run/start") stay claims.
_COVERAGE_VERB_RE = re.compile(
    r"\bfail(s|ed|ing)? to (adequately |fully |properly |actually |really )?"
    r"(cover|exercise|assert|test|reach|hit|touch|catch|detect|verify)\b")


# Positive coverage-GAP wording: what a "no tests ship with this" reminder says.
# The coverage-note ceiling needs this AND no failure claim, so a real failing
# assertion phrased without a failure verb ("expects 2, receives 0") keeps its
# severity.
_COVERAGE_GAP_RE = re.compile(
    r"\b(?:no|missing|lacks?|lacking|without)\b[^.;!?\n]{0,30}\btests?\b"
    r"|\buntested\b|\bnot (?:covered|tested|accompanied)\b|\bcoverage gap\b"
    r"|\bfail(?:s|ed|ing)? to (?:adequately |fully |properly |actually |really )?"
    r"(?:cover|exercise)\b")

_HYPOTHETICAL_TEST_RE = re.compile(
    r"\bno (?:assertion|test|check)s? (?:that|for|covering|verifying)\b[^.!?\n]*[.!;]?"
    r"|\b(?:does not|fails? to|never)\s+(?:assert|test|verify|check)\s+"
    r"(?:that|whether|how)\b[^.!?\n]*[.!;]?")

_SPECULATIVE_IMPORT_RE = re.compile(
    r"\bimports?\b[^.!?\n]{0,80}\b(?:does not appear|not (?:appear|present|defined|included))"
    r"\b[^.!?\n]{0,40}\bthis diff\b")
_NOT_IN_DIFF_RE = re.compile(
    r"\bnot (?:appear|present|defined|included) (?:anywhere )?in this diff\b")
_CONDITIONAL_EXISTENCE_RE = re.compile(
    r"\bif\b[^.!?\n]{0,60}\bnot (?:already )?(?:present|defined|available|exist)\b"
    r"|\bmay not exist\b|\bcannot verify\b")
_DELETED_IN_DIFF_RE = re.compile(r"\b(?:deleted|removed|renamed)\b")


def _failure_claimed(text: str) -> bool:
    """F13-A6-follow-on: a failure verb is a CLAIM unless a negation ends
    within ~a clause of it — 'never fail' refutes; 'never runs it: skip
    marker hides the failure' still claims a real missed failure."""
    for _m in _FAILURE_VERB_RE.finditer(text):
        _prev = text[max(0, _m.start() - 30):_m.start()]
        if re.search(r"\b(?:not|never|no|without)\b[^.!?\n]{0,25}$", _prev):
            continue  # verb directly negated
        return True
    return False


def _self_contradicting(message: str) -> bool:
    low = _normalize_negations(message.rstrip().lower())
    # terminal scan on the RAW tail ("…but not a failure." refutes even though
    # the span stripper would remove its words) …
    terminal_refutes = any(re.search(p, low) for p in _CONTRADICT_TERMINAL)
    # … while the defect scan runs on the refutation-stripped text so a
    # refutation's own words ("no failure found") are not breakage evidence.
    remainder = _NEGATED_DEFECT_SPAN_RE.sub(
        " ", _REFUTATION_SPAN_RE.sub(" ", low)).strip()
    if terminal_refutes and not _DEFECT_ASSERT_RE.search(remainder):
        return True
    # legacy head guard, bounded by the SAME adjudicated condition as the
    # terminal scan (MECE round-5, glm F5-A01): an all-clear phrase in the
    # head only drops the finding when NO concrete breakage is asserted
    # anywhere in the refutation-stripped remainder — "No issues with X.
    # However … no backoff … failure." opens all-clear but IS a defect
    head = message[:120].lower()
    if any(w in head for w in ("no issue", "is consistent", "no problems")):
        return not _DEFECT_ASSERT_RE.search(remainder)
    return False


_TESTING_FAMILY = ("testing-quality", "tests")
# F9-A06: the canonical capability rule installed into every config is
# 'secrets-config' (legacy alias 'secrets' still honored)
_SECRET_FAMILY = ("secrets", "secrets-config")
# L1-B1 demotion (deterministic, post-grounding): a Critical that cites
# neither a failing test nor a concrete-scenario marker is a Major — the
# 259-Critical sweep where docs-token-MENTIONS landed Critical dies here.
_SCENARIO_MARKERS = ("fail", "exploit", "corrupt", "inject", "traversal",
                     "crash", "leak", "unauthorized", "bypass",
                     "execut", "arbitrary", "rce", "ssrf", "privilege",
                     "denial", "remote", "overwrite", "destruct")


def apply_severity_ceilings(
    findings: list[Finding], config: RepoConfig, mode: str,
    path_texts: dict[str, str], diff_text: str,
) -> None:
    """The deterministic post-grounding severity passes, in their fixed
    order (each mutates ``findings`` in place; later passes see earlier
    demotions)."""
    _apply_testing_critical_ceiling(findings, config)
    _apply_coverage_note_ceiling(findings)
    _apply_speculative_import_ceiling(findings, mode)
    _apply_source_contradiction_ceiling(findings, path_texts)
    verified_secrets = _apply_secrets_gate(findings, mode, path_texts, diff_text)
    _apply_scenario_gate(findings, verified_secrets)


def _apply_testing_critical_ceiling(findings: list[Finding], config: RepoConfig) -> None:
    """L1-B5 testing-quality severity ceiling (same adjudication sample; Sol
    audit fix: anchored failure wording only — "tests only assert a fixture
    loads" is coverage noise, not a failure claim): the rubric's Critical bar
    is a VERIFIABLE failing diff test. A testing-quality Critical needs an
    explicit failure/regression claim AND a runnable per-repo test_cmd (the
    engine can actually prove it); anything else is a coverage note -> Major."""
    for f in findings:
        if f.severity == "Critical" and f.rule_id in _TESTING_FAMILY:
            low = _COVERAGE_VERB_RE.sub(" ", f.message.lower())
            claims_failure = _failure_claimed(low)
            if not claims_failure or not (config.test_cmd or "").strip():
                f.severity = "Major"
                log.info("demoted testing-quality Critical->Major (unverifiable/no-failure claim): %s:%s",
                         scrub.inline(f.path, 200), f.line)


def _apply_coverage_note_ceiling(findings: list[Finding]) -> None:
    """Coverage-note ceiling (2026-09-17 reliability baseline: both clean-case
    false positives were "the new function is not accompanied by any tests"
    at Major): a testing-family finding that names a coverage gap and claims
    no failing or red test is a reminder, not a defect -> Minor. It still
    renders; it no longer counts as actionable (Critical/Major) or feeds
    Major-floor fix lanes."""
    for f in findings:
        if f.severity in ("Critical", "Major") and f.rule_id in _TESTING_FAMILY:
            msg_low = f.message.lower()
            low = _COVERAGE_VERB_RE.sub(" ", _REFUTATION_SPAN_RE.sub(
                " ", _HYPOTHETICAL_TEST_RE.sub(" ", _normalize_negations(msg_low))))
            if _COVERAGE_GAP_RE.search(msg_low) and not (
                    _failure_claimed(low) or re.search(r"\bred\b", low)):
                f.severity = "Minor"
                log.info("demoted testing-family finding->Minor (coverage note): %s:%s",
                         scrub.inline(f.path, 200), f.line)


def _apply_speculative_import_ceiling(findings: list[Finding], mode: str) -> None:
    """Demote speculative diff-only 'imported module not in this diff' Major/Critical claims."""
    if mode == "file":
        return
    for f in findings:
        if f.severity not in ("Critical", "Major"):
            continue
        low = _normalize_negations(f.message.lower())
        if _DELETED_IN_DIFF_RE.search(low):
            continue
        speculative = bool(
            _SPECULATIVE_IMPORT_RE.search(low)
            or (_NOT_IN_DIFF_RE.search(low) and _CONDITIONAL_EXISTENCE_RE.search(low))
        )
        if speculative:
            f.severity = "Minor"
            log.info("demoted speculative unchanged-import finding->Minor: %s:%s",
                     scrub.inline(f.path, 200), f.line)


# ---------------------------------------------------------------------------
# Source-contradiction ceiling (2026-12-31 v3 replay: all six Major false
# positives on the clean cases named code the cited hunk does not have —
# `resp.read()` beside `resp.read(65536)`, "without a timeout" beside
# `timeout=30`, `range(1, 10)` beside `range(1, max_pages + 1)`, `pass` in a
# class that overrides its method). Grounding checks WHERE a finding points;
# nothing checked WHAT it says. The same sentences are true on the defect
# twins, so no wording can separate them — only the hunk can. Three claim
# forms, each answered by the hunk itself; anything else stays untouched.
# ---------------------------------------------------------------------------

# Python structural words occur in any snippet, so their absence proves nothing.
_GLUE_WORDS = frozenset(
    "for in if else elif while return not and or is none true false def class import "
    "from as with try except finally break continue self cls lambda".split())
# An illustration or a hedge makes a sentence a "what if", not a claim about
# the hunk: nothing under it is checked.
_HEDGE_RE = re.compile(
    r"\b(?:scenario|example|eg|ie|such as|for instance|suppose|imagine|hypothetical|"
    r"if|as in|say|consider|assume|could|might|may)\b")
# "overrides nothing", "is empty", "never checks": the sentence claims something absent.
_ABSENT_RE = re.compile(
    r"\b(?:no|nothing|none|never|without|empty|no-?op|does nothing|overrides nothing|"
    r"skips?|omits?|ignores?|lacks?|lacking|missing)\b")
# An absence phrase whose missing thing is ONE word: "without a timeout", "no `check`".
_ABSENCE_NOUN_RE = re.compile(
    r"\b(?:without|lacking|missing|no)\s+(?:an?|any|the|effective|explicit|further|additional)?\s*`?"
    r"([A-Za-z_][A-Za-z0-9_]*)`?(\s+[A-Za-z_][A-Za-z0-9_]*)?")
# "no encoding validation": the head is not the first word, and the phrase names
# no single thing the hunk could hold. A function word ends a one-word phrase.
_NOT_A_HEAD_RE = re.compile(r"\s+(?:in|on|at|of|for|to|from|by|with|before|after|when|where|while|"
                            r"is|are|was|were|be|and|or|but|so|that|which|as|into|onto|per|via|than|then)\b")
# The claim that a call is unbounded: the form a dropped bound takes.
_UNBOUNDED_RE = re.compile(r"\b(?:entire|whole|unbounded|unlimited)\b")
_CALL_NAME_RE = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
_CALL_RE = re.compile(rf"({_CALL_NAME_RE})\s*\(")
_EMPTY_CALL_RE = re.compile(rf"({_CALL_NAME_RE})\s*\(\s*\)")
_BACKTICK_NAME_RE = re.compile(rf"`({_CALL_NAME_RE})`")
_BARE_CODE_NAME_RE = re.compile(rf"(?<!`)({_CALL_NAME_RE})(?!`)")
_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")
_PLAIN_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INT_RE = re.compile(r"^\d+$")
_INEFFECTIVE_VALUE_RE = re.compile(r"^(?:none|false|0|0\.0)$", re.IGNORECASE)


def _strip_comment(code: str) -> str:
    quote = ""
    i = 0
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return code[:i]
        i += 1
    return code


def _source_after_change(path_text: str) -> str:
    """The file as the change leaves it: added and context lines, comments
    dropped. A removed line is not the source; a comment is not code."""
    lines = []
    for line in path_text.split("\n"):
        if line[:1] in ("+", " ") and not line.startswith("+++"):
            lines.append(_strip_comment(line[1:]))
    return "\n".join(lines)


def _sentences(message: str) -> list[str]:
    # "e.g." ends in a period: keep its sentence together and let the hedge
    # scan see it as a word.
    plain = message.replace("e.g.", " eg ").replace("i.e.", " ie ")
    return [s for s in re.split(r"(?<=[.!?])\s+", plain) if s.strip()]


def _paren_groups(text: str) -> list[str]:
    """Contents of every balanced (...) group; an unclosed one yields nothing."""
    out: list[str] = []
    stack: list[int] = []
    for i, ch in enumerate(text):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            out.append(text[stack.pop() + 1:i])
    return out


def _balanced(text: str, open_at: int) -> str | None:
    """Text inside the parenthesis at ``open_at``; None when it never closes."""
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1:i]
    return None


def _split_args(args: str) -> list[str]:
    """Top-level comma split: a nested comma is part of the argument."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(args[start:i])
            start = i + 1
    out.append(args[start:])
    return out


def _call_args(source: str, name: str) -> list[str]:
    """Argument text of every ``name(...)`` call in the source; empty when the
    source never calls it or a call never closes."""
    out: list[str] = []
    for m in re.finditer(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*\(", source):
        args = _balanced(source, m.end() - 1)
        if args is not None:
            out.append(args.strip())
    return out


def _named_calls(sentence: str) -> list[str]:
    """Calls and identifiers a sentence names, in order, once each. A bare
    identifier counts only when it looks like code (dotted, snake_case,
    CamelCase): a plain English word is not a name."""
    names = [m.group(1) for m in _CALL_RE.finditer(sentence)]
    names += [m.group(1) for m in _BACKTICK_NAME_RE.finditer(sentence)]
    for m in _BARE_CODE_NAME_RE.finditer(sentence):
        name = m.group(1)
        if "_" in name or "." in name or re.search(r"[a-z][A-Z]", name):
            names.append(name)
    return list(dict.fromkeys(names))


def _effective(arg: str, guard: str) -> bool:
    """``guard`` is an argument of this call and is switched on
    (``timeout=None``, ``check=False`` name it but switch it off)."""
    for m in re.finditer(rf"(?<![A-Za-z0-9_]){re.escape(guard)}(?![A-Za-z0-9_])", arg):
        value = re.match(r"\s*=\s*([^,]+)", arg[m.end():])
        if value and _INEFFECTIVE_VALUE_RE.match(value.group(1).strip().strip("'\"")):
            continue
        return True
    return False


def _int_call_args(code: str) -> list[str]:
    """Integer literals passed to a call inside ``code``."""
    out: list[str] = []
    for m in _CALL_RE.finditer(code):
        args = _balanced(code, m.end() - 1)
        if args is not None:
            out += [a.strip() for a in _split_args(args) if _INT_RE.match(a.strip())]
    return out


def _source_contradiction(message: str, source: str, tokens: set[str],
                          args_cache: dict[str, list[str]]) -> str | None:
    """Why the source refutes this message, or None. ``source`` is the cited
    file after the change, ``tokens`` its identifiers and numbers, and
    ``args_cache`` the argument text of each call already looked up in it."""
    for sent in _sentences(message):
        low = sent.lower()
        if _HEDGE_RE.search(low):
            continue
        # 1. a guard the finding calls absent is an argument of the very call it names
        for m in _ABSENCE_NOUN_RE.finditer(low):
            if m.group(2) and not _NOT_A_HEAD_RE.match(m.group(2)):
                continue
            for name in _named_calls(sent):
                if name not in args_cache:
                    args_cache[name] = _call_args(source, name)
                if any(_effective(arg.lower(), m.group(1)) for arg in args_cache[name]):
                    return f"guard present: {m.group(1)}"
        # 2. a call called unbounded, written without the bound the source passes
        if _UNBOUNDED_RE.search(low) and _ABSENT_RE.search(low):
            for m in _EMPTY_CALL_RE.finditer(sent):
                if m.group(1) not in args_cache:
                    args_cache[m.group(1)] = _call_args(source, m.group(1))
                args = args_cache[m.group(1)]
                if args and all(args) and any(_INT_RE.match(a) for a in args):
                    return f"bound dropped: {m.group(1)}()"
        # 3. parenthetical code the hunk does not have
        for group in _paren_groups(sent):
            spans = _BACKTICK_SPAN_RE.findall(group)
            if (len(spans) == 1 and group.strip() == f"`{spans[0]}`"
                    and _PLAIN_IDENT_RE.match(spans[0]) and spans[0].lower() not in _GLUE_WORDS
                    and spans[0] not in tokens and _ABSENT_RE.search(low)):
                return f"snippet absent: {spans[0]}"
            for num in _int_call_args(group):
                if num not in tokens:
                    return f"literal absent: {num}"
    return None


def _apply_source_contradiction_ceiling(findings: list[Finding], path_texts: dict[str, str]) -> None:
    """A Major/Critical whose own words name code the cited hunk contradicts
    is not a defect claim -> Minor. It still renders. A file's source, its
    tokens and each call's arguments are derived once per hunk, not per
    finding: fifty findings on a 300 KB hunk cost a second otherwise."""
    per_hunk: dict[str, tuple[str, set[str], dict[str, list[str]]]] = {}
    for f in findings:
        if f.severity not in ("Critical", "Major"):
            continue
        path_text = path_texts.get(f.path, "")
        if path_text not in per_hunk:
            source = _source_after_change(path_text)
            per_hunk[path_text] = (source, set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+", source)), {})
        source, tokens, args_cache = per_hunk[path_text]
        if not source.strip():
            continue  # no hunk text for this path: nothing to check against
        reason = _source_contradiction(f.message, source, tokens, args_cache)
        if reason:
            f.severity = "Minor"
            log.info("demoted finding->Minor (hunk contradicts claim, %s): %s:%s",
                     reason, scrub.inline(f.path, 200), f.line)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def _has_credential(text: str) -> bool:
    # MECE round-4 (sol F4-003): a BARE prefix ("ghp_") is documentation,
    # not a credential — require a real tail after the prefix
    if re.search(r"(?:ghp_|gho_|github_pat_|sk-|sk_|AKIA|xoxb-|xoxp-|glpat-|AIza)"
                 r"[A-Za-z0-9_\-]{8,}", text):
        return True
    # M3 leg-2 catch: >=4.3 bits is UNSATISFIABLE for 16-char literals
    # (max Shannon entropy of 16 unique chars is exactly 4.0) — short real
    # secrets were structurally undetectable. 3.5 separates random-looking
    # strings (16-char all-unique hex = 4.0) from prose (~3.1-3.4).
    if any(_entropy(s) >= 3.5 for s in re.findall(r"[A-Za-z0-9_\-]{16,}", text)):
        return True
    # F13-A1: assignment-context values are literals even at zero entropy
    # — 'password=aaaaaaaaaaaaaaaa' is a real credential, not prose
    return bool(re.search(
        r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
        r"client[_-]?secret|auth(?:orization)?|private[_-]?key)\b\s*[:=]\s*"
        r"['\"]?[A-Za-z0-9_\-./+]{4,}", text, re.IGNORECASE))


def _apply_secrets_gate(findings: list[Finding], mode: str,
                        path_texts: dict[str, str], diff_text: str) -> set[int]:
    """L1-B3: a secrets-family Critical must carry a LITERAL credential in the
    message — a token PREFIX (ghp_/sk-/AKIA/xoxb/glpat-) or a high-entropy
    quoted string. "README mentions env-var names" dies here (259-Critical
    sweep: most Criticals were mention-noise). Returns the ids of findings
    whose credential the SOURCE proves.

    Sol#1: verify the ANCHORED SOURCE (the diff), never the model's echo —
    a real credential the model described without quoting stayed Critical
    in the diff but the old message-only check demoted it to Nit.
    MECE round-1 (terra F1-06): anchoring is PER-PATH — a credential in an
    unrelated file of the same diff must not keep a different finding
    Critical (previously one whole-diff scan anchored every secrets finding).
    """
    verified_secrets: set[int] = set()  # findings whose credential the SOURCE proves
    for f in findings:
        # the protected category is the analyzer's to grant: a model that
        # writes it itself must not shield a finding from the gatekeeper
        if f.category == VERIFIED_SECRET_CATEGORY:
            f.category = "General"
    for f in findings:
        if f.severity == "Critical" and f.rule_id in _SECRET_FAMILY:
            chunk = path_texts.get(f.path, "")
            if mode == "file" and not chunk:
                # F9-A05: whole-file mode has no hunks — the FILE ITSELF is
                # the anchored source for credential evidence (message text is
                # redacted pre-render, so it can never be the evidence)
                chunk = diff_text or ""
            if _has_credential(chunk):
                verified_secrets.add(id(f))
                f.category = VERIFIED_SECRET_CATEGORY
            has_literal = _has_credential(chunk) or _has_credential(f.message)
            if not has_literal:
                f.severity = "Nit"
                log.info("demoted secrets-Critical->Nit (no literal in diff or message): %s:%s",
                         scrub.inline(f.path, 200), f.line)
    return verified_secrets


def _claims_failing_test(f: Finding) -> bool:
    """MECE round-1 (terra F1-05): "test" as a bare substring (attestation,
    template) is NOT failing-test evidence. Only the testing rule families
    citing actual failure wording qualify.

    F13-A6-follow-on: has_test uses the NARROW claim scan on the
    refutation-stripped text — the wide negation strip used for scenario
    markers erased real claims that followed a negated clause (recompute
    from the message)."""
    if f.rule_id not in ("tests", "testing-quality"):
        return False
    plain = _REFUTATION_SPAN_RE.sub(" ", _normalize_negations(f.message.lower()))
    return _failure_claimed(plain) or bool(re.search(r"\bred\b", plain))


def _has_positive_scenario(low: str) -> bool:
    """MECE round-7 (luna F7-002): scenario markers must be POSITIVE —
    "unexecuted"/"non-executing"/"no exploit" wording is not
    concrete-breakage evidence and must not retain Critical."""
    for m in _SCENARIO_MARKERS:
        # F12-A3: short acronym markers (rce/xss/ssrf) match ONLY as
        # whole words — the old contains-scan matched 'source' via
        # 'rce' and retained Critical without any concrete breakage
        _pat = rf"\b{re.escape(m)}\b" if m in ("rce", "xss", "ssrf") \
            else rf"\b[a-z]*{re.escape(m)}[a-z]*\b"
        for mt in re.finditer(_pat, low):
            word = mt.group(0)
            if word.startswith(("un", "non", "not")):
                continue  # unexecuted / non-executing / not-executed
            prev = low[max(0, mt.start() - 12):mt.start()]
            if re.search(r"\b(no|not|without|never)\b[^.!?]*$", prev):
                continue  # "no exploit" / "without bypass"
            return True
    return False


def _apply_scenario_gate(findings: list[Finding], verified_secrets: set[int]) -> None:
    """L1-B1: a Critical with neither a failing-test claim nor a positive
    concrete-scenario marker is demoted to Major."""
    for f in findings:
        # a credential proven in the anchored source IS the concrete scenario:
        # its severity must not hinge on the model's wording
        if f.severity == "Critical" and id(f) not in verified_secrets:
            low = _normalize_negations(f.message.lower())
            # F9-A07/F10-A02: negated risk clauses ("no credible scenario ...",
            # "cannot crash") are refutations, not scenario evidence
            low = _NEGATED_DEFECT_SPAN_RE.sub(" ", low)
            if not (_claims_failing_test(f) or _has_positive_scenario(low)):
                f.severity = "Major"
                log.info("demoted Critical->Major (no test/scenario): %s:%s (%s)",
                         scrub.inline(f.path, 200), f.line,
                         scrub.inline(f.rule_id, 60))
