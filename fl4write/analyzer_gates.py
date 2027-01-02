"""Semantic severity gates for grounded findings (split from analyzer.py).

Pure text gates (self-contradiction, failure-claim and coverage-gap scans)
plus the deterministic post-grounding severity ceilings: the testing-quality
Critical ceiling (L1-B5), the coverage-note ceiling, the secrets literal
gate (L1-B3), the no-scenario Critical demotion (L1-B1) and the
source-contradiction ceiling, which reads a newly added file's syntax tree.
They log on the analyzer's logger so the audit trail is unchanged; ``fl4write.analyzer``
re-exports the names tests and siblings import.
"""

from __future__ import annotations

import ast
import logging
import math
import re
from typing import NamedTuple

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
# Source-contradiction ceiling (2026-12-31 v3 replay: the Major false
# positives on the clean cases named code the cited file does not have —
# `resp.read()` beside `resp.read(65536)`, "without a timeout" beside
# `timeout=30`, "overrides nothing (`pass`)" beside a class that overrides
# its method). Grounding checks WHERE a finding points; nothing checked WHAT
# it says. The same sentences are true on the defect twins, so no wording can
# separate them — only the source can. The proof reads the WHOLE of a newly
# added Python file through its syntax tree and answers ONE claim about ONE
# named subject. A modified file shows a fragment, and a fragment that lacks
# the code proves nothing about the file; nor does a call the file never
# makes, a value computed elsewhere, or a claim the message shares with
# another. Whatever the proof cannot establish positively stays untouched.
# ---------------------------------------------------------------------------

# An illustration or a hedge makes a sentence a "what if", not a claim about
# the source: nothing under it is checked.
_HEDGE_RE = re.compile(
    r"\b(?:scenario|example|eg|ie|such as|for instance|suppose|imagine|hypothetical|"
    r"if|as in|say|consider|assume|could|might|may)\b")
# Every absence a sentence can assert, each one claim: a phrase that names
# the missing thing ("without a timeout", "no size limit") or a bare absence
# word ("never checks", "overrides nothing").
_ABSENCE_RE = re.compile(
    r"\b(?:without|lacking|missing|no)\s+(?:(?:an|a|any|the|effective|explicit|further|additional)\s+)?`?"
    r"([A-Za-z_][A-Za-z0-9_]*)`?(\s+[A-Za-z_][A-Za-z0-9_]*)?"
    r"|\b(?:no|nothing|none|never|empty|no-?op|does nothing|overrides nothing|skips?|omits?|ignores?|lacks?)\b")
# "no encoding validation": the head is not the first word, and the phrase names
# no single thing the source could hold. A function word ends a one-word phrase.
_NOT_A_HEAD_RE = re.compile(r"\s+(?:in|on|at|of|for|to|from|by|with|before|after|when|where|while|"
                            r"is|are|was|were|be|and|or|but|so|that|which|as|into|onto|per|via|than|then)\b")
# The claim that a call is unbounded: the form a dropped bound takes.
_UNBOUNDED_RE = re.compile(r"\b(?:entire|whole|unbounded|unlimited)\b")
_BOUND_WORD_RE = re.compile(r"\b(?:size|cap|limit|bound|max|chunk|bytes?)\b")
# A single absence keyword shared across a compound list ("without timeout or
# auth", "without timeout, retries, or backoff", "no size limit or rate limit")
# asserts multiple absences — abstain instead of refuting one.
_COMPOUND_TAIL_RE = re.compile(
    r"^(?:\s*,\s*(?:(?:an?|the|any)\s+)?"
    r"(?!(?:so|which|that|because|leaving|causing|making|allowing|resulting|preventing|breaking|exposing|turning|"
    r"and|or|but|then|when|where|while|since|thus|therefore|hence|meaning|otherwise)\b)[a-z_][a-z0-9_]*"
    r"|\s+(?:and|or)\s+(?:(?:an?|the|any)\s+)?[a-z_][a-z0-9_]*)"
)
_CODE_NAME_RE = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
_BACKTICKED_RE = re.compile(rf"`({_CODE_NAME_RE})`")
_BACKTICK_SPAN_RE = re.compile(r"`[^`]*`")
_CALL_WRITTEN_RE = re.compile(rf"(?<![A-Za-z0-9_])({_CODE_NAME_RE})\(")
_BARE_NAME_RE = re.compile(rf"(?<![A-Za-z0-9_])({_CODE_NAME_RE})")
_EMPTY_CALL_RE = re.compile(rf"(?<![A-Za-z0-9_])({_CODE_NAME_RE})\(\s*\)")
# A bare identifier is a name only when it looks like one: dotted, snake_case, CamelCase.
_CODE_LIKE_RE = re.compile(r"_|\.|[a-z][A-Z]")
# A parenthetical read as a quote of the source: one call whose arguments are
# literal non-negative integers, `range(1, 10)`, backticked or not.
_QUOTED_CALL_RE = re.compile(rf"`?({_CODE_NAME_RE})\s*\(\s*(\d+(?:\s*,\s*\d+)*)\s*\)`?")
_NEW_FILE_HUNK_RE = re.compile(r"^@@ -0,0 \+1,(\d+) @@")
# What a proof reads as "inside a loop": the statement loops, and each clause
# and body of a comprehension, whose element is evaluated once per iteration.
_LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.comprehension,
          ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _sentences(message: str) -> list[str]:
    # "e.g." ends in a period: keep its sentence together and let the hedge
    # scan see it as a word.
    plain = message.replace("e.g.", " eg ").replace("i.e.", " ie ")
    return [s for s in re.split(r"(?<=[.!?])\s+", plain) if s.strip()]


def _paren_spans(text: str) -> list[tuple[int, str]]:
    """Where each balanced (...) group opens and what it holds; an unclosed one yields nothing."""
    out: list[tuple[int, str]] = []
    stack: list[int] = []
    for i, ch in enumerate(text):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            open_at = stack.pop()
            out.append((open_at, text[open_at + 1:i]))
    return out


class _Quote(NamedTuple):
    open_at: int
    name: str
    ints: tuple[int, ...] | None  # None for `pass`: a body, not a call
    close_at: int = 0


def _quotes(low: str) -> list[_Quote]:
    """The parentheticals of a sentence that quote code: a call over literal
    integers, or the one bare identifier that can only be a body, `pass`."""
    out: list[_Quote] = []
    for open_at, body in _paren_spans(low):
        close_at = open_at + len(body) + 1
        text = body.strip()
        if text == "`pass`":
            out.append(_Quote(open_at, "pass", None, close_at))
            continue
        m = _QUOTED_CALL_RE.fullmatch(text)
        if m:
            try:
                ints = tuple(int(n) for n in m.group(2).split(","))
            except ValueError:
                continue  # more digits than int() reads: the message is untrusted text
            out.append(_Quote(open_at, m.group(1), ints, close_at))
    return out


class _Claim(NamedTuple):
    form: str  # "call": a guard missing or a bound dropped; "class"; "loop"
    sentence: str
    subject: str = ""
    guard: str | None = None
    unbounded: bool = False
    quoted: tuple[int, ...] = ()
    sole_quote: bool = False


def _subjects(sentence: str, guard: str | None) -> list[str]:
    """The code names a sentence mentions, once each, without the guard it
    calls absent. A bare identifier counts only when it looks like code: a
    plain English word is not a name."""
    names = _BACKTICKED_RE.findall(sentence)
    names += [m.group(1) for m in _CALL_WRITTEN_RE.finditer(sentence)]
    plain = _BACKTICK_SPAN_RE.sub(" ", sentence)
    names += [m.group(1) for m in _BARE_NAME_RE.finditer(plain) if _CODE_LIKE_RE.search(m.group(1))]
    return [n for n in dict.fromkeys(names) if n != guard]


def _call_claim(
    sent: str, low: str, mark: re.Match[str], head: str | None, tail_end: int | None = None,
) -> _Claim | None:
    subjects = _subjects(sent, head)
    if len(subjects) != 1:
        return None
    tail_start = mark.end(1) if head is not None else mark.end()
    tail = low[tail_start:tail_end].lstrip("`")
    if _COMPOUND_TAIL_RE.match(tail):
        return None
    subject = subjects[0]
    written_empty = any(m.group(1) == subject for m in _EMPTY_CALL_RE.finditer(sent))
    unbounded = (
        written_empty
        and head is None
        and bool(_UNBOUNDED_RE.search(low))
        and bool(_BOUND_WORD_RE.search(mark.group(0)))
    )
    return _Claim("call", sent, subject, guard=head, unbounded=unbounded)


def _multi_claims(
    absences: list[tuple[str, str, re.Match[str], str | None]],
) -> tuple[_Claim, ...]:
    if len({sent for sent, _, _, _ in absences}) != 1 or _HEDGE_RE.search(absences[0][1]):
        return ()
    claims: list[_Claim] = []
    for i, (sent, low, mark, head) in enumerate(absences):
        tail_end = None
        if i + 1 < len(absences):
            next_start = absences[i + 1][2].start()
            mark_end = mark.end(1) if head is not None else mark.end()
            if not re.fullmatch(r"\s+(?:and|or)\s+|\s*,\s*(?:(?:and|or)\s+)?", low[mark_end:next_start]):
                return ()
            tail_end = mark_end
        claim = _call_claim(sent, low, mark, head, tail_end)
        if claim is None:
            return ()
        claims.append(claim)
    return tuple(claims) if len({claim.subject for claim in claims}) == 1 else ()


def _quote_ends_sentence(low: str, quote: _Quote) -> bool:
    return not low[quote.close_at + 1:].strip(" .!?\t\n")


def _claims(message: str) -> tuple[_Claim, ...]:
    """Extract only claims whose subject and individual scope can be proven."""
    absences: list[tuple[str, str, re.Match[str], str | None]] = []
    quotes: list[tuple[str, str, _Quote]] = []
    sents = _sentences(message)
    for sent in sents:
        low = sent.lower()
        quotes += [(sent, low, q) for q in _quotes(low)]
        for m in _ABSENCE_RE.finditer(low):
            head = m.group(1)
            one_word = head and (not m.group(2) or _NOT_A_HEAD_RE.match(m.group(2)))
            absences.append((sent, low, m, head if one_word else None))
    if not absences:
        if quotes and quotes[0][2].ints is not None and not _HEDGE_RE.search(quotes[0][1]):
            return (_Claim("loop", quotes[0][0], quotes[0][2].name, quoted=quotes[0][2].ints,
                           sole_quote=(len(quotes) == 1 and len(sents) == 1
                                       and _quote_ends_sentence(quotes[0][1], quotes[0][2]))),)
        return ()
    if len(absences) > 1:
        return _multi_claims(absences) if not quotes else ()
    sent, low, mark, head = absences[0]
    if _HEDGE_RE.search(low):
        return ()
    explained = [q for s, _, q in quotes if s == sent and not low[mark.end():q.open_at].strip()]
    if len(quotes) != len(explained):
        return ()
    claim: _Claim | None
    if explained:
        q = explained[0]
        claim = _Claim("class", sent) if q.ints is None else _Claim("loop", sent, q.name, quoted=q.ints)
    else:
        claim = _call_claim(sent, low, mark, head)
    return (claim,) if claim is not None else ()


def _dotted(node: ast.AST) -> str | None:
    """`a.b.c` for a name or a chain of attributes on one; None for any other expression."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else None


def _int_args(call: ast.Call) -> tuple[int, ...] | None:
    """The non-negative integer literals a call passes and nothing else; None
    when any argument is a keyword, a name, a negative number or a `*` spread."""
    if call.keywords:
        return None
    out: list[int] = []
    for arg in call.args:
        if type(arg) is not ast.Constant or type(arg.value) is not int or arg.value < 0:
            return None
        out.append(arg.value)
    return tuple(out) if out else None


class _FileProof:
    """What one complete Python file lets a proof check: every call by the
    name it is called under and whether it sits inside a loop, every name
    taken as a value, the loops that run over a named call, the classes and
    how many methods each defines. Built in one walk with an explicit stack;
    nothing here recurses, however deep the tree is."""

    __slots__ = ("sites", "values", "leaves", "loops", "classes", "has_pass")

    def __init__(self, tree: ast.AST) -> None:
        self.sites: dict[str, list[tuple[ast.Call, bool]]] = {}
        self.values: set[str] = set()
        self.leaves: dict[str, int] = {}
        self.loops: dict[str, list[tuple[int, ...] | None]] = {}
        self.classes: dict[str, list[int]] = {}
        self.has_pass = False
        # (node, sits inside a loop, is the function a call invokes)
        stack: list[tuple[ast.AST, bool, bool]] = [(tree, False, False)]
        while stack:
            node, in_loop, called = stack.pop()
            if isinstance(node, ast.Pass):
                self.has_pass = True
            elif isinstance(node, ast.Call):
                name = _dotted(node.func)
                if name:
                    self.sites.setdefault(name, []).append((node, in_loop))
                if isinstance(node.func, ast.Attribute):
                    self.leaves[node.func.attr] = self.leaves.get(node.func.attr, 0) + 1
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                call = node.iter
                if isinstance(call, ast.Call) and (name := _dotted(call.func)):
                    self.loops.setdefault(name, []).append(_int_args(call))
            elif isinstance(node, ast.ClassDef):
                methods = sum(isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) for b in node.body)
                self.classes.setdefault(node.name, []).append(methods)
            elif isinstance(node, ast.Attribute) and not called:
                name = _dotted(node)
                if name:
                    self.values.add(name)
            elif isinstance(node, ast.Name) and not called:
                self.values.add(node.id)
            if isinstance(node, _LOOPS):
                in_loop = True
            if isinstance(node, ast.Call):
                stack.append((node.func, in_loop, True))
                stack += [(arg, in_loop, False) for arg in node.args]
                stack += [(keyword.value, in_loop, False) for keyword in node.keywords]
            else:
                stack += [(child, in_loop, False) for child in ast.iter_child_nodes(node)]


def _new_file_source(path_text: str) -> str | None:
    """The whole of a file the change creates, or None unless the text is
    exactly one complete hunk added to nothing: a modified file shows a
    fragment and a truncated diff part of a hunk, and neither is the file."""
    lines = path_text.split("\n")
    start = next((i for i, line in enumerate(lines) if line[:1] in ("-", "+", "@", " ", "\\")), None)
    if start is None or len(lines) < start + 3:
        return None
    old, new, hunk = lines[start:start + 3]
    counted = _NEW_FILE_HUNK_RE.match(hunk)
    if old != "--- /dev/null" or not new.startswith("+++ ") or new == "+++ /dev/null" or not counted:
        return None
    added = lines[start + 3:]
    if added and added[-1].startswith("\\"):
        added = added[:-1]  # "\ No newline at end of file"
    try:
        declared = int(counted.group(1))
    except ValueError:
        return None  # more digits than int() reads: no file has that many lines
    if len(added) != declared or not all(line[:1] == "+" for line in added):
        return None
    return "\n".join(line[1:] for line in added) + "\n"


def _file_proof(path_text: str) -> _FileProof | None:
    """The proof handle for a file the change creates whole, or None: the
    text is not one complete hunk from nothing, does not parse, or is nested
    too deep to read safely. Nothing is executed."""
    source = _new_file_source(path_text)
    if source is None:
        return None
    try:
        return _FileProof(ast.parse(source))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None


def _sites(proof: _FileProof, subject: str) -> list[tuple[ast.Call, bool]] | None:
    """Every call of ``subject`` in the file; None unless the file calls it
    and no other call could be meant: it is not taken as a value (an alias,
    a partial) and the same method name is not called on another object."""
    sites = proof.sites.get(subject)
    if not sites or subject in proof.values:
        return None
    if "." in subject and proof.leaves.get(subject.rpartition(".")[2]) != len(sites):
        return None
    return sites


# A guard that names a time limit is on only as a literal finite positive number
_TIME_LIMIT_GUARDS = frozenset({"timeout", "read_timeout", "connect_timeout", "deadline"})


def _guard_on(call: ast.Call, guard: str) -> bool:
    """The call passes ``guard`` as its OWN keyword, set to a literal that is
    on for what the guard names: a time limit as a finite positive number of
    seconds, any other guard as a flag, literally True. None or False or zero
    switch it off; so does a negative or infinite number, a string (what it
    means, `'disabled'` or `'utf-8'`, is not the tree's to read), a bool
    passed as a time, and a value computed elsewhere (a name, a call,
    f(timeout=...))."""
    for keyword in call.keywords:
        if keyword.arg == guard:
            value = keyword.value.value if type(keyword.value) is ast.Constant else None
            if guard in _TIME_LIMIT_GUARDS:
                if type(value) is int:  # an integer is always finite
                    return value > 0
                return type(value) is float and math.isfinite(value) and value > 0
            return value is True
    return False


# The methods whose first positional argument is a bound on a read; for any
# other call that argument may be an identifier or a count of something else
_BOUNDED_READS = frozenset({"read", "recv"})


def _bounded(call: ast.Call) -> bool:
    """The call is a read or a recv method whose first positional argument is a
    literal positive integer: the bound a reading of the call as `name()` says
    is missing. `loader.fetch(7)` passes an identifier, not a limit."""
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _BOUNDED_READS:
        return False
    first = call.args[0] if call.args else None
    return type(first) is ast.Constant and type(first.value) is int and first.value > 0


def _extent(name: str, args: tuple[int, ...]) -> int | None:
    """How far `for _ in name(args)` runs, where that is knowable: a `range`
    by the count of its iterations, a one-argument call by the value it is given."""
    if name == "range":
        if len(args) == 1:
            return args[0]
        return args[1] - args[0] if len(args) == 2 and args[1] >= args[0] else None
    return args[0] if len(args) == 1 else None


def _prove_class(proof: _FileProof, sentence: str) -> str | None:
    """Exactly one class the sentence names is defined in the file, defined
    once, and it overrides a method; and the file holds no `pass` at all."""
    named = [name for name in proof.classes if re.search(rf"\b{re.escape(name)}\b", sentence)]
    if len(named) != 1 or proof.has_pass or len(proof.classes[named[0]]) != 1 or not proof.classes[named[0]][0]:
        return None
    return f"class overrides: {named[0]}"


def _prove_loop(
    proof: _FileProof, name: str, quoted: tuple[int, ...], sole_quote: bool = False,
) -> str | None:
    """The file's one loop over ``name`` runs a different number of times
    than the quoted call does, and the quoted call is nowhere in the file."""
    loops = proof.loops.get(name, [])
    if any(_int_args(call) == quoted for call, _ in proof.sites.get(name, [])):
        return None  # the quote is real code somewhere: not a misquote
    if len(loops) != 1 or loops[0] == quoted:
        return None
    if loops[0] is None:
        sites = _sites(proof, name)
        if sole_quote and sites is not None and len(sites) == 1:
            return f"quoted call absent: {name}({', '.join(map(str, quoted))})"
        return None
    extent = _extent(name, loops[0])
    if extent is None or extent == _extent(name, quoted):
        return None
    return f"loop bound differs: {name}({', '.join(map(str, loops[0]))})"


def _prove(claim: _Claim, proof: _FileProof) -> str | None:
    """Why the complete file contradicts the claim, or None."""
    if claim.form == "class":
        return _prove_class(proof, claim.sentence)
    if claim.form == "loop":
        return _prove_loop(proof, claim.subject, claim.quoted, claim.sole_quote)
    sites = _sites(proof, claim.subject)
    if not sites:
        return None
    # every call of that name carries the guard: beside an unguarded twin, the
    # claim is true of the twin, and mixed evidence proves nothing
    if claim.guard is not None:
        return f"guard present: {claim.guard}" if all(_guard_on(call, claim.guard) for call, _ in sites) else None
    # no call sits inside a loop: a bound per call does not bound what a loop accumulates
    if claim.unbounded and all(not in_loop and _bounded(call) for call, in_loop in sites):
        return f"bound dropped: {claim.subject}()"
    return None


def _apply_source_contradiction_ceiling(findings: list[Finding], path_texts: dict[str, str]) -> None:
    """A Major/Critical whose one checkable claim the whole of its newly
    added file contradicts is not a defect claim -> Minor. It still renders.
    A file's syntax tree is derived once per hunk, not per finding: fifty
    findings on a 300 KB hunk cost a second otherwise; a finding with no
    checkable claim costs no parse at all."""
    proofs: dict[str, _FileProof | None] = {}
    for f in findings:
        if f.severity not in ("Critical", "Major"):
            continue
        claims = _claims(f.message)
        if not claims:
            continue
        path_text = path_texts.get(f.path, "")
        if path_text not in proofs:
            proofs[path_text] = _file_proof(path_text) if f.path.endswith(".py") else None
        proof = proofs[path_text]
        if proof is None:
            continue  # no complete new Python file for this path: nothing is proven
        reasons = [_prove(claim, proof) for claim in claims]
        if all(reason is not None for reason in reasons):
            f.severity = "Minor"
            log.info("demoted finding->Minor (hunk contradicts claim, %s): %s:%s",
                     "; ".join(reason for reason in reasons if reason is not None),
                     scrub.inline(f.path, 200), f.line)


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
