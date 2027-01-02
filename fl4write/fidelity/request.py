"""Request → requirements, deterministically.

The request text is data. It is scrubbed like the PR body, capped, and never
executed or interpreted as an instruction; the only thing taken from it is a
verbatim quote per requirement. A checklist is extracted item by item; prose
is split into sentences that carry a requirement signal. Both are mechanical
and quoted, so an unquoted requirement cannot exist here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from .. import scrub

MAX_QUOTE_CHARS = 240
PROPOSED_MAX_REQUEST_CHARS = 20_000
TITLE_ONLY_BODY_MAX = 80
MAX_REQUIREMENTS = 40
LINKED, INFERRED = "linked", "inferred"
MUST, SHOULD = "must", "should"
POSITIVE, NEGATIVE = "positive", "negative"

_MUST_RE = re.compile(r"\b(?:must|shall|required|requires?|never|out of scope|needs? to|has to)\b", re.IGNORECASE)
_NEGATIVE_RE = re.compile(
    r"\b(?:must not|shall not|never|out of scope|should not|do not|don't|no new|avoid|"
    r"without (?:adding|introducing|changing))\b", re.IGNORECASE)
# A sentence is a requirement candidate when it carries a modal, a prohibition, an imperative or a code term.
_SIGNAL_RE = re.compile(
    r"\b(?:must|shall|should|required|requires?|needs? to|ha(?:s|ve) to|cannot|can't|won't|will not|may not|"
    r"out of scope|never|avoid|do not|don't)\b", re.IGNORECASE)
_NON_REQ_HEADING_RE = re.compile(
    r"^(?:verification|evidence|test plan|testing|tests|merge danger|rollback|follow-ups?|"
    r"benchmarks?|notes|context|background|before|after|configuration|what to expect|schedule|"
    r"detected package files|how to test|risks?|changelog)$", re.I)
_METADATA_RE = re.compile(
    r"^(?:[-*+]\s+)?(?:\*\*)?(?:branch name|merge into|door|blast radius|before|after|status|"
    r"owner|date|related to|closes|fixes|resolves|validation|deploy(?:ment)?|rollout|note|warning|caution)"
    r"(?:\*\*)?\s*:"
    r"|^(?:[-*+]\s+)?(?:merge commit required\b|do not (?:land|restart|merge|push)\b)", re.I)
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")
_CHECKLIST_ITEM_RE = re.compile(r"^\s*[-*+] \[([ xX])\] (.+)$", re.MULTILINE)
_SENTENCE_RE = re.compile(r"(?<=[.!?;])\s+|\n+")
_INFERRED_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_PLACEHOLDER_RE = re.compile(r"\[redacted\]|<(?:url|host|email|ip|token|secret|path)>", re.I)
_PAST_TENSE_RE = re.compile(r"\b(?:was|were|had been)\b", re.I)
_FORWARD_MODAL_RE = re.compile(r"\b(?:must|shall|should|needs? to|has to)\b", re.I)
_IMPERATIVE_RE = re.compile(
    r"^(?:add|implement|support|return|reject|validate|ensure|use|write|update|replace|remove|rename|"
    r"expose|handle|emit|log|fail|keep|allow|prevent|include|cover|document|fix|avoid|make|create|"
    r"drop|stop|read|parse|check|limit|cap|refuse|record|report|show|hide|preserve|maintain|retry|"
    r"cache|wire|route|send|accept|ignore|treat|mark|set|skip)\b", re.IGNORECASE)
_PATH_RE = re.compile(
    r"(?<![\w.-])[\w.-]+(?:/[\w.-]+)+|(?<![\w.-])\w+\.(?:py|js|ts|tsx|jsx|go|rs|java|kt|rb|php|cs|c|h|"
    r"cpp|hpp|sh|yaml|yml|json|toml|md|css|html|sql)(?![\w-])")
_CODE_RE = re.compile(
    r"`[^`\n]+`|(?<![\w.-])(?:--?[a-z][\w-]*|[A-Za-z_][\w.-]*(?:[_./][\w.-]+)+|[A-Z][a-z]+(?:[A-Z]\w*)+)(?![\w.-])")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z'-]{3,}")
_URLISH_RE = re.compile(r"https?://|://|\bwww\.", re.IGNORECASE)
_PLAIN_WORD_RE = re.compile(r"[a-z0-9]+(?: [a-z0-9]+)*\Z")

STOPWORDS = frozenset("""
about above after again against all although always and any are as at be because been before being below between both but
by can could did do does doing done down during each else ever every for from further had has have having he her here
hers him his how if in into is it its itself just me more most much my no nor not of off on once only or other our ours
out over own please same she so some such than that the their theirs them then there these they this those through to too
under until up upon us very was we were what when where whether which while who whom whose why will with within without
would you your yours
""".split()) | frozenset({
    # modals of the requirement itself carry no content to look for in a diff
    "shall", "should", "must", "never", "need", "needs", "required", "require", "requires",
    # verbs too generic to identify anything
    "change", "changes", "changed", "changing",
})


@dataclass(frozen=True)
class Requirement:
    id: str
    quote: str
    weight: str  # must | should
    kind: str = POSITIVE  # positive | negative (an absence claim: "never", "out of scope")
    anchors: tuple[str, ...] = ()  # code-like terms, matched literally
    keywords: tuple[str, ...] = ()  # prose terms, matched as stemmed words
    paths: tuple[str, ...] = ()  # paths the requirement names
    claimed: bool = False  # the PR body says it is delivered

    @property
    def terms(self) -> int:
        return len(self.anchors) + len(self.keywords)


@dataclass(frozen=True)
class Request:
    source: str | None  # linked | inferred | None (unavailable)
    checklist: bool
    text: str  # scrubbed and capped
    extraction: str  # checklist | sentences | title | none
    requirements: tuple[Requirement, ...]
    truncated: bool = False
    unscored_reason: str | None = None  # request_unavailable | nothing_quotable | None


def anchor_pattern(term: str) -> re.Pattern[str]:
    """Code anchors match literally; a plain lowercase anchor matches as a whole word."""
    if _PLAIN_WORD_RE.fullmatch(term):
        return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(term) + r"(?![A-Za-z0-9_])", re.IGNORECASE)
    return re.compile(re.escape(term))


def keyword_pattern(term: str) -> re.Pattern[str]:
    """A keyword matches its stem, so ``retries`` also finds ``retry``/``retried``/``retrying``."""
    stem = term
    for suffix in ("ically", "ally", "ing", "ies", "ed", "ly", "es", "s"):
        if stem.endswith(suffix) and len(stem) - len(suffix) >= 3:
            stem = stem[: -len(suffix)]
            break
    core, tail = (stem[:-1], r"(?:y|i)[A-Za-z]*") if stem.endswith("y") else (stem, r"[A-Za-z]*")
    # A snake_case identifier is a word sequence: ``total_count`` carries the words total and count.
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(core) + tail + r"(?![A-Za-z0-9])", re.IGNORECASE)


def hits(patterns: list[re.Pattern[str]], text: str) -> int:
    """How many of ``patterns`` occur in ``text``."""
    return sum(1 for pattern in patterns if pattern.search(text))


def quote_in(text: str, candidate: str) -> str | None:
    """Return ``candidate`` as a verbatim quote of at most MAX_QUOTE_CHARS that occurs in ``text``."""
    stripped = candidate.strip()
    if not stripped or stripped not in text:
        return None
    if len(stripped) <= MAX_QUOTE_CHARS:
        return stripped
    cut = stripped[:MAX_QUOTE_CHARS].rsplit(" ", 1)[0].rstrip(",;:")
    return cut if len(cut) >= 12 and cut in text else None


def _is_requirement(sentence: str) -> bool:
    if len(sentence) < 12 or sentence.rstrip().endswith("?"):
        return False
    return bool(_SIGNAL_RE.search(sentence) or _IMPERATIVE_RE.match(sentence) or _CODE_RE.search(sentence))


def _is_inferred_requirement(sentence: str) -> bool:
    if len(sentence) < 12 or sentence.rstrip().endswith("?"):
        return False
    if _PAST_TENSE_RE.search(sentence) and not _FORWARD_MODAL_RE.search(sentence):
        return False
    return bool(_SIGNAL_RE.search(sentence) or _IMPERATIVE_RE.match(sentence))


def _prose_quotes(text: str, *, inferred: bool = False) -> list[str]:
    """Extract requirement-bearing prose, ignoring metadata in inferred requests."""
    quotes: list[str] = []
    fenced = False
    skip_section = False
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            continue
        heading = _HEADING_RE.match(stripped)
        if heading:
            name = re.sub(r"^\d+[.)]?\s*", "", heading.group(1)).strip().rstrip(":").strip()
            skip_section = bool(_NON_REQ_HEADING_RE.fullmatch(name))
            continue
        bare_link = bool(_URLISH_RE.search(stripped)) and " " not in stripped
        if not stripped or stripped.startswith("#") or bare_link or (inferred and skip_section):
            continue
        if inferred and (stripped.startswith("|") or re.match(r"^[-*+]?\s*\[[xX]\]\s+", stripped)
                         or _METADATA_RE.match(stripped)):
            continue
        splitter = _INFERRED_SENTENCE_RE if inferred else _SENTENCE_RE
        for sentence in splitter.split(stripped):
            sentence = sentence.strip().lstrip("-*•> ").strip()
            if inferred and (re.match(r"^(?:\$\s+|\d+\s+passed\b)", sentence, re.I)
                             or re.search(r":\s*`(?:All checks passed|\d+ passed)", sentence, re.I)):
                continue
            valid = _is_inferred_requirement(sentence) if inferred else _is_requirement(sentence)
            if valid and sentence not in quotes:
                quotes.append(sentence)
    return quotes


def _analyse(quote: str) -> tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """(weight, kind, anchors, paths, keywords) of one quote. Paths place a requirement in the seen slice; they are not presence evidence."""
    work = _PLACEHOLDER_RE.sub(" ", quote)
    paths = tuple(dict.fromkeys(m.group(0).rstrip(".,;:)") for m in _PATH_RE.finditer(work)))
    anchors: list[str] = []
    for match in _CODE_RE.finditer(work):
        token = match.group(0).strip("`").rstrip(".")
        if token and token.casefold() != "redacted" and token not in anchors \
                and not _URLISH_RE.search(token) and re.search(r"[A-Za-z]", token) \
                and token.rstrip(".,;:)") not in paths:
            anchors.append(token)
    phrasing = _IMPERATIVE_RE.sub(" ", _SIGNAL_RE.sub(" ", _NEGATIVE_RE.sub(" ", work)), count=1)
    residual = _PATH_RE.sub(" ", _CODE_RE.sub(" ", phrasing))
    keywords = [m.group(0).lower().strip("'-") for m in _WORD_RE.finditer(residual)]
    keywords = [w for w in dict.fromkeys(keywords) if w not in STOPWORDS and w != "redacted"]
    weight = MUST if _MUST_RE.search(quote) else SHOULD
    kind = NEGATIVE if _NEGATIVE_RE.search(quote) else POSITIVE
    return weight, kind, tuple(anchors), paths, tuple(keywords[:8])


def _requirements(quotes: list[str]) -> tuple[Requirement, ...]:
    out: list[Requirement] = []
    for quote in quotes[:MAX_REQUIREMENTS]:
        weight, kind, anchors, paths, keywords = _analyse(quote)
        out.append(Requirement(id=f"r{len(out) + 1}", quote=quote, weight=weight, kind=kind,
                               anchors=anchors, paths=paths, keywords=keywords))
    return tuple(out)


def _clean(text: str | None, cap: int) -> tuple[str, bool]:
    """Scrub like the PR body, then cap; text beyond the cap is not scored."""
    cleaned = scrub.redact_credentials(scrub.scrub(text or ""))
    return cleaned[:cap], len(cleaned) > cap


def build_request(linked_text: str | None, pr_title: str, pr_body: str, *,
                  request_unavailable: bool = False,
                  max_request_chars: int = PROPOSED_MAX_REQUEST_CHARS) -> Request:
    """Place one PR in exactly one row of the missing-context table (QUALITY-LOOP §3.5)."""
    title, title_cut = _clean(pr_title, max_request_chars)
    body, body_cut = _clean(pr_body, max_request_chars)
    linked, linked_cut = _clean(linked_text, max_request_chars)
    truncated = title_cut or body_cut or linked_cut

    if linked.strip():
        checklist = _CHECKLIST_ITEM_RE.search(linked) is not None
        quotes = [m.group(2) for m in _CHECKLIST_ITEM_RE.finditer(linked)] if checklist else _prose_quotes(linked)
        quotes = [q for q in (quote_in(linked, item) for item in quotes) if q]
        return Request(LINKED, checklist, linked, "checklist" if checklist else "sentences", _requirements(quotes),
                       truncated, None if quotes else "nothing_quotable")

    if request_unavailable:
        return Request(None, False, "", "none", (), False, "request_unavailable")
    if not title.strip() and not body.strip():
        return Request(None, False, "", "none", (), truncated, "request_unavailable")
    # No link: inferred. Never blocks, never nags; the confidence carries the weaker footing.
    if len(body.strip()) > TITLE_ONLY_BODY_MAX:
        text, extraction = f"{title}\n{body}".strip(), "sentences"
        body_quotes = _prose_quotes(body, inferred=True)
        quotes = [q for q in (quote_in(text, s) for s in (body_quotes or _prose_quotes(title))) if q]
    else:
        text, extraction = title, "title"
        quotes = [q for q in (quote_in(title, s) for s in _prose_quotes(title)) if q]
    quotes = list(dict.fromkeys(quotes))
    return Request(INFERRED, False, text, extraction, _requirements(quotes), truncated,
                   None if quotes else "nothing_quotable")


def mark_claimed(requirements: tuple[Requirement, ...], pr_body: str) -> tuple[Requirement, ...]:
    """Set ``claimed``: the PR body says the requirement is delivered."""
    body = scrub.redact_credentials(scrub.scrub(pr_body or ""))
    done_items = " \n".join(m.group(2) for m in _CHECKLIST_ITEM_RE.finditer(body) if m.group(1) != " ")
    out: list[Requirement] = []
    for req in requirements:
        prefix = " ".join(req.quote[:50].casefold().split())
        anchors = [anchor_pattern(t) for t in req.anchors]
        keywords = [keyword_pattern(t) for t in req.keywords]
        in_done = prefix in " ".join(done_items.casefold().split())
        strong = req.terms > 0 and hits(anchors, body) == len(req.anchors) and (
            not req.keywords or hits(keywords, body) * 4 >= len(req.keywords) * 3)
        out.append(replace(req, claimed=in_done or strong))
    return tuple(out)
