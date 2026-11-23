"""Untrusted-text scrubbing — the lethal-trifecta first defense.

EVERYTHING crossing the trust boundary (PR bodies, commit messages, finding
text, review comments, file names) is scrubbed before it enters model prompts
or is echoed into output. Defense classes, from the Lane E research:

- control/invisible characters (RLM/LRM/ZWSP, bidi overrides, ANSI escapes)
- markdown/link exfiltration vectors (data: URLs, base64 img/src in any form)
- hidden HTML (details/summary collapses hiding instructions), HTML comments
- our own marker protocol (fl4write-sitter must never be spoofable)

This is deliberately allow-list-flavored: strip by category, then assert the
result contains none of the categories. Injection payloads become inert text
the model sees as data.
"""

from __future__ import annotations

import re
import unicodedata

_CONTROL_CATEGORIES = {"Cc", "Cf"}
# Keep \n and \t — they're structural, not hostile.
_WHITELIST_CODEPOINTS = {0x09, 0x0A}

_DATA_URL_RE = re.compile(r"(?<![A-Za-z0-9_-])d[\t\n]*a[\t\n]*t[\t\n]*a\s*:[^\s\"')]+", re.IGNORECASE)
_BASE64_IMG_RE = re.compile(r"!\[[^\]]*\]\([^)]*base64[^)]*\)", re.IGNORECASE)
_REMOTE_SRC_RE = re.compile(r"<\s*(img|source|script|iframe|video|audio|track|embed|input)[^>]*src\s*=", re.IGNORECASE)
_REMOTE_IMG_RE = re.compile(r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*https?://[^)]*\)", re.IGNORECASE)  # exfil beacon
# F13-A7 (reopened F11-A6/F12-A4): alt text may contain ESCAPED brackets
# or one level of nested brackets — disjoint atoms keep matching O(N) with zero ReDoS.
_ESC_ALT_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*\]\(\s*(?:https?:)?//[^)]*\)", re.IGNORECASE)
# F11-A6 (round 11, luna-max DOM-A): remote images also ride in as REFERENCE
# links ("![x][id]" + "[id]: https://evil/...") and protocol-relative URLs
# ("![x](//host/pixel)") — both are attacker-controlled loads in the posted
# comment, none of which may survive scrub
_REMOTE_IMG_REF_DEF_RE = re.compile(
    r"^ {0,3}\[(?:[^\]\\\n]|\\.)+\]:\s*(?:[a-zA-Z][a-zA-Z0-9+.\-]*:)?(?://)?\S+.*$",
    re.IGNORECASE | re.MULTILINE)
_PROTOCOL_RELATIVE_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*//[^)]*\)", re.IGNORECASE)
_IMG_REF_USAGE_RE = re.compile(r"!\[(?:[^\[\]\\]|\\.)*\]\[(?:[^\[\]\\]|\\.)*\]", re.IGNORECASE)
# F12-A4 (reopened F11-A6): angle-bracket image destinations ('![x](<https://…> "title")')
# and <img srcset="…"> (even unclosed) survive the inline-URL scrub
_ANGLE_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*<[^>]*(?:https?:)?//[^>]*>(?:\s+[^)]*)?\s*\)", re.IGNORECASE)
_SRCSET_RE = re.compile(
    r"<\s*(img|source)[^>]*\bsrcset\s*=[^>]*>?", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HIDDEN_TAG_RE = re.compile(
    r"</?\s*(details|summary|script|style|template|iframe|h[1-6]|table|thead|tbody|tr|th|td|"
    r"div|section|article|blockquote|pre|hr|svg|math|object|embed|form|"
    r"video|audio|track|source)\b[^>]*>",
    re.IGNORECASE)
# F13-A8: scrub and assert_clean must speak the same language — inline
# display/visibility declarations are neutralized HERE so posted prose that
# legitimately mentions them does not crash the render assert
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display|visibility)\s*:\s*(?:none|hidden)", re.IGNORECASE)
# Cycle-3: inline event handlers (onclick= etc.) on ALLOWED tags survive
# tag-stripping and assert_clean — neutralize the attribute name (both space-
# and slash-separated forms, and alphanumeric names like on1= to match assert_clean).
_EVENT_HANDLER_RE = re.compile(
    r"(<[^>]*?)(?:[\s/]+)on([a-zA-Z0-9]+)\s*=", re.IGNORECASE)
# Cycle-3: javascript: link destinations are never legitimate (refdef
# precedent strips them); inline [x](javascript:…) and href= forms are
# neutralized at the scheme (including tab/newline-split java\tscript:).
_JS_SCHEME_MD_RE = re.compile(
    r"(\]\(\s*<?\s*)j[\t\n]*a[\t\n]*v[\t\n]*a[\t\n]*s[\t\n]*c[\t\n]*r[\t\n]*i[\t\n]*p[\t\n]*t\s*:", re.IGNORECASE)
_JS_SCHEME_HREF_RE = re.compile(
    r"(href\s*=\s*[\"']?\s*<?\s*)j[\t\n]*a[\t\n]*v[\t\n]*a[\t\n]*s[\t\n]*c[\t\n]*r[\t\n]*i[\t\n]*p[\t\n]*t\s*:", re.IGNORECASE)
# Cycle-6: unterminated dangerous-tag opens (tag soup with no closing
# ">") survived stripping AND tripped assert_clean, so one hostile
# finding killed the whole review post (availability, fail-closed).
_PARTIAL_TAG_RE = re.compile(
    r"<(?=\s*/?\s*(script|style|template|iframe|h[1-6]|svg|math|object|embed|form|details|summary|div|section|article|blockquote|pre|hr|table|thead|tbody|tr|th|td|video|audio|track|source)(?![a-zA-Z0-9_-]))",
    re.IGNORECASE)
# Same for tag-shaped spans carrying a hidden marker: linear scan avoids O(N^2).
_PARTIAL_HIDDEN_RE = re.compile(
    r"<(?=\s*[a-zA-Z][^<>]*\bhidden\b)", re.IGNORECASE)
_MARKER_RE = re.compile(r"(?:fl4write|codesitter):v\d+:[0-9a-fA-F]+", re.IGNORECASE)


def controls(text: str) -> str:
    """Strip ONLY control/format characters (keep \n/\t) — no content
    rewriting. The canonical form used BEFORE semantic gates and as the
    identity basis, so a zero-width char can never hide a refutation from
    the contradiction scan while the posted text normalizes later (F13-A5)."""
    if not isinstance(text, str):
        return ""
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in _WHITELIST_CODEPOINTS:
            out.append(ch)
            continue
        if unicodedata.category(ch) in _CONTROL_CATEGORIES:
            continue  # drop bidi overrides, zero-widths, ANSI, etc.
        out.append(ch)
    return "".join(out)


def _neutralize_partial_hidden(s: str) -> str:
    """Linear-time neutralization of '<... hidden' spans without O(N^2) backtracking.
    Any '<' followed (before the next '>') by tag-like text containing word 'hidden'
    is replaced with '&lt;' in one right-to-left scan over '>' delimited segments."""
    if "<" not in s or "hidden" not in s.lower():
        return s
    parts = s.split(">")
    out_parts = []
    for seg in parts:
        if "<" in seg and re.search(r"\bhidden\b", seg, re.IGNORECASE):
            # Inside this '>' segment, any '<' followed by whitespace+letter before \bhidden\b
            # merges once inner '<'s are replaced; check rightmost \bhidden\b.
            matches = list(re.finditer(r"\bhidden\b", seg, re.IGNORECASE))
            if matches:
                last_h = matches[-1].start()
                head = seg[:last_h]
                tail = seg[last_h:]
                # Replace any '<' in head that starts a tag-like span (letter after optional ws)
                # or precedes another '<' that was neutralized into '&lt;'.
                if re.search(r"<\s*[a-zA-Z]", head):
                    # Walk right-to-left replacing '<' whenever the remaining suffix before last_h
                    # starts with optional whitespace + alpha (including '&lt;' won't start with alpha).
                    chars = list(head)
                    i = len(chars) - 1
                    while i >= 0:
                        if chars[i] == "<":
                            j = i + 1
                            while j < len(chars) and chars[j].isspace():
                                j += 1
                            if j < len(chars) and chars[j].isalpha():
                                chars[i] = "&lt;"
                        i -= 1
                    seg = "".join(chars) + tail
        out_parts.append(seg)
    return ">".join(out_parts)


def _scrub_once(s: str) -> str:
    """One full rule pass. Comment stripping runs FIRST: removing comments
    concatenates the halves into fresh image/data matches (verified live:
    `![a]<!--[b]` assembles `![a][b]`), so rules ordered after comments
    must see the joined text in the same pass cycle (see scrub fixpoint).
    """
    # Perf short-circuit: EVERY rule below needs at least one of '<' (comments,
    # tags, srcset/src, event handlers, partial tags), '!' (the ![..] image
    # forms) or ':' (data:/javascript: schemes, "[id]:" ref defs, display:/
    # visibility: styles, "fl4write:vN:" markers). Text with none is a no-op.
    if "<" not in s and "!" not in s and ":" not in s:
        return s
    if "<!--" in s and "-->" in s:
        while True:
            stepped = _HTML_COMMENT_RE.sub("", s)
            if stepped == s:
                break
            s = stepped
    if "<!--" in s:
        # MECE round-1 (terra F1-07): an UNCLOSED comment opener can swallow
        # the remainder of the rendered comment — remove any leftover opener
        s = s.replace("<!--", "")
    s = _DATA_URL_RE.sub("[scrubbed-data-url]", s)
    if "![" in s and ")" in s:
        if "base64" in s.lower():
            s = _BASE64_IMG_RE.sub("[scrubbed-image]", s)
        if "//" in s:
            s = _REMOTE_IMG_RE.sub("[image removed]", s)
            s = _ESC_ALT_IMG_RE.sub("[image removed]", s)
            s = _PROTOCOL_RELATIVE_IMG_RE.sub("[image removed]", s)
            s = _ANGLE_IMG_RE.sub("[image removed]", s)
    if "![" in s and "][" in s:
        s = _IMG_REF_USAGE_RE.sub("[image removed]", s)
    s = _SRCSET_RE.sub("&lt;remote-srcset ", s)
    # reference DEFINITIONS feed the reference-style images above; removing
    # the usage alone leaves the URL live for other renderers
    s = _REMOTE_IMG_REF_DEF_RE.sub("", s)
    s = _REMOTE_SRC_RE.sub("&lt;remote-src ", s)
    s = _HIDDEN_TAG_RE.sub("", s)
    s = _HIDDEN_STYLE_RE.sub("hidden-style", s)
    s = _PARTIAL_TAG_RE.sub("&lt;", s)
    s = _neutralize_partial_hidden(s)
    # Neutralize ALL event handlers on a tag in one pass (avoid 10-pass cap on 11+ handlers)
    if "<" in s and re.search(r"[\s/]on[a-zA-Z0-9]+\s*=", s, re.IGNORECASE):
        while True:
            stepped = _EVENT_HANDLER_RE.sub(r"\1 data-fl4write-on-\2-removed=", s)
            if stepped == s:
                break
            s = stepped
    s = _JS_SCHEME_MD_RE.sub(r"\1[scrubbed-scheme]", s)
    s = _JS_SCHEME_HREF_RE.sub(r"\1[scrubbed-scheme]", s)
    s = _MARKER_RE.sub("[scrubbed-marker]", s)
    return s


def scrub(text: str) -> str:
    """Category-strip untrusted text. Idempotent. Never raises."""
    if not isinstance(text, str):
        return ""
    # Review round 2 (PR45): the whole body iterates to a fixpoint because
    # comment removal assembles fresh image/data matches from the joined halves.
    s = controls(text)
    for _ in range(32):
        stepped = _scrub_once(s)
        if stepped == s:
            return s
        s = stepped
    return s


# High-entropy or prefixed runs that look like credentials (MECE round-1,
# terra F1-013): redacted at RENDER/posting time so a model-quoted literal is
# never duplicated onto a more public surface. Kept out of analyzer grounding
# (L1-B3 needs the literal before posting decisions).
_SECRET_PREFIX = ("ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_",
                  "sk-", "sk_", "AKIA", "ASIA",
                  "xoxb-", "xoxp-", "xoxa-", "xoxr-",
                  "glpat-", "AIza", "npm_", "pypi-")
_SECRET_PREFIX_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _SECRET_PREFIX) + r")[A-Za-z0-9_\-]{4,}"
)
_REDACT_RUN_RE = re.compile(r"[A-Za-z0-9_\-+=]{16,}")
# Long camelCase identifiers that look high-entropy but are code, not secrets.
# FL4WRITE_TRUSTED_MODEL_ENDPOINTS is a public operator setting
# (config.TRUSTED_MODEL_ENDPOINTS_ENV): the escalation that refuses an
# unauthorized credential destination must be able to name it.
_KNOWN_IDENTIFIERS = {"documentQuerySelector", "getElementById", "getElementByClassName",
                      "FL4WRITE_TRUSTED_MODEL_ENDPOINTS"}
# Case-insensitive credential keys (quoted values may contain special chars like !@#$%).
# Keep uppercase "Authorization: Bearer abc" untouched (pinned non-assignment Bearer test).
_ASSIGN_KEY_QUOTED_RE = re.compile(
    r"(?:(?:(?i:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key)|auth(?:orization)?)s?)[ \t]*[:=][ \t]*"
    r"(['\"])([^\r\n'\"`]{1,})(\1?)"
)
_ASSIGN_KEY_BARE_RE = re.compile(
    r"(?:(?:(?i:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key)|auth(?:orization)?)s?)[ \t]*[:=][ \t]*"
    r"([A-Za-z0-9_\-./+][A-Za-z0-9_\-./+ ]*)"
)
_URL_USERINFO_RE = re.compile(r"(://[^/\s:@]+:)[^/\s@]+@")
# Atomic segment groups + lookbehind prevent O(N^2) backtracking on long alphanumeric runs.
_SPLIT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_\-+=])(?>[A-Za-z0-9_\-+=]+)(?:[./](?>[A-Za-z0-9_\-+=]+))+"
)


def redact_credentials(text: str) -> str:
    """Replace credential-shaped strings with [redacted]. Prefix runs always;
    16+ char runs always (a real secret, not an identifier).
    Apply at posting surfaces, never on analyzer grounding paths."""
    if not isinstance(text, str) or not text:
        return text
    out = text

    def _assign_quoted_sub(m: re.Match) -> str:
        return out[m.start():m.start(2)] + "[redacted]" + m.group(3)

    out = _ASSIGN_KEY_QUOTED_RE.sub(_assign_quoted_sub, out)

    def _assign_bare_sub(m: re.Match) -> str:
        return out[m.start():m.start(1)] + "[redacted]"

    out = _ASSIGN_KEY_BARE_RE.sub(_assign_bare_sub, out)

    # Cycle-3: URL userinfo passwords (https://user:PASS@host/) carry no
    # assignment key and short passwords dodge the run rules — redact the
    # password segment, keeping the (low-sensitivity) username for context.
    out = _URL_USERINFO_RE.sub(r"\1[redacted]@", out)

    # D4 / D7-035: split tokens — pure slash >= 16 chars (AWS keys), dotted >= 24 chars (JWTs)
    def _split_sub(m: re.Match) -> str:
        tok = m.group(0)
        if "/" in tok and "." not in tok and len(tok) >= 16:
            return "[redacted]"
        if "." in tok and len(tok) >= 24:
            return "[redacted]"
        return tok

    out = _SPLIT_TOKEN_RE.sub(_split_sub, out)
    # Single-pass substitution avoids O(N^2) and avoids corrupting an earlier
    # _KNOWN_IDENTIFIERS match when a secret is a substring of it.
    out = _REDACT_RUN_RE.sub(
        lambda m: m.group(0) if m.group(0) in _KNOWN_IDENTIFIERS else "[redacted]",
        out,
    )
    out = _SECRET_PREFIX_RE.sub("[redacted]", out)
    return out


def inline(text: str, limit: int | None = None) -> str:
    """Scrub + collapse to ONE line for list/title renderings (issue bodies,
    escalation bullets, PR titles): finding text with newlines must never
    break a bullet list or mint fake entries (UltraQA round 1, ADV-04/P3 —
    scrub keeps \n structural, which is right for prose but wrong here)."""
    s = redact_credentials(scrub(text))
    s = " ".join(s.split()) if s else ""
    return s[:limit] if limit is not None else s


def assert_clean(text: str) -> None:
    """Fail loudly if scrub() output still contains a defense category."""
    for ch in text:
        cp = ord(ch)
        if cp in _WHITELIST_CODEPOINTS:
            continue
        if unicodedata.category(ch) in _CONTROL_CATEGORIES:
            raise ValueError(f"unscrubbed control char U+{cp:04X} in output")
    for pattern in (_DATA_URL_RE, _BASE64_IMG_RE, _REMOTE_IMG_RE, _ESC_ALT_IMG_RE,
                    _PROTOCOL_RELATIVE_IMG_RE, _IMG_REF_USAGE_RE,
                    _REMOTE_IMG_REF_DEF_RE, _ANGLE_IMG_RE, _SRCSET_RE,
                    _REMOTE_SRC_RE, _MARKER_RE, _JS_SCHEME_MD_RE, _JS_SCHEME_HREF_RE):
        if pattern.search(text):
            raise ValueError(f"unscrubbed pattern {pattern.pattern[:30]} in output")
    # F9-A10: HTML comments and hidden-content tags can restructure a posted
    # review even when every regex pattern above is clean (markers are
    # STRUCTURAL: bare words like 'hidden' or diff arrows must not trip)
    low = text.lower()
    if "<!--" in low or re.search(r"<\s*/?\s*(style|script|template|iframe|svg|math|object|embed)(?![a-zA-Z0-9_-])", low) \
            or re.search(r"(?:display|visibility)\s*:\s*(?:none|hidden)", low) \
            or re.search(r"<\s*[a-z][^<>]*\bhidden\b", low) \
            or re.search(r"<[^>]*[\s/]on[a-z0-9]+\s*=", low):
        raise ValueError("unscrubbed html comment/hidden structure in output")
