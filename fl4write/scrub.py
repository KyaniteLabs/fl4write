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

import html
import re
import unicodedata

_CONTROL_CATEGORIES = {"Cc", "Cf"}
# Keep \n and \t — they're structural, not hostile.
_WHITELIST_CODEPOINTS = {0x09, 0x0A}
# Invisible combining / variation marks outside Cc/Cf that break pattern checks.
_INVISIBLE_CODEPOINTS = {0x034F, 0x180E, 0xFEFF}

_DATA_URL_RE = re.compile(r"(?<![A-Za-z0-9_-])d[\t\n]*a[\t\n]*t[\t\n]*a\s*:[^\s\"')]+", re.IGNORECASE)
_BASE64_IMG_RE = re.compile(r"!\[[^\]]*\]\([^)]*base64[^)]*\)", re.IGNORECASE)
_REMOTE_SRC_RE = re.compile(r"<\s*(img|source|script|iframe|video|audio|track|embed|input)\b", re.IGNORECASE)
_REMOTE_IMG_RE = re.compile(r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*https?://[^)]*\)", re.IGNORECASE)  # exfil beacon
# F13-A7 (reopened F11-A6/F12-A4): alt text may contain ESCAPED brackets
# or one level of nested brackets — disjoint atoms keep matching O(N) with zero ReDoS.
_ESC_ALT_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*\]\(\s*(?:https?:)?//[^)]*\)", re.IGNORECASE)
# Reference definitions also ride inside blockquotes ("> [id]: https://...").
_REMOTE_IMG_REF_DEF_RE = re.compile(
    r"^(?: {0,3}>\s*)* {0,3}\[(?:[^\]\\\n]|\\.)+\]:\s*(?:[a-zA-Z][a-zA-Z0-9+.\-]*:)?(?://)?\S+.*$",
    re.IGNORECASE | re.MULTILINE)
_PROTOCOL_RELATIVE_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*//[^)]*\)", re.IGNORECASE)
_IMG_REF_USAGE_RE = re.compile(r"!\[(?:[^\[\]\\]|\\.)*\]\[(?:[^\[\]\\]|\\.)*\]", re.IGNORECASE)
_ANGLE_IMG_RE = re.compile(
    r"!\[(?:[^\[\]\\]|\\.)*\]\(\s*<[^>]*(?:https?:)?//[^>]*>(?:\s+[^)]*)?\s*\)", re.IGNORECASE)
_SRCSET_TAG_RE = re.compile(r"<\s*(img|source)\b", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HIDDEN_TAG_NAMES = (
    "details|summary|script|style|template|iframe|h[1-6]|table|thead|tbody|tr|th|td|"
    "div|section|article|blockquote|pre|hr|svg|math|object|embed|form|"
    "video|audio|track|source|meta|link|base"
)
_HIDDEN_TAG_NAME_RE = re.compile(rf"^\s*/?\s*(?:{_HIDDEN_TAG_NAMES})(?![a-zA-Z0-9_-])", re.IGNORECASE)
_STRICT_HIDDEN_TAG_RE = re.compile(
    r"<\s*/?\s*(style|script|template|iframe|svg|math|object|embed|meta|link|base)(?![a-zA-Z0-9_-])",
    re.IGNORECASE,
)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:(?:display|visibility)\s*:\s*(?:none|hidden)"
    r"|opacity\s*:\s*0(?:\.0+)?(?![0-9])"
    r"|font-size\s*:\s*0(?:px|em|rem|%)?(?![0-9]))",
    re.IGNORECASE,
)
_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);")
_EVENT_ATTR_RE = re.compile(r"([\s/\"'])on([a-zA-Z0-9]+)(\s*=)", re.IGNORECASE)
_ATTR_SRC_RE = re.compile(r"(?:^|[\s/\"'])src(\s*=)", re.IGNORECASE)
_ATTR_SRCSET_RE = re.compile(r"(?:^|[\s/\"'])srcset(\s*=)", re.IGNORECASE)
_ATTR_HIDDEN_RE = re.compile(r"(?:^|[\s/\"'])hidden(?=$|[\s/>\"'=])", re.IGNORECASE)
_ATTR_STYLE_RE = re.compile(r"""(\bstyle\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_ATTR_HREF_RE = re.compile(r"""(\bhref\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_JS_SCHEME_VAL_RE = re.compile(
    r"^\s*<?\s*j[\t\n]*a[\t\n]*v[\t\n]*a[\t\n]*s[\t\n]*c[\t\n]*r[\t\n]*i[\t\n]*p[\t\n]*t\s*:",
    re.IGNORECASE,
)
_DATA_SCHEME_VAL_RE = re.compile(r"^\s*<?\s*d[\t\n]*a[\t\n]*t[\t\n]*a\s*:", re.IGNORECASE)
_JS_SCHEME_MD_RE = re.compile(
    r"(\]\(\s*<?\s*)j[\t\n]*a[\t\n]*v[\t\n]*a[\t\n]*s[\t\n]*c[\t\n]*r[\t\n]*i[\t\n]*p[\t\n]*t\s*:", re.IGNORECASE)
_JS_SCHEME_HREF_RE = re.compile(
    r"(href\s*=\s*[\"']?\s*<?\s*)j[\t\n]*a[\t\n]*v[\t\n]*a[\t\n]*s[\t\n]*c[\t\n]*r[\t\n]*i[\t\n]*p[\t\n]*t\s*:", re.IGNORECASE)
_PARTIAL_TAG_RE = re.compile(
    rf"<(?=\s*/?\s*(?:{_HIDDEN_TAG_NAMES})(?![a-zA-Z0-9_-]))",
    re.IGNORECASE)
_MARKER_RE = re.compile(r"(?:fl4write|codesitter):v\d+:[0-9a-fA-F]+", re.IGNORECASE)
_MARKER_ENTITY_RE = re.compile(
    r"(?:fl4write|codesitter)(?:&[^;]+;)*:(?:&[^;]+;)*v\d+(?:&[^;]+;)*:[0-9a-fA-F]+",
    re.IGNORECASE,
)


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    if cp in _WHITELIST_CODEPOINTS:
        return False
    if cp in _INVISIBLE_CODEPOINTS or 0x200B <= cp <= 0x200F or 0x2060 <= cp <= 0x206F:
        return True
    if 0xE0100 <= cp <= 0xE01EF:
        return True
    return unicodedata.category(ch) in _CONTROL_CATEGORIES


def _decode_non_tag_entities(text: str) -> str:
    """Decode HTML entities except structural angle brackets (&lt;/&gt;)."""
    if "&" not in text:
        return text
    # Preserve escaped angle brackets emitted by scrub itself.
    sentinel_lt = "\uE000"
    sentinel_gt = "\uE001"
    tmp = re.sub(r"&(?:lt|#60|#x3c);", sentinel_lt, text, flags=re.IGNORECASE)
    tmp = re.sub(r"&(?:gt|#62|#x3e);", sentinel_gt, tmp, flags=re.IGNORECASE)
    dec = html.unescape(tmp)
    return dec.replace(sentinel_lt, "&lt;").replace(sentinel_gt, "&gt;")


def controls(text: str) -> str:
    """Strip control/format/invisible characters (keep \\n/\\t) — no content
    rewriting. Canonical form used BEFORE semantic gates and identity."""
    if not isinstance(text, str):
        return ""
    return "".join(ch for ch in text if not _is_invisible(ch))


def _find_tag_end(s: str, start: int) -> int:
    """Return index of closing '>' respecting quoted attributes, or -1 (O(N))."""
    n = len(s)
    quote = ""
    i = start + 1
    while i < n:
        ch = s[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ">":
            return i
        elif ch == "<":
            return -1  # unclosed opener before next '<'
        i += 1
    return -1


def _scan_tags(s: str, transform) -> str:
    """Linear-time tag scanner: invokes transform(inner, closed) for each '<...'."""
    if "<" not in s:
        return s
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        lt = s.find("<", i)
        if lt < 0:
            out.append(s[i:])
            break
        out.append(s[i:lt])
        end = _find_tag_end(s, lt)
        if end < 0:
            next_lt = s.find("<", lt + 1)
            stop = n if next_lt < 0 else next_lt
            out.append(transform(s[lt + 1:stop], False))
            i = stop
        else:
            out.append(transform(s[lt + 1:end], True))
            i = end + 1
    return "".join(out)


def _rewrite_one_tag(inner: str, closed: bool) -> str:
    raw = f"<{inner}>" if closed else f"<{inner}"
    if _HIDDEN_TAG_NAME_RE.match(inner):
        return "" if closed else f"&lt;{inner}"
    # Leading whitespace/tag name check for unclosed tags and attribute scrubbing.
    lead = inner.lstrip()
    if not lead or not (lead[0].isalpha() or lead[0] == "/"):
        return raw
    tag_match = re.match(r"/?([a-zA-Z][a-zA-Z0-9_-]*)", lead)
    if not tag_match:
        return raw
    tag_name = tag_match.group(1).lower()
    if tag_name in ("img", "source", "script", "iframe", "video", "audio", "track", "embed", "input"):
        if _ATTR_SRCSET_RE.search(inner) and tag_name in ("img", "source"):
            return "&lt;remote-srcset "
        if _ATTR_SRC_RE.search(inner):
            return "&lt;remote-src "
    if _ATTR_HIDDEN_RE.search(inner):
        cleaned = re.sub(r"(^|[\s/\"'])hidden(?=$|[\s/>\"'=])", r"\1data-fl4write-hidden-removed", inner, flags=re.IGNORECASE)
        return f"&lt;{cleaned}>" if closed else f"&lt;{cleaned}"
    rewritten = _EVENT_ATTR_RE.sub(r"\1data-fl4write-on-\2-removed\3", inner)
    rewritten = _ATTR_STYLE_RE.sub(_scrub_style_attr, rewritten)
    rewritten = _ATTR_HREF_RE.sub(_scrub_href_attr, rewritten)
    return f"<{rewritten}>" if closed else f"<{rewritten}"


def _scrub_style_attr(m: re.Match) -> str:
    prefix = m.group(1)
    quote = '"' if m.group(2) is not None else ("'" if m.group(3) is not None else "")
    val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
    dec = _decode_non_tag_entities(val)
    if _HIDDEN_STYLE_RE.search(dec):
        cleaned = _HIDDEN_STYLE_RE.sub("hidden-style", dec)
        return f"{prefix}{quote}{cleaned}{quote}"
    return m.group(0)


def _scrub_href_attr(m: re.Match) -> str:
    prefix = m.group(1)
    quote = '"' if m.group(2) is not None else ("'" if m.group(3) is not None else "")
    val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
    dec = _decode_non_tag_entities(val)
    if _JS_SCHEME_VAL_RE.search(dec):
        cleaned = _JS_SCHEME_VAL_RE.sub("[scrubbed-scheme]", dec)
        return f"{prefix}{quote}{cleaned}{quote}"
    if _DATA_SCHEME_VAL_RE.search(dec):
        return f"{prefix}{quote}[scrubbed-data-url]{quote}"
    return m.group(0)


def _match_balanced(s: str, start: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching close_ch from open_ch at start, honoring escapes."""
    depth = 0
    i = start
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _dest_is_unsafe_image(dest: str) -> str | None:
    dec = _decode_non_tag_entities(dest).strip()
    low = dec.lower()
    if "base64" in low:
        return "[scrubbed-image]"
    if "://" in low:
        scheme = low.lstrip("<").split("://", 1)[0].strip()
        if scheme in ("http", "https"):
            return "[image removed]"
    if low.lstrip("<").startswith("//"):
        return "[image removed]"
    if _DATA_SCHEME_VAL_RE.search(dec):
        return "[scrubbed-image]"
    return None


def _scrub_md_links_and_images(s: str) -> str:
    """Linear balanced-bracket scrubber for Markdown images & javascript: links."""
    if "[" not in s:
        return s
    last_rb = s.rfind("]")
    last_rp = s.rfind(")")
    if last_rb < 0:
        return s
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        if i <= last_rb and s[i] == "!" and i + 1 < n and s[i + 1] == "[":
            alt_end = _match_balanced(s, i + 1, "[", "]")
            if alt_end >= 0 and alt_end + 1 < n:
                nxt = s[alt_end + 1]
                if nxt == "(" and alt_end + 1 <= last_rp:
                    dest_end = _match_balanced(s, alt_end + 1, "(", ")")
                    if dest_end >= 0:
                        repl = _dest_is_unsafe_image(s[alt_end + 2:dest_end])
                        if repl is not None:
                            out.append(repl)
                            i = dest_end + 1
                            continue
                elif nxt == "[" and alt_end + 1 <= last_rb:
                    ref_end = _match_balanced(s, alt_end + 1, "[", "]")
                    if ref_end >= 0:
                        out.append("[image removed]")
                        i = ref_end + 1
                        continue
        if i <= last_rb and s[i] == "]" and i + 1 < n and s[i + 1] == "(" and i + 1 <= last_rp:
            dest_end = _match_balanced(s, i + 1, "(", ")")
            if dest_end >= 0:
                inner = s[i + 2:dest_end]
                dec = _decode_non_tag_entities(inner)
                if _JS_SCHEME_VAL_RE.search(dec):
                    cleaned = _JS_SCHEME_VAL_RE.sub("[scrubbed-scheme]", dec)
                    out.append(f"]({cleaned})")
                    i = dest_end + 1
                    continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _scrub_once(s: str) -> str:
    """One full rule pass. Comment stripping runs FIRST because removing
    comments can concatenate halves into fresh image/data matches."""
    if "<" not in s and "!" not in s and ":" not in s and "&" not in s:
        return s
    if "<!--" in s and "-->" in s:
        while True:
            stepped = _HTML_COMMENT_RE.sub("", s)
            if stepped == s:
                break
            s = stepped
    if "<!--" in s:
        s = s.replace("<!--", "")
    s = _DATA_URL_RE.sub("[scrubbed-data-url]", s)
    s = _scrub_md_links_and_images(s)
    s = _REMOTE_IMG_REF_DEF_RE.sub("", s)
    s = _scan_tags(s, _rewrite_one_tag)
    s = _HIDDEN_STYLE_RE.sub("hidden-style", s)
    if "&" in s:
        s = _ENTITY_RE.sub(lambda m: m.group(0), s)  # keep structure intact unless unsafe
        # Catch entity-encoded standalone hidden styles / markers / data urls.
        def _scrub_entity_style(text: str) -> str:
            dec = _decode_non_tag_entities(text)
            if dec == text:
                return text
            if (_HIDDEN_STYLE_RE.search(dec) and not _HIDDEN_STYLE_RE.search(text)):
                return _HIDDEN_STYLE_RE.sub("hidden-style", dec)
            if _DATA_URL_RE.search(dec) and not _DATA_URL_RE.search(text):
                return _DATA_URL_RE.sub("[scrubbed-data-url]", dec)
            if _MARKER_RE.search(dec) and not _MARKER_RE.search(text):
                return _MARKER_RE.sub("[scrubbed-marker]", dec)
            return text
        s = _scrub_entity_style(s)
    s = _JS_SCHEME_MD_RE.sub(r"\1[scrubbed-scheme]", s)
    s = _JS_SCHEME_HREF_RE.sub(r"\1[scrubbed-scheme]", s)
    s = _MARKER_RE.sub("[scrubbed-marker]", s)
    s = _MARKER_ENTITY_RE.sub("[scrubbed-marker]", s)
    return s


def scrub(text: str) -> str:
    """Category-strip untrusted text. Idempotent. Never raises."""
    if not isinstance(text, str):
        return ""
    s = controls(text)
    for _ in range(64):
        stepped = _scrub_once(s)
        if stepped == s:
            return s
        s = stepped
    return s


_SECRET_PREFIX = ("ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_",
                  "sk-", "sk_", "AKIA", "ASIA",
                  "xoxb-", "xoxp-", "xoxa-", "xoxr-",
                  "glpat-", "AIza", "npm_", "pypi-")
_SECRET_PREFIX_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in _SECRET_PREFIX) + r")[A-Za-z0-9_\-]{4,}"
)
_REDACT_RUN_RE = re.compile(r"[A-Za-z0-9_\-+=]{16,}")
_KNOWN_IDENTIFIERS = {"documentQuerySelector", "getElementById", "getElementByClassName",
                      "FL4WRITE_TRUSTED_MODEL_ENDPOINTS"}
_PROSE_STOPWORDS = frozenset({
    "allows", "causes", "bypass", "bypasses", "missing", "check", "is", "are",
    "the", "and", "for", "with", "from", "into", "without", "when", "on", "in",
    "to", "of", "over", "via", "leads", "fails", "returns", "never", "always",
    "should", "must", "could", "would", "might", "can", "not", "user", "data",
    "flow", "validation", "failure", "error", "request", "response",
})
_CODE_EXTS = frozenset({
    ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs",
    ".md", ".yaml", ".yml", ".json", ".toml", ".sh", ".bash", ".sql", ".html",
    ".css", ".scss", ".txt", ".xml", ".c", ".h", ".cc", ".cpp", ".hpp", ".java",
    ".kt", ".rb", ".php", ".swift", ".tf", ".tfvars", ".lock", ".ini", ".cfg", ".csv",
})
_KEY_HEAD = (
    r"(?:(?:(?i:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key)|auth(?:orization)?)s?)"
)
_ASSIGN_KEY_QUOTED_RE = re.compile(
    _KEY_HEAD + r"[ \t]*([:=])[ \t]*"
    r"""(?:"([^\r\n"]{1,})("?)|'([^\r\n']{1,})('?)|`([^\r\n`]{1,})(`?))"""
)
_ASSIGN_KEY_BARE_RE = re.compile(
    _KEY_HEAD + r"[ \t]*([:=])[ \t]*"
    r"([A-Za-z0-9_\-./+%!$@][A-Za-z0-9_\-./+%!$@ ]*)"
)
_URL_USERINFO_RE = re.compile(r"(://[^/\s:@]*:)[^/\s@]+@")
# Atomic segment groups + lookbehind prevent O(N^2) backtracking on long alphanumeric runs.
_SPLIT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_\-+=])(?>[A-Za-z0-9_\-+=]+)(?:[./](?>[A-Za-z0-9_\-+=]+))+"
)
_SNAKE_IDENT_RE = re.compile(r"^[A-Za-z]+(?:_[A-Za-z]+)+$")
_CAMEL_WORD_TRANS_RE = re.compile(r"[a-z]{2,}[A-Z][a-z]{2,}")


def _starts_with_secret_prefix(tok: str) -> bool:
    return any(tok.startswith(p) for p in _SECRET_PREFIX)


def _looks_like_repo_path(tok: str) -> bool:
    """True for ordinary source/doc/config paths (never AWS/base64 secrets)."""
    if "/" not in tok or "=" in tok or "+" in tok or _starts_with_secret_prefix(tok):
        return False
    if tok.startswith("//") or tok.endswith("/"):
        return False
    parts = tok.split("/")
    if any(not p or not re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts):
        return False
    leaf = parts[-1].lower()
    dot = leaf.rfind(".")
    if dot <= 0:
        return False
    return leaf[dot:] in _CODE_EXTS


def _looks_like_code_identifier(tok: str) -> bool:
    """Preserve natural code identifiers while still redacting random/prefixed/hex runs."""
    if tok in _KNOWN_IDENTIFIERS:
        return True
    if _starts_with_secret_prefix(tok):
        return False
    # Reject digits, +, =, hyphens, and degenerate repetition (e.g. "aaaa...").
    if any(ch.isdigit() or ch in "+=-" for ch in tok):
        return False
    if len(set(tok.lower())) <= 2:
        return False
    if _SNAKE_IDENT_RE.fullmatch(tok):
        return True
    if "_" not in tok and _CAMEL_WORD_TRANS_RE.search(tok):
        return True
    return False


def _is_prose_after_colon(sep: str, val: str) -> bool:
    if sep != ":":
        return False
    words = [w.strip(".,;:()").lower() for w in val.split() if w.strip(".,;:()")]
    return len(words) >= 3 and any(w in _PROSE_STOPWORDS for w in words)


def redact_credentials(text: str) -> str:
    """Replace credential-shaped strings with [redacted] while preserving
    ordinary repo paths, code identifiers, and English prose after colons."""
    if not isinstance(text, str) or not text:
        return text
    out = text

    def _assign_quoted_sub(m: re.Match) -> str:
        if m.group(2) is not None:
            return out[m.start():m.start(2)] + "[redacted]" + m.group(3)
        if m.group(4) is not None:
            return out[m.start():m.start(4)] + "[redacted]" + m.group(5)
        return out[m.start():m.start(6)] + "[redacted]" + m.group(7)

    out = _ASSIGN_KEY_QUOTED_RE.sub(_assign_quoted_sub, out)

    def _assign_bare_sub(m: re.Match) -> str:
        return out[m.start():m.start(2)] + "[redacted]"

    out = _ASSIGN_KEY_BARE_RE.sub(_assign_bare_sub, out)
    out = _URL_USERINFO_RE.sub(r"\1[redacted]@", out)

    def _split_sub(m: re.Match) -> str:
        tok = m.group(0)
        if _looks_like_repo_path(tok):
            return tok
        if "/" in tok and "." not in tok and len(tok) >= 16:
            return "[redacted]"
        if "." in tok and len(tok) >= 24:
            return "[redacted]"
        return tok

    out = _SPLIT_TOKEN_RE.sub(_split_sub, out)
    out = _REDACT_RUN_RE.sub(
        lambda m: m.group(0) if _looks_like_code_identifier(m.group(0)) else "[redacted]",
        out,
    )
    out = _SECRET_PREFIX_RE.sub("[redacted]", out)
    return out


def inline(text: str, limit: int | None = None) -> str:
    """Scrub + collapse to ONE line for list/title renderings."""
    s = redact_credentials(scrub(text))
    s = " ".join(s.split()) if s else ""
    return s[:limit] if limit is not None else s


def _tag_is_unsafe(inner: str, closed: bool) -> bool:
    if _HIDDEN_TAG_NAME_RE.match(inner) and closed:
        return True
    if _STRICT_HIDDEN_TAG_RE.match(f"<{inner}"):
        return True
    lead = inner.lstrip()
    tag_match = re.match(r"/?([a-zA-Z][a-zA-Z0-9_-]*)", lead)
    if not tag_match:
        return False
    tag_name = tag_match.group(1).lower()
    if tag_name in ("img", "source", "script", "iframe", "video", "audio", "track", "embed", "input"):
        if _ATTR_SRC_RE.search(inner) or (tag_name in ("img", "source") and _ATTR_SRCSET_RE.search(inner)):
            return True
    if _ATTR_HIDDEN_RE.search(inner):
        return True
    if _EVENT_ATTR_RE.search(inner):
        return True
    for sm in _ATTR_STYLE_RE.finditer(inner):
        val = sm.group(2) if sm.group(2) is not None else (sm.group(3) if sm.group(3) is not None else sm.group(4))
        if _HIDDEN_STYLE_RE.search(_decode_non_tag_entities(val)):
            return True
    for hm in _ATTR_HREF_RE.finditer(inner):
        val = hm.group(2) if hm.group(2) is not None else (hm.group(3) if hm.group(3) is not None else hm.group(4))
        dec = _decode_non_tag_entities(val)
        if _JS_SCHEME_VAL_RE.search(dec) or _DATA_SCHEME_VAL_RE.search(dec):
            return True
    return False


def _md_links_and_images_unsafe(text: str) -> bool:
    last_rb = text.rfind("]")
    last_rp = text.rfind(")")
    if last_rb < 0:
        return False
    i = 0
    n = len(text)
    while i <= last_rb:
        if text[i] == "!" and i + 1 < n and text[i + 1] == "[":
            alt_end = _match_balanced(text, i + 1, "[", "]")
            if alt_end >= 0 and alt_end + 1 < n:
                if text[alt_end + 1] == "(" and alt_end + 1 <= last_rp:
                    dest_end = _match_balanced(text, alt_end + 1, "(", ")")
                    if dest_end >= 0 and _dest_is_unsafe_image(text[alt_end + 2:dest_end]) is not None:
                        return True
                elif text[alt_end + 1] == "[" and alt_end + 1 <= last_rb:
                    if _match_balanced(text, alt_end + 1, "[", "]") >= 0:
                        return True
        if text[i] == "]" and i + 1 < n and text[i + 1] == "(" and i + 1 <= last_rp:
            dest_end = _match_balanced(text, i + 1, "(", ")")
            if dest_end >= 0 and _JS_SCHEME_VAL_RE.search(_decode_non_tag_entities(text[i + 2:dest_end])):
                return True
        i += 1
    return False


def assert_clean(text: str) -> None:
    """Fail loudly if scrub() output still contains a defense category."""
    for ch in text:
        if _is_invisible(ch):
            raise ValueError(f"unscrubbed control char U+{ord(ch):04X} in output")
    for pattern in (_DATA_URL_RE, _BASE64_IMG_RE, _REMOTE_IMG_RE, _ESC_ALT_IMG_RE,
                    _PROTOCOL_RELATIVE_IMG_RE, _IMG_REF_USAGE_RE,
                    _REMOTE_IMG_REF_DEF_RE, _ANGLE_IMG_RE, _MARKER_RE, _MARKER_ENTITY_RE,
                    _JS_SCHEME_MD_RE, _JS_SCHEME_HREF_RE):
        if pattern.search(text):
            raise ValueError(f"unscrubbed pattern {pattern.pattern[:30]} in output")
    if _md_links_and_images_unsafe(text):
        raise ValueError("unscrubbed markdown image/scheme in output")
    dec = _decode_non_tag_entities(text)
    if "<!--" in dec.lower() or _HIDDEN_STYLE_RE.search(dec) or _DATA_URL_RE.search(dec) or _MARKER_RE.search(dec):
        raise ValueError("unscrubbed html comment/hidden structure in output")
    if "<" in text:
        found_bad = False

        def _check(inner: str, closed: bool) -> str:
            nonlocal found_bad
            if _tag_is_unsafe(inner, closed):
                found_bad = True
            return ""

        _scan_tags(text, _check)
        if found_bad:
            raise ValueError("unscrubbed html comment/hidden structure in output")
