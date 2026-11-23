"""Hostile-input JSON envelope parser for model output (split from analyzer.py).

The model's reply is attacker-influenced DATA: every refusal below is a
fail-closed law (callers degrade on ValueError — parse_fail / fix aborted —
instead of consuming attacker-chosen content or certifying a clean review).
``fl4write.analyzer`` re-exports ``extract_json`` so existing imports keep
working.
"""

from __future__ import annotations

import json
import re

from . import scrub

_MAX_DECODE_ATTEMPTS = 2000

_Owner = tuple[int, int, dict]


def extract_json(content: str, envelope_key: str | None = None) -> dict:
    """Parse the model's JSON object out of a response that may carry a
    reasoning preamble (MiniMax-M3 emits <think>...</think> whose text can
    contain braces — the naive first-{ slice then spans garbage + JSON and
    dies; live-caught on the CEO's standing route, 2026-09-02). Strip think
    blocks first, then brace-slice; raise ValueError when unparseable."""
    try:
        return _extract_json(content, envelope_key=envelope_key)
    except RecursionError as exc:
        # Cycle-2: deeply-nested braces exhaust the stdlib decoder's C
        # stack instead of failing cleanly. Callers refuse on ValueError
        # only, so a hostile/degenerate response must arrive as one.
        raise ValueError(f"JSON nesting too deep to parse safely: {exc}") from exc


# MECE round-6 (terra F6-001): Python JSON keeps the LAST duplicate key
# silently — one object with two envelope keys
# ({"fixed_content":"SAFE","fixed_content":"injected"}) decoded to the
# attacker-chosen value and BYPASSED the distinct-envelope refusal.
# Duplicate keys anywhere in a decoded object are ambiguous: refuse
# (callers degrade) instead of consuming last-wins content.
def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _strict_decoder() -> json.JSONDecoder:
    return json.JSONDecoder(object_pairs_hook=_reject_dup_keys)


class _DecodeBudget:
    """Bounded raw_decode attempts: a brace-flooded response must refuse
    instead of burning quadratic decode time."""

    def __init__(self) -> None:
        self.used = 0

    def spend(self) -> None:
        self.used += 1
        if self.used > _MAX_DECODE_ATTEMPTS:
            raise ValueError("too many candidate braces in model response — refusing")


def _extract_json(content: str, envelope_key: str | None = None) -> dict:
    """Parse the model's JSON object out of a response that may carry a
    reasoning preamble (MiniMax-M3 emits <think>...</think> whose text can
    contain braces — the naive first-{ slice then spans garbage + JSON and
    dies; live-caught on the CEO's standing route, 2026-09-02). Strip think
    blocks first, then brace-slice; raise ValueError when unparseable."""
    strict_decoder = _strict_decoder()
    cleaned, closed_think = _strip_think(content)
    if envelope_key:
        # the envelope probe runs whenever a key is requested (as before the
        # split), even when no reasoning block closed
        if not _has_final_envelope(cleaned, envelope_key) and closed_think:
            # the only envelope occurrence lives inside a CLOSED reasoning block
            # (F12-A1: the check is whitespace-tolerant - a pretty-printed final
            # envelope after  response used to be refused)
            raise ValueError(
                "response carries a reasoning block and no final envelope - refusing")
        parsed = _extract_envelope(cleaned, content, envelope_key, strict_decoder)
        if parsed is not None:
            return parsed
    parsed = _brace_slice(cleaned, envelope_key)
    if parsed is not None:
        return parsed
    raise ValueError(f"no parseable JSON object (head: {scrub.redact_credentials(cleaned[:60])!r})")


def _strip_think(content: str) -> tuple[str, bool]:
    """(content with CLOSED think blocks removed, whether a close tag exists).

    F11-A2 (round 11, luna-max DOM-A, reopened F9-A02): reasoning content
    is never FINAL content. For CLOSED <think>...</think> blocks the
    boundaries are known: an envelope that lives only inside the reasoning
    draft (with trailing prose or tag attributes after it) must not certify
    a clean review. UNCLOSED think blocks keep the legacy lenient parse
    (UltraQA round-2 law: the envelope at the tail of an unterminated
    preamble is still parsed) — refusing them would break live M3 output.
    """
    closed_think = re.search(r"</think\s*>", content, re.IGNORECASE) is not None
    # F13-A4: '</think >' (whitespace before '>') is a legal close — the old
    # exact-spelling regex let reasoning-only JSON through as final output
    cleaned = re.sub(r"<think[^>]*>.*?</think\s*>", "", content,
                     flags=re.DOTALL | re.IGNORECASE).strip()
    if not cleaned and ("<think" in content.lower() or closed_think):
        # F9-A02: a response that is ONLY a reasoning block must never be
        # certified as an empty/clean final review
        raise ValueError("response contains only a <think> reasoning block — refusing")
    return cleaned, closed_think


def _has_final_envelope(cleaned: str, envelope_key: str) -> bool:
    """True when the think-stripped text still carries the envelope key —
    literally (whitespace-tolerant) or as a JSON-escaped key."""
    if re.search(re.escape(f'"{envelope_key}"') + r"\s*:", cleaned):
        return True
    try:
        whole, _ = _strict_decoder().raw_decode(cleaned.strip())
    except ValueError:
        return False
    return isinstance(whole, dict) and envelope_key in whole  # F14-A07: escaped-key envelope


def _extract_envelope(cleaned: str, content: str, envelope_key: str,
                      strict_decoder: json.JSONDecoder) -> dict | None:
    """Envelope-aware decode; None means "fall through to the brace slice".

    UltraQA round 2 (P5 + Sol audit): MULTIPLE envelopes are ambiguous and
    last-wins was exploitable (a prompt-injected trailing
    {"fixed_content": "…"} overrides the real patch). Rule: decode every
    envelope occurrence; identical duplicates parse, DISTINCT values
    refuse (possible injected duplicate). Callers degrade (parse_fail /
    fix aborted) instead of consuming attacker-chosen content.
    """
    # F8-A01: scan the CLEANED text (think blocks removed) — a model that
    # drafted JSON inside <think> plus the real envelope used to trigger
    # the ambiguous-duplicate refusal and lose the whole review
    scan_text = cleaned if cleaned else content
    whole = _decode_top_level(scan_text, envelope_key, strict_decoder)
    if whole is not None:
        return whole
    _refuse_malformed_top_level(scan_text)
    found = _scan_key_owners(scan_text, envelope_key, strict_decoder)
    if found:
        return _pick_outermost(found, envelope_key)
    return _decode_last_marker(cleaned, envelope_key, strict_decoder)


def _decode_top_level(scan_text: str, envelope_key: str,
                      strict_decoder: json.JSONDecoder) -> dict | None:
    """The top-level object when it decodes and owns the key, else None.

    F13-A2/A3 (reopened F6-001/F9-A03): key discovery is JSON-aware —
    a Unicode-ESCAPED key ('{"\\u0066indings": …}') must be found, and
    a SECOND complete envelope anywhere in the document (escaped or
    literal, after prose or not) is the ambiguity the UltraQA law
    refuses. When the top-level object is the only one, it wins.
    """
    stripped = scan_text.strip()
    try:
        whole, used = strict_decoder.raw_decode(stripped)
    except ValueError:
        return None
    if not (isinstance(whole, dict) and envelope_key in whole):
        return None
    _refuse_second_envelope(stripped[used:], whole, envelope_key, strict_decoder)
    return whole


def _refuse_second_envelope(tail: str, whole: dict, envelope_key: str,
                            strict_decoder: json.JSONDecoder) -> None:
    """Refuse when a SECOND distinct envelope exists past the top-level
    object (escaped-key or literal, after prose or not) — discovery walks
    every '{' in the remainder and raw-decodes a complete object."""
    budget = _DecodeBudget()
    for brace in re.finditer(r"\{", tail):
        budget.spend()
        try:
            obj2, _ = strict_decoder.raw_decode(tail[brace.start():])
        except ValueError:
            continue
        if isinstance(obj2, dict) and envelope_key in obj2 \
                and json.dumps(obj2, sort_keys=True) \
                != json.dumps(whole, sort_keys=True):
            raise ValueError(
                f"ambiguous envelope: 2 distinct occurrences of "
                f"'\"{envelope_key}\"': in one response — refusing "
                "(possible injected duplicate)")


def _refuse_malformed_top_level(scan_text: str) -> None:
    """F13-A3: when the response OPENS with an object/array that does not
    decode as a complete top-level value, an independently decodable inner
    object is a DRAFT — garbage prefixes and array wrappers never certify
    clean.

    Cycle-3: lstrip() leaves BOMs and quote markers ("> …"), so a
    "\\ufeff{malformed… {"findings":[]}" response dodged this refuse
    path and fell through to key-scan certification of the inner
    draft. Judge the first REAL character instead.
    """
    head = re.sub(r"^(?:>\s*)+", "", scan_text.lstrip().lstrip("﻿"))
    if head[:1] in ("{", "["):
        raise ValueError(
            "top-level JSON malformed — refusing nested envelope")


def _scan_key_owners(scan_text: str, envelope_key: str,
                     strict_decoder: json.JSONDecoder) -> list[_Owner]:
    """The outermost decodable owner of every envelope-key occurrence.

    MECE round-2 (luna F2-001): discovery must tolerate whitespace
    between the key and its quotes/colon — a literal '{"key"' scan
    skipped '{ "key" : ... }' envelopes, letting a trailing compact
    (injected) envelope win. Scan for the key token, decode from the
    nearest '{' before it.
    """
    key_pat = re.compile(re.escape(f'"{envelope_key}"') + r"\s*:")
    # F9-A03: a key may follow NESTED objects — the nearest '{' before it
    # can decode only a prefix object that does not own the key. Decode
    # from EVERY brace and select the OUTERMOST object whose span actually
    # contains the key position.
    brace_positions = [bm.start() for bm in re.finditer(r"\{", scan_text)]
    budget = _DecodeBudget()
    found: list[_Owner] = []
    for m in key_pat.finditer(scan_text):
        owning, last_brace = _owners_of_key(
            scan_text, m.start(), brace_positions, envelope_key, strict_decoder, budget)
        if last_brace is not None and not owning \
                and scan_text[last_brace:m.start()].count("}") == 0:
            # F11-A3 (reopened F9-A03): the envelope key sits inside a
            # '{' that NEVER closed into a valid owner — a malformed
            # outer envelope must refuse, not fall through to a nested
            # draft ("{... [ } blah {"findings": []}" certified clean)
            raise ValueError(
                "envelope key inside a malformed owning object — refusing")
        if owning:
            found.append(min(owning, key=lambda t: t[0]))  # outermost
    return found


def _owners_of_key(scan_text: str, key_pos: int, brace_positions: list[int],
                   envelope_key: str, strict_decoder: json.JSONDecoder,
                   budget: _DecodeBudget) -> tuple[list[_Owner], int | None]:
    """(objects decoded from a '{' before ``key_pos`` whose span contains
    it and that carry the key, the last '{' before the key)."""
    owning: list[_Owner] = []
    last_brace: int | None = None
    for brace in brace_positions:
        if brace > key_pos:
            break
        last_brace = brace
        budget.spend()
        try:
            parsed, end = strict_decoder.raw_decode(scan_text[brace:])
        except ValueError:
            continue
        if (isinstance(parsed, dict) and envelope_key in parsed
                and brace < key_pos < brace + end):
            owning.append((brace, brace + end, parsed))
    return owning, last_brace


def _pick_outermost(found: list[_Owner], envelope_key: str) -> dict:
    """F9-A03: a nested draft envelope is DOMINATED by the top-level
    object that contains it — keep only outer-most decodes; two
    DISTINCT top-level envelopes remain ambiguous (refuse)."""
    outermost: list[_Owner] = []
    for start, end, parsed in sorted(found, key=lambda t: t[0]):
        if any(o_start < start < o_end for o_start, o_end, _ in outermost):
            continue  # nested inside an outer candidate
        outermost.append((start, end, parsed))
    unique = {json.dumps(p, sort_keys=True) for _, _, p in outermost}
    if len(unique) > 1:
        raise ValueError(
            f"ambiguous envelope: {len(unique)} distinct occurrences of "
            f"'\"{envelope_key}\"': ' in one response — refusing "
            "(possible injected duplicate)")
    return outermost[0][2]


def _decode_last_marker(cleaned: str, envelope_key: str,
                        strict_decoder: json.JSONDecoder) -> dict | None:
    """envelope-aware: raw_decode from the LAST '{"key"' occurrence parses
    exactly one JSON value and IGNORES trailing prose/braces — the
    brace-slice kept dying on trailing junk (fenced-json case)."""
    marker = '{"' + envelope_key + '"'
    idx = cleaned.rfind(marker)
    if idx == -1:
        return None
    try:
        parsed, _ = strict_decoder.raw_decode(cleaned[idx:])
    except ValueError:
        return None
    if isinstance(parsed, dict) and envelope_key in parsed:
        return parsed
    return None


def _brace_slice(cleaned: str, envelope_key: str | None) -> dict | None:
    """Legacy first-'{' .. last-'}' slice; None when it does not parse into
    an object carrying the envelope key (when one is required)."""
    try:
        start, end = cleaned.index("{"), cleaned.rindex("}") + 1
        parsed = json.loads(cleaned[start:end], object_pairs_hook=_reject_dup_keys)
    except ValueError:
        return None
    if isinstance(parsed, dict) and (envelope_key is None or envelope_key in parsed):
        return parsed
    return None
