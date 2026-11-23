"""diff_texts: split a unified diff into per-path text blocks.

Leaf module (Cycle-2 fix): analyzer and forges share this parsing without
forges importing analyzer.
"""

from __future__ import annotations

import codecs
import re


def _c_unescape(text: str) -> str:
    """Decode git's C-style escapes; literal Unicode keeps its UTF-8 bytes.

    Raises ValueError/UnicodeError on malformed input, like the callers expect.
    """
    # typeshed declares escape_decode -> tuple[str, int]; CPython returns bytes.
    decoded: bytes = codecs.escape_decode(text.encode("utf-8"))[0]  # type: ignore[assignment]
    return decoded.decode("utf-8")


def _split_lines(text: str) -> list[str]:
    """Split ONLY on ASCII CR/LF so Unicode line separators (U+2028/U+2029)
    inside diff content cannot inject fake diff/hunk headers."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")



def _diff_block_path(header: str, lines: list[str]) -> str | None:
    """Prefer unambiguous destination metadata before the diff body starts."""
    for line in lines:
        if line.startswith(("@@", "GIT binary patch", "Binary files ")):
            break
        rename = line.startswith(("rename to ", "copy to "))
        if rename:
            raw = line.split(" to ", 1)[1]
        elif line.startswith("+++ "):
            raw = line[4:].split("\t", 1)[0]
        else:
            continue
        if raw.startswith('"'):
            if not raw.endswith('"'):
                continue
            try:
                raw = _c_unescape(raw[1:-1])
            except (ValueError, UnicodeError):
                continue
        if rename and raw:
            return raw
        if raw.startswith("b/"):
            return raw[2:]
    return _git_diff_path(header)




def _git_diff_path(line: str) -> str | None:
    """New-file path from a `diff --git a/.. b/..` header, handling git's
    C-quoted paths for spaces/specials (MECE round-2, luna F2-002: quoted
    headers used to yield no path, disabling grounding and per-path secret
    anchoring for files with spaces)."""
    # F13-A11 (reopened F4-002): decode ONE complete quoted pathname token —
    # rstrip('"') trimmed real content characters (a file named foo\" lost
    # its quote and its secrets finding was demoted). Scan for the closing
    # quote honoring backslash escapes, then decode the whole token's bytes.
    # Quoted token boundaries take precedence over spaces inside filenames.
    # This matters for deletion/binary blocks without destination metadata.
    destination = None
    if line.startswith('diff --git "'):
        match = re.match(r'diff --git "(?:\\.|[^"\\])*" (.*)', line)
        if match is None:
            return None
        destination = match.group(1)
    elif ' "b/' in line:
        destination = line[line.index(' "b/') + 1:]
    if destination is not None:
        quoted = destination.startswith('"b/')
        if not quoted and not destination.startswith('b/'):
            return None
        tok = destination[3:] if quoted else destination[2:]
    else:
        # Unquoted header fallback: complete blocks prefer destination metadata.
        i = line.rfind(" b/")
        if line.startswith("diff --git a/"):
            # Same-path equal halves disambiguate literal ' b/' in both names.
            old_start = len("diff --git a/")
            for match in re.finditer(" b/", line):
                if line[old_start:match.start()] == line[match.end():]:
                    i = match.start()
                    break
        if i == -1:
            return None
        quoted = False
        tok = line[i + 3:]
    if quoted:
        out = []
        backslashes = 0
        for ch in tok:
            if ch == "\\":
                backslashes += 1
                out.append(ch)
                continue
            if ch == '"' and backslashes % 2 == 0:
                tok = "".join(out)
                break
            backslashes = 0
            out.append(ch)
        else:
            return None  # unterminated quoted token
    else:
        # Git leaves ordinary spaces unquoted. The header has already
        # selected the new-file side; whitespace here belongs to the path.
        tok = tok.rstrip("\r\n")
        if not tok:
            return None
        # F21-001: unquoted literal Unicode paths are already decoded text.
        # Return them directly; only the quoted branch decodes C escapes.
        return tok
    try:
        # C escapes encode bytes; literal Unicode must contribute its UTF-8
        # bytes without passing through a lossy Latin-1 conversion.
        return _c_unescape(tok)
    except (ValueError, UnicodeError):
        pass
    return tok


def _diff_path_texts(diff_text: str) -> dict[str, str]:
    """Split a unified diff into {path: its hunks} for per-path grounding."""
    out: dict[str, str] = {}
    header: str | None = None
    parts: list[str] = []
    for line in _split_lines(diff_text):
        if line.startswith("diff --git "):
            if header is not None and (path := _diff_block_path(header, parts)) is not None:
                block = "\n".join(parts)
                out[path] = f"{out[path]}\n{block}" if path in out else block
            header = line
            parts = []
        elif header is not None:
            parts.append(line)
    if header is not None and (path := _diff_block_path(header, parts)) is not None:
        block = "\n".join(parts)
        out[path] = f"{out[path]}\n{block}" if path in out else block
    return out
