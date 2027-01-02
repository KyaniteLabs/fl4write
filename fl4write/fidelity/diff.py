"""Seen-slice model of a unified diff for the fidelity check.

Parses the diff exactly as the reviewer saw it. The truncation marker, when
present, ends the slice: only text before it is parsed, so an absence claim
can never rest on text the reviewer never received.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

DEFAULT_MAX_DIFF_CHARS = 120_000
# fl4write.analyzer appends this disclosure to a cut diff; text after it was never sent.
TRUNCATION_MARKER_RE = re.compile(r"^\[diff truncated — showing first \d+ of \d+ chars\][ \t]*$", re.MULTILINE)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_HEADER_RE = re.compile(r'^diff --git "a/(.*)" "b/(.*)"$')


def _ab_path(raw: str) -> str | None:
    """``b/pkg/file.py`` → ``pkg/file.py``; ``/dev/null`` → None."""
    token = raw.split("\t", 1)[0].strip()
    if token.startswith('"') and token.endswith('"') and len(token) >= 2:
        token = token[1:-1]
    if token in ("", "/dev/null"):
        return None
    return token[2:] if token[:2] in ("a/", "b/") else token


def _normalize(line: str) -> str:
    return " ".join(line.replace('"', "'").split())


def _header_path(header: str) -> str | None:
    """The new-side path of a ``diff --git`` line, for blocks without ``+++`` (binary, mode-only)."""
    quoted = _HEADER_RE.match(header)
    if quoted:
        return quoted.group(2)
    body = header[len("diff --git "):]
    _, sep, new = body.rpartition(" b/")
    return new if sep and body.startswith("a/") else None


@dataclass(frozen=True)
class DiffHunk:
    index: int  # 1-based within its file
    new_start: int
    added: tuple[str, ...]
    removed: tuple[str, ...]

    @property
    def location(self) -> str:
        return f"hunk-{self.index}"

    @property
    def added_text(self) -> str:
        return "\n".join(self.added)

    @property
    def removed_text(self) -> str:
        return "\n".join(self.removed)

    @property
    def formatting_only(self) -> bool:
        """True when every added line is a removed line with other spacing or quotes."""
        if not self.added or not self.removed:
            return False
        return sorted(map(_normalize, self.added)) == sorted(map(_normalize, self.removed))


@dataclass(frozen=True)
class DiffFile:
    path: str
    hunks: tuple[DiffHunk, ...] = ()
    binary: bool = False

    @property
    def added_text(self) -> str:
        return "\n".join(line for hunk in self.hunks for line in hunk.added)

    @property
    def removed_text(self) -> str:
        return "\n".join(line for hunk in self.hunks for line in hunk.removed)

    @property
    def formatting_only(self) -> bool:
        return bool(self.hunks) and all(hunk.formatting_only for hunk in self.hunks)


@dataclass(frozen=True)
class SeenDiff:
    files: tuple[DiffFile, ...]
    truncated: bool = False
    chars_seen: int = 0
    chars_total: int | None = None

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(file.path for file in self.files)

    @property
    def fully_seen_paths(self) -> tuple[str, ...]:
        """Seen paths minus the last one when the diff was cut: its block may be partial."""
        return self.paths[:-1] if self.truncated and self.files else self.paths

    def find(self, pattern: re.Pattern[str], *, include_removed: bool = False) -> list[str]:
        """Locations (``path@hunk-N``) whose added lines match ``pattern``, in diff order."""
        found: list[str] = []
        for file in self.files:
            for hunk in file.hunks:
                if pattern.search(hunk.added_text) or (include_removed and pattern.search(hunk.removed_text)):
                    found.append(f"{file.path}@{hunk.location}")
        return found


class _Parser:
    """One pass over the seen slice; a file is emitted at each new ``diff --git``."""

    def __init__(self) -> None:
        self.files: list[DiffFile] = []
        self.header = ""
        self.path: str | None = None
        self.deleted_from: str | None = None
        self.binary = False
        self.hunks: list[DiffHunk] = []
        self.hunk_index = 0
        self.hunk_start = 0
        self.added: list[str] = []
        self.removed: list[str] = []

    def close_hunk(self) -> None:
        if self.hunk_index:
            self.hunks.append(DiffHunk(self.hunk_index, self.hunk_start, tuple(self.added), tuple(self.removed)))
        self.added, self.removed = [], []

    def close_file(self) -> None:
        self.close_hunk()  # the open hunk belongs to the file being closed
        if self.path is None and self.deleted_from is not None:
            self.path = self.deleted_from  # a deletion: +++ is /dev/null, the name is on the --- side
        if self.path is None and self.header:
            self.path = _header_path(self.header)
        if self.path is not None:
            self.files.append(DiffFile(path=self.path, hunks=tuple(self.hunks), binary=self.binary))
        self.header, self.path, self.deleted_from = "", None, None
        self.binary = False
        self.hunks = []
        self.hunk_index = 0

    def feed(self, line: str) -> None:
        if line.startswith("diff --git "):
            self.close_file()
            self.header = line
        elif line.startswith("@@") and self.path is not None:
            self.close_hunk()
            match = _HUNK_RE.match(line)
            self.hunk_index = len(self.hunks) + 1
            self.hunk_start = int(match.group(1)) if match else 0
        elif self.hunk_index:
            if line.startswith("+"):
                self.added.append(line[1:])
            elif line.startswith("-"):
                self.removed.append(line[1:])
        elif line.startswith("+++ "):
            self.path = _ab_path(line[4:]) or self.deleted_from  # a deletion names its file on the --- side
        elif line.startswith("--- "):
            self.deleted_from = _ab_path(line[4:])
        elif line.startswith(("rename to ", "copy to ")):
            self.path = line.split(" to ", 1)[1].strip()
        elif line.startswith(("Binary files ", "GIT binary patch")):
            self.binary = True


def parse_diff(diff_text: str, max_chars: int = DEFAULT_MAX_DIFF_CHARS) -> SeenDiff:
    text = diff_text or ""
    chars_total: int | None = None
    if len(text) > max_chars:
        text, chars_total = text[:max_chars], len(text)
    truncated = chars_total is not None
    marker = TRUNCATION_MARKER_RE.search(text)
    if marker is not None:
        truncated = True
        text = text[: marker.start()]
    parser = _Parser()
    for line in text.split("\n"):
        parser.feed(line)
    parser.close_file()
    return SeenDiff(files=tuple(parser.files), truncated=truncated, chars_seen=len(text), chars_total=chars_total)
