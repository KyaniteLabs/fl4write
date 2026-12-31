"""Shared fail-closed JUnit XML parser for all verification lanes.

Rejects symlinks, oversize files, XML declarations (including UTF-16/UTF-32
BOM smuggling), mixed namespaces, duplicate/empty test IDs, contradictory
aggregates, disabled/ignored counts, and status="failed" attributes.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_JUNIT_BYTES = 16 * 1024 * 1024
_DECL_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class JUnitParseError(RuntimeError):
    """Raised when JUnit evidence is missing, unsafe, malformed, or contradictory."""


def _number(value: str | None, name: str) -> int:
    if not isinstance(value, str) or len(value) > 12 or not re.fullmatch(r"[0-9]+", value):
        raise JUnitParseError(f"JUnit {name} is not a nonnegative integer")
    return int(value)


def decode_xml_text(raw: bytes) -> str:
    """Decode XML bytes strictly, honoring UTF-32/UTF-16/UTF-8 BOMs and layouts."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        enc = "utf-32"
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16"
    elif raw.startswith(b"\xef\xbb\xbf"):
        enc = "utf-8-sig"
    elif raw[:4] in (b"<\x00\x00\x00", b"\x00\x00\x00<"):
        enc = "utf-32-le" if raw[0:1] == b"<" else "utf-32-be"
    elif raw[:2] in (b"<\x00", b"\x00<"):
        enc = "utf-16-le" if raw[0:1] == b"<" else "utf-16-be"
    else:
        enc = "utf-8"
    try:
        return raw.decode(enc)
    except UnicodeDecodeError as exc:
        raise JUnitParseError(f"JUnit evidence unreadable: {exc}") from exc


def read_safe_xml_root(path: Path) -> tuple[ET.Element, bytes]:
    """Read a bounded, non-symlink XML file and reject DOCTYPE/ENTITY declarations."""
    try:
        if path.is_symlink() or not path.is_file():
            raise JUnitParseError("JUnit evidence is missing or not a regular file")
        if path.stat().st_size > MAX_JUNIT_BYTES:
            raise JUnitParseError("JUnit evidence exceeds size cap")
        with path.open("rb") as stream:
            raw = stream.read(MAX_JUNIT_BYTES + 1)
    except OSError as exc:
        raise JUnitParseError(f"JUnit evidence unreadable: {exc}") from exc
    if len(raw) > MAX_JUNIT_BYTES:
        raise JUnitParseError("JUnit evidence exceeds size cap")
    text = decode_xml_text(raw)
    if _DECL_RE.search(text):
        raise JUnitParseError("JUnit document declarations are unsupported")
    try:
        return ET.fromstring(raw), raw  # noqa: S314 — DOCTYPE/ENTITY declarations rejected above
    except ET.ParseError as exc:
        raise JUnitParseError(f"JUnit evidence unreadable: {exc}") from exc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _ns(tag: str) -> str:
    return tag.rsplit("}", 1)[0] + "}" if "}" in tag else ""


def _parse_testcase(child: ET.Element, ids: set[str]) -> tuple[str | None, bool]:
    name = child.get("name", "")
    identity = f"{child.get('classname', '')}::{name}"
    if not name.strip() or identity in ids:
        raise JUnitParseError("JUnit missing or duplicate test ID")
    ids.add(identity)
    outcomes: list[str] = []
    for detail in child:
        local = _local(detail.tag)
        if local in {"failure", "error", "skipped"}:
            outcomes.append(local)
        elif local not in {"properties", "system-out", "system-err"}:
            raise JUnitParseError("JUnit unsupported testcase shape")
    if len(outcomes) > 1:
        raise JUnitParseError("JUnit contradictory testcase outcomes")
    status_failed = (child.get("status") or "").strip().casefold() == "failed"
    return (outcomes[0] if outcomes else None), status_failed


def _walk_suite(node: ET.Element, ids: set[str]) -> tuple[dict[str, int], bool]:
    if _local(node.tag) not in {"testsuites", "testsuite"}:
        raise JUnitParseError("JUnit unsupported root, namespace, or suite")
    counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "disabled": 0, "ignored": 0}
    has_failed_status = (node.get("status") or "").strip().casefold() == "failed"
    for child in node:
        local = _local(child.tag)
        if local in {"testsuite", "testsuites"}:
            subtotal, child_failed = _walk_suite(child, ids)
            has_failed_status = has_failed_status or child_failed
            for key in counts:
                counts[key] += subtotal[key]
        elif local == "testcase" and _local(node.tag) == "testsuite":
            outcome, tc_failed = _parse_testcase(child, ids)
            has_failed_status = has_failed_status or tc_failed
            counts["tests"] += 1
            if outcome is not None:
                counts[{"failure": "failures", "error": "errors", "skipped": "skipped"}[outcome]] += 1
        elif local not in {"properties", "system-out", "system-err"}:
            raise JUnitParseError("JUnit unsupported suite child")
    for key in ("tests", "failures", "errors", "skipped"):
        if key in node.attrib and _number(node.get(key), key) != counts[key]:
            raise JUnitParseError(f"JUnit contradictory {key} aggregate")
    for key in ("disabled", "ignored"):
        if key in node.attrib:
            val = _number(node.get(key), key)
            if val > 0:
                counts[key] = max(counts[key], val)
    return counts, has_failed_status


def parse_junit(path: Path) -> tuple[set[str], bool, str, dict[str, int]]:
    """Parse and validate a JUnit XML report.

    Returns ``(ids, green, sha256_hex, counts)``. Raises ``JUnitParseError``
    on any structural, security, or consistency fault.
    """
    root, raw = read_safe_xml_root(path)
    if len({_ns(el.tag) for el in root.iter()}) > 1:
        raise JUnitParseError("JUnit mixed namespaces across elements")
    ids: set[str] = set()
    counts, has_failed_status = _walk_suite(root, ids)
    if not counts["tests"]:
        raise JUnitParseError("JUnit has no test cases")
    green = (
        not has_failed_status
        and not any(counts[k] for k in ("failures", "errors", "skipped", "disabled", "ignored"))
    )
    return ids, green, hashlib.sha256(raw).hexdigest(), counts
