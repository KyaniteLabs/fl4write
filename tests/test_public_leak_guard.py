"""Guard against leaking private topology, paths, hostnames, or credentials."""

from __future__ import annotations

import ipaddress
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent

_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_FORBIDDEN_PATTERNS = (
    ("ssh-user", re.compile(r"\bssh\s+simon@", re.IGNORECASE)),
    ("hostname", re.compile(r"\b(?:nucbox|simons-mac(?:book-air|-mini)?|Mac\.lan)\b", re.IGNORECASE)),
    ("home-path", re.compile(r"/(?:home|Users)/simon[A-Za-z0-9._-]*(?:/|\b)")),
    ("sinter-path", re.compile(r"\.sinter/")),
    ("raw-pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
_SELF = "tests/test_public_leak_guard.py"


def _tracked_files() -> list[pathlib.Path]:
    out = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    paths: list[pathlib.Path] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        if rel == _SELF:
            continue
        p = ROOT / rel
        if p.is_file() and not p.is_symlink():
            paths.append(p)
    return paths


def test_no_public_mirror_leaks_in_tracked_files() -> None:
    hits: list[str] = []
    for path in _tracked_files():
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        text = raw.decode("utf-8", errors="ignore")
        rel = path.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in _IPV4_RE.finditer(line):
                literal = m.group(1)
                if literal == "100.64.0.0" and line[m.end():m.end() + 3] == "/10":
                    continue
                try:
                    ip = ipaddress.ip_address(literal)
                except ValueError:
                    continue
                if ip in _TAILSCALE_NET:
                    hits.append(f"{rel}:{lineno}: tailscale-ip={literal}")
            for label, pat in _FORBIDDEN_PATTERNS:
                if pat.search(line):
                    hits.append(f"{rel}:{lineno}: {label}")
    assert not hits, "Public-mirror leak(s) found:\n" + "\n".join(hits[:50])
