"""Outbound write authorization — the single choke point for FL4WRITE writes.

Product decision (card t_c7791d3f, 2026-11-11): FL4WRITE writes only to
KyaniteLabs. Every mutating request (POST/PATCH/PUT/DELETE) is checked here
BEFORE a token is minted and BEFORE a socket is opened:

  * ``api.github.com``        owner must be ``KyaniteLabs``
  * ``git.kyanitelabs.tech``  owner ``KyaniteLabs`` or ``simon`` (the org's own
    Forgejo; ``simon/*`` there is an internal namespace, not a personal
    external account). The runner-supplied tailnet ``api_base`` is the same
    server reached over the tailnet, so it carries the same owners.
  * every other host          refused

Reads (GET) are not gated: this guard bounds WRITES, the blast radius the card
names. Refusals are FAIL-CLOSED — a mutating path that does not resolve to a
``/repos/<owner>/<repo>`` target is refused, never allowed by default. Every
refusal emits exactly one ``guard_refusal`` telemetry event with
``{reason, host, repo, method, caller}``.

Do not widen this allowlist from a repo config or a PR. The only value read
from the environment is the runner-owned ``FL4WRITE_FORGEJO_API_BASE`` (the
tailnet base the ``*.fj`` configs already expand from — run-cycle.sh), so the
guard and the configs can never disagree about which server "the org Forgejo"
is. This module is a protected path in card E2: changes to it never auto-merge.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from typing import TypeGuard

from . import telemetry

MUTATING_METHODS = frozenset({"POST", "PATCH", "PUT", "DELETE"})
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

GITHUB_API_HOST = "api.github.com"
GITHUB_WEB_HOST = "github.com"
ORG_FORGEJO_HOST = "git.kyanitelabs.tech"

GITHUB_WRITE_OWNERS = frozenset({"kyanitelabs"})
ORG_FORGEJO_WRITE_OWNERS = frozenset({"kyanitelabs", "simon"})

# Static allowlist. The tailnet Forgejo host is dynamic (runner env) and is
# added by _org_forgejo_hosts(); it carries ORG_FORGEJO_WRITE_OWNERS.
ALLOWLIST = {
    GITHUB_API_HOST: GITHUB_WRITE_OWNERS,
    ORG_FORGEJO_HOST: ORG_FORGEJO_WRITE_OWNERS,
}

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class OutOfBoundsWrite(RuntimeError):
    """A write outside the allowlist was refused before any I/O.

    Typed on purpose: call sites and tests assert on this class, and no
    caller may turn a refusal into a retry, a fallback token or a skipped
    write that looks successful.
    """

    def __init__(self, message: str, *, reason: str, host: str, repo: str | None,
                 method: str, caller: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.host = host
        self.repo = repo
        self.method = method
        self.caller = caller


def _parse_origin(raw: str) -> tuple[str, str, int] | None:
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 for c in raw):
        return None
    try:
        parsed = urllib.parse.urlsplit(raw.strip())
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment:
        return None
    return scheme, host.casefold(), port if port is not None else _DEFAULT_PORTS[scheme]


def _normalize_forgejo_base(raw: str) -> str | None:
    raw = raw.strip()
    if not raw:
        return None
    if "://" in raw:
        return raw
    host = raw.split("/", 1)[0].split(":", 1)[0].strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost") or host in ("127.0.0.1", "::1"):
        return f"http://{raw}"
    return None  # Require explicit scheme for non-loopback Forgejo bases.


def _org_forgejo_hosts() -> frozenset[str]:
    """The DNS name plus the tailnet base the RUNNER exported."""
    hosts = {ORG_FORGEJO_HOST}
    norm = _normalize_forgejo_base(os.environ.get("FL4WRITE_FORGEJO_API_BASE", ""))
    if norm:
        try:
            host = urllib.parse.urlsplit(norm).hostname
        except ValueError:
            host = None
        if host:
            hosts.add(host.casefold())
    return frozenset(hosts)


def _org_forgejo_origins() -> frozenset[tuple[str, str, int]]:
    origins = {("https", ORG_FORGEJO_HOST, 443)}
    norm = _normalize_forgejo_base(os.environ.get("FL4WRITE_FORGEJO_API_BASE", ""))
    if norm:
        origin = _parse_origin(norm)
        if origin is not None:
            origins.add(origin)
    return frozenset(origins)


def host_of(base: str) -> str:
    """Hostname of an api_base/URL, or "" when it cannot be parsed."""
    try:
        return urllib.parse.urlsplit(base).hostname or ""
    except ValueError:
        return ""


def _valid_repo_name(repo: str | None) -> TypeGuard[str]:
    if not isinstance(repo, str) or not repo or repo.count("/") != 1:
        return False
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        return False
    return bool(_OWNER_RE.fullmatch(owner) and _OWNER_RE.fullmatch(name))


def _has_traversal_segment(raw_path: str) -> bool:
    if "\\" in raw_path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path):
        return True
    for seg in raw_path.split("/"):
        if not seg:
            continue
        cur = seg
        for _ in range(16):
            if cur in (".", "..") or "/" in cur or "\\" in cur or "\x00" in cur:
                return True
            nxt = urllib.parse.unquote(cur)
            if nxt == cur:
                break
            cur = nxt
        if cur in (".", "..") or "/" in cur or "\\" in cur or "\x00" in cur:
            return True
    return False


def repo_from_api_path(path: str) -> str | None:
    """``owner/repo`` from a REST path, or None when the path names no repo.

    Handles ``/repos/<owner>/<repo>/...`` (the only shape either forge client
    writes to) and rejects traversal segments, backslashes, scheme-relative
    URLs, and malformed URLs. Fail closed, never "no repo found, so allow".
    """
    if not isinstance(path, str) or not path:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return None
    if path.startswith("//"):
        return None
    if "://" in path:
        try:
            candidate = urllib.parse.urlsplit(path).path
        except ValueError:
            return None
    else:
        candidate = path
    candidate = candidate.split("?", 1)[0].split("#", 1)[0]
    if _has_traversal_segment(candidate):
        return None
    parts = [urllib.parse.unquote(p) for p in candidate.split("/") if p]
    if len(parts) < 3 or parts[0] != "repos":
        return None
    owner, name = parts[1], parts[2]
    if owner in (".", "..") or name in (".", ".."):
        return None
    if not _OWNER_RE.fullmatch(owner) or not _OWNER_RE.fullmatch(name):
        return None
    return f"{owner}/{name}"


def classify(host: str, repo: str | None) -> tuple[bool, str]:
    """(allowed, reason). Pure: no telemetry, no I/O, no env mutation."""
    h = (host or "").casefold()
    if h == GITHUB_API_HOST:
        owners, denied = GITHUB_WRITE_OWNERS, "github_owner_not_allowlisted"
    elif h and h in _org_forgejo_hosts():
        owners, denied = ORG_FORGEJO_WRITE_OWNERS, "forgejo_owner_not_allowlisted"
    else:
        return False, "host_not_allowlisted"
    if not _valid_repo_name(repo):
        return False, "unparseable_write_target"
    owner = repo.split("/", 1)[0].casefold()
    if owner not in owners:
        return False, denied
    return True, "allowed"


def _classify_base(base: str, repo: str | None, *, allow_git_web: bool = False) -> tuple[bool, str, str]:
    origin = _parse_origin(base)
    host = host_of(base)
    if origin is None:
        return False, "host_not_allowlisted", host
    scheme, h, port = origin
    parsed = urllib.parse.urlsplit(base.strip())
    if _has_traversal_segment(parsed.path):
        return False, "unparseable_write_target", h
    if h == GITHUB_API_HOST or (allow_git_web and h == GITHUB_WEB_HOST):
        if scheme != "https" or port != 443:
            return False, "host_not_allowlisted", h
        if not allow_git_web and parsed.path not in ("", "/"):
            return False, "unparseable_write_target", h
        owners, denied = GITHUB_WRITE_OWNERS, "github_owner_not_allowlisted"
    elif origin in _org_forgejo_origins():
        if not allow_git_web and parsed.path not in ("", "/", "/api/v1", "/api/v1/"):
            return False, "unparseable_write_target", h
        owners, denied = ORG_FORGEJO_WRITE_OWNERS, "forgejo_owner_not_allowlisted"
    else:
        return False, "host_not_allowlisted", h
    if not _valid_repo_name(repo):
        return False, "unparseable_write_target", h
    if allow_git_web:
        clean_path = parsed.path.strip("/")
        if clean_path.endswith(".git"):
            clean_path = clean_path[:-4]
        if clean_path.casefold() != repo.casefold():
            return False, "unparseable_write_target", h
    owner = repo.split("/", 1)[0].casefold()
    if owner not in owners:
        return False, denied, h
    return True, "allowed", h


def write_allowed(base: str, repo: str) -> bool:
    """Planning predicate: would a mutating request through `base` be allowed?

    Used by the tier planner to keep configs whose writes the guard will
    refuse out of the schedule. Emits nothing — planning is not a write.
    """
    return _classify_base(base, repo)[0]


def refuse(reason: str, host: str, repo: str | None, method: str, caller: str,
           path: str = "") -> OutOfBoundsWrite:
    """Emit ONE ``guard_refusal`` event and return the typed error to raise."""
    telemetry.emit("guard_refusal", reason=reason, host=host or "", repo=repo,
                   method=method, caller=caller)
    target = repo or path or "<no repo>"
    return OutOfBoundsWrite(
        f"out-of-bounds write refused before I/O: {method} {host or '<no host>'} "
        f"{target} ({reason}) — FL4WRITE writes only to KyaniteLabs",
        reason=reason, host=host or "", repo=repo, method=method, caller=caller,
    )


def _normalize_method(method: str) -> str:
    return method.strip().upper() if isinstance(method, str) else ""


def check_github_write(method: str, path: str,
                       caller: str = "executor._gh_api") -> None:
    """Gate every mutating api.github.com request before the socket opens."""
    m = _normalize_method(method)
    if m in READ_ONLY_METHODS:
        return
    if isinstance(path, str) and "://" in path:
        path_origin = _parse_origin(path)
        if path_origin is None or path_origin != ("https", GITHUB_API_HOST, 443):
            raise refuse("host_not_allowlisted", host_of(path), None, m or "UNKNOWN", caller, path=path)
    repo = repo_from_api_path(path)
    allowed, reason = classify(GITHUB_API_HOST, repo)
    if not allowed:
        raise refuse(reason, GITHUB_API_HOST, repo, m or "UNKNOWN", caller, path=path)


def check_forge_write(base: str, method: str, path: str, caller: str) -> None:
    """Gate every mutating forge-adapter request before the socket opens."""
    m = _normalize_method(method)
    if m in READ_ONLY_METHODS:
        return
    if isinstance(path, str) and "://" in path:
        base_origin = _parse_origin(base)
        path_origin = _parse_origin(path)
        if base_origin is None or path_origin != base_origin:
            raise refuse("host_not_allowlisted", host_of(path) or host_of(base),
                         None, m or "UNKNOWN", caller, path=path)
    repo = repo_from_api_path(path)
    allowed, reason, host = _classify_base(base, repo)
    if not allowed:
        raise refuse(reason, host, repo, m or "UNKNOWN", caller, path=path)


def check_git_push(remote_url: str, repo: str, caller: str) -> None:
    """Gate every git push before credentials or sockets open."""
    allowed, reason, host = _classify_base(remote_url, repo, allow_git_web=True)
    if not allowed:
        raise refuse(reason, host, repo if _valid_repo_name(repo) else None,
                     "PUSH", caller, path=remote_url)


def check_github_installation_repo(repo: str,
                                   caller: str = "appauth.resolve_installation_id") -> None:
    """Refuse to resolve/mint a GitHub App token for a non-KyaniteLabs repo.

    Runs BEFORE ``_make_jwt``: a personal-account installation token must
    never be minted, even for a config that slipped past the file moves.
    """
    target = repo_from_api_path(f"/repos/{repo}") if isinstance(repo, str) else None
    if target != repo:
        target = None  # extra segments, encodings or traversal are not a repo
    allowed, reason = classify(GITHUB_API_HOST, target)
    if not allowed:
        raise refuse(reason, GITHUB_API_HOST, target, "POST", caller,
                     path="/app/installations/access_tokens")
