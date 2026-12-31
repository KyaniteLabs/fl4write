"""GitHub App authentication — generates installation tokens.

Uses the org's `kyanitelabs` GitHub App (ID 3592379) so every fl4write
interaction shows as `fl4write[bot]` — its own badge, avatar, and identity,
separate from any personal account.

The app has TWO installations (org-wide on KyaniteLabs + all-repos on
simongonzalezdc). A token minted from one installation has NO access to the
other account's repos — the installation must be resolved PER REPO, never
hardcoded (the hardcoded org ID 404'd every personal repo for days).

Resolution: GET /repos/{owner}/{repo}/installation with the app JWT returns
the installation covering that exact repo, whichever account owns it.

The private key lives at ~/.config/fl4write/github-app-key.pem (or FL4WRITE_KEY_PATH; never committed).
Token generation: JWT from the app key → installation token → use as Bearer.
Tokens expire in 1 hour; minted once per installation per process, refreshed
after 50 minutes if a process lives that long.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, TypeGuard
import urllib.error
import urllib.request
from pathlib import Path

from . import http_client, writeguard

APP_ID = 3592379
DEFAULT_INSTALLATION_ID = 129423294  # KyaniteLabs org — used when no repo given
KEY_PATH = Path(os.environ.get("FL4WRITE_KEY_PATH", str(Path.home() / ".config" / "fl4write" / "github-app-key.pem")))

# Cycle-6: bound every app-auth body read (a compromised endpoint or
# MITM must not OOM the cycle) — mirrors forges._bounded_read at API-JSON
# scale. Oversize reads fail the call like any transport error.
_MAX_API_BODY = 1024 * 1024
_ORIG_URLOPEN = urllib.request.urlopen


_NoRedirect = http_client.NoRedirectHandler  # back-compat alias
_NO_REDIRECT_OPENER = http_client._NO_REDIRECT_OPENER


def _urlopen(req: urllib.request.Request, timeout: float = 15):
    """Block HTTP redirects on real network calls while staying monkeypatch-compatible."""
    return http_client.urlopen(req, timeout=timeout, module_urlopen=_ORIG_URLOPEN)


def _bounded_json_body(resp: Any, what: str) -> Any:
    try:
        raw = http_client.bounded_read(resp, _MAX_API_BODY)
    except http_client.ResponseTooLarge:
        raise RuntimeError(f"github app {what}: response exceeds {_MAX_API_BODY} bytes") from None
    return json.loads(raw.decode())


# installation_id -> (token, minted_at_monotonic, key_fingerprint). Tokens last 1h;
# 50min refresh margin. Scoped single-repo tokens share the cache under
# ("scoped", id, repo, bot) keys. The fingerprint binds entries to the
# signing key on disk (review follow-up): a key rotation or same-slug
# App swap inside the TTL window invalidates instead of serving stale.
_TOKEN_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()
_TOKEN_TTL = 50 * 60


def _read_key_bytes_and_fingerprint() -> tuple[bytes, str]:
    import hashlib

    raw = KEY_PATH.read_bytes()
    return raw, hashlib.sha256(raw).hexdigest()


def _key_fingerprint() -> str:
    """sha256 of the signing key, "" when unreadable (fail-closed in _cache_hit)."""
    import hashlib

    try:
        return hashlib.sha256(KEY_PATH.read_bytes()).hexdigest()
    except OSError:
        return ""


def _cache_hit(key: object) -> str | None:
    with _CACHE_LOCK:
        entry = _TOKEN_CACHE.get(key)
    if not entry or len(entry) not in (3, 4):
        return None
    if len(entry) == 4:
        token, minted, fingerprint, ttl = entry
    else:
        token, minted, fingerprint = entry
        ttl = _TOKEN_TTL
    if not fingerprint:
        return None
    if time.monotonic() - minted >= ttl:
        return None
    current_fp = _key_fingerprint()
    if not current_fp or fingerprint != current_fp:
        return None
    return token


def _token_ttl_from_response(data: dict) -> float:
    """Derive cache TTL from GitHub's expires_at with 60s margin, capped at _TOKEN_TTL."""
    raw = data.get("expires_at")
    if not isinstance(raw, str) or not raw:
        return float(_TOKEN_TTL)
    try:
        text = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        remaining = dt.timestamp() - time.time() - 60.0
        if remaining <= 0:
            return 0.0
        return min(float(_TOKEN_TTL), remaining)
    except ValueError:
        return float(_TOKEN_TTL)


def _make_jwt_with_fingerprint() -> tuple[str, str]:
    """Create a JWT signed with the app's private key (RS256) and return its key fingerprint."""
    import jwt  # PyJWT

    raw, fp = _read_key_bytes_and_fingerprint()
    private_key = raw.decode("utf-8")
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": str(APP_ID)}
    return jwt.encode(payload, private_key, algorithm="RS256"), fp


def _make_jwt() -> str:
    """Create a JWT signed with the app's private key (RS256)."""
    token, _ = _make_jwt_with_fingerprint()
    return token


def _valid_token(token: object) -> TypeGuard[str]:
    return (isinstance(token, str) and bool(token)
            and all(0x20 < ord(c) < 0x7F for c in token))


def _api(url: str, method: str = "GET") -> dict:
    jwt_token = _make_jwt()
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
        },
    )
    with _urlopen(req, timeout=15) as resp:
        return _bounded_json_body(resp, "api")


def resolve_installation_id(repo: str) -> int:
    """Return the installation ID covering `owner/repo` (org OR user account).

    The outbound write guard runs FIRST: resolving (and later minting) a
    token for a repo outside KyaniteLabs raises OutOfBoundsWrite before the
    App key is read or any JWT exists — the personal-account installation is
    unreachable for FL4WRITE writes.
    """
    writeguard.check_github_installation_repo(repo, caller="appauth.resolve_installation_id")
    try:
        data = _api(f"https://api.github.com/repos/{repo}/installation")
    except urllib.error.HTTPError as exc:
        exc.close()  # release the failed response's connection (chained cause keeps exc alive)
        if exc.code == 404:
            raise RuntimeError(
                f"GitHub App is not installed on any account covering {repo} "
                f"(or the repo does not exist)"
            ) from exc
        raise
    # F10-D006: envelope + id validation — a malformed/empty response must
    # fail the resolution, never cache or export an unusable installation
    if not isinstance(data, dict):
        raise RuntimeError(
            f"installation resolution for {repo}: malformed response envelope "
            f"({type(data).__name__})"
        )
    account = data.get("account")
    if not isinstance(account, dict) or not isinstance(account.get("login"), str) or not account["login"]:
        raise RuntimeError(
            f"installation resolution for {repo}: missing account login"
        )
    expected_owner = repo.split("/", 1)[0].casefold()
    if account["login"].casefold() != expected_owner:
        raise RuntimeError(
            f"installation resolution for {repo}: returned installation belongs to "
            f"different account {account['login']!r}"
        )
    iid = data.get("id")
    if isinstance(iid, bool) or not isinstance(iid, int) or iid <= 0:
        raise RuntimeError(
            f"installation resolution for {repo}: no usable installation id"
        )
    return iid


def get_installation_token(repo: str | None = None) -> str:
    """Generate an installation token for the installation covering `repo`.

    Without `repo` (None), falls back to the org installation (legacy behavior).
    An explicit empty string fails closed via resolve_installation_id.
    """
    installation_id = resolve_installation_id(repo) if repo is not None else DEFAULT_INSTALLATION_ID
    hit = _cache_hit(installation_id)
    if hit is not None:
        return hit
    jwt_token, key_fp = _make_jwt_with_fingerprint()
    req = urllib.request.Request(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        method="POST",
        headers={
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
        },
    )
    with _urlopen(req, timeout=15) as resp:
        data = _bounded_json_body(resp, "installation token")
    # F10-D006: envelope + non-empty-token validation BEFORE cache/export —
    # an empty token used to be cached and exported while the CLI still
    # selected fl4write[bot], producing unauthenticated app-identity ops
    if not isinstance(data, dict):
        raise RuntimeError(
            f"app token response: malformed envelope ({type(data).__name__})"
        )
    token = data.get("token")
    # F14-D013 (reopened F10-D006): whitespace/control-bearing tokens are
    # unusable — "   " used to be cached and exported, failing auth for the
    # whole cache lifetime while the CLI still selected the bot identity
    if not _valid_token(token):
        raise RuntimeError("app token response: unusable token — refusing to cache/export")
    ttl = _token_ttl_from_response(data)
    if key_fp and ttl > 0:
        with _CACHE_LOCK:
            _TOKEN_CACHE[installation_id] = (token, time.monotonic(), key_fp, ttl)
    return token


def install_token_to_env(repo: str | None = None) -> None:
    """Generate a token for `repo`'s installation; set as CODESITTER_GITHUB_TOKEN."""
    import os

    token = get_installation_token(repo)
    os.environ["CODESITTER_GITHUB_TOKEN"] = token
    # Also set GH_TOKEN so gh CLI uses it for any subsidiary calls
    os.environ["GH_TOKEN"] = token


def verified_app_login() -> str:
    """Resolve the signing App's live bot identity without a user-token endpoint."""
    data = _api("https://api.github.com/app")
    if (not isinstance(data, dict) or data.get("id") != APP_ID
            or not isinstance(data.get("slug"), str) or not data["slug"]
            or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in data["slug"])):
        raise RuntimeError("GitHub App identity could not be verified")
    return data["slug"] + "[bot]"


def get_repository_token(repo: str, bot_login: str) -> str:
    """Mint a fresh single-repository token with only exhaustive-workflow rights.

    Cycle-3: scoped tokens are cached like installation tokens (same 50m
    TTL). Zero-findings review: the cache check sits after resolve but
    the bot-identity verify moved after the hit (bot_login joins the key),
    so a cached repeat costs 1 HTTPS call (resolve) instead of 3.
    """
    import re

    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise RuntimeError("invalid repository for scoped GitHub App token")
    installation_id = resolve_installation_id(repo)
    cache_key = ("scoped", installation_id, repo.casefold(), bot_login.casefold())
    hit = _cache_hit(cache_key)
    if hit is not None:
        return hit
    # Zero-findings review: verify AFTER the cache hit, not before — the
    # cached token was verified at mint, and bot_login joins the cache
    # key so cross-bot confusion still re-verifies. Saves 2 HTTPS calls
    # per cached repeat (verify + the resolve above stays: 1 call).
    if verified_app_login().casefold() != bot_login.casefold():
        raise RuntimeError("configured bot does not match the signing GitHub App")
    permissions = {"contents": "write", "pull_requests": "write", "issues": "write",
                   "actions": "read", "statuses": "read"}
    jwt_token, key_fp = _make_jwt_with_fingerprint()
    req = urllib.request.Request(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        data=json.dumps({"repositories": [repo.split("/", 1)[1]],
                         "permissions": permissions}).encode(),
        method="POST", headers={"Authorization": f"Bearer {jwt_token}",
                                 "Accept": "application/vnd.github+json",
                                 "Content-Type": "application/json"},
    )
    with _urlopen(req, timeout=15) as response:
        data = _bounded_json_body(response, "scoped token")
    if not isinstance(data, dict):
        raise RuntimeError(
            f"GitHub App token scope could not be verified: malformed envelope ({type(data).__name__})"
        )
    token = data.get("token")
    repositories = data.get("repositories")
    full_name = repositories[0].get("full_name") if (
        isinstance(repositories, list) and len(repositories) == 1 and isinstance(repositories[0], dict)
    ) else None
    if (not _valid_token(token)
            or not isinstance(full_name, str) or full_name.casefold() != repo.casefold()
            or data.get("permissions") != permissions):
        # Cycle-6: EXACT grant match, not subset — a server returning extra
        # grants (e.g. administration:write) previously passed and widened
        # the token past least privilege without a word. The received set
        # rides the error for fast triage (review follow-up).
        raise RuntimeError(
            "GitHub App token scope could not be verified: "
            f"got {data.get('permissions')!r}, want {permissions!r}")
    ttl = _token_ttl_from_response(data)
    if key_fp and ttl > 0:
        with _CACHE_LOCK:
            _TOKEN_CACHE[cache_key] = (token, time.monotonic(), key_fp, ttl)
    return token
