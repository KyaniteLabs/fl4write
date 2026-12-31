"""Shared HTTP transport primitives (leaf module — imports nothing from fl4write).

Four lanes (forges, appauth, executor, exhaustive_fix) each carried a private
copy of the same three things: a redirect-refusing handler, a
monkeypatch-compatible ``urlopen`` and a bounded body read with a 0-arg
``read()`` fallback. They live here once so the lanes cannot drift.

Compatibility contract (tests depend on it):
- Each caller keeps its own module-level ``_urlopen`` wrapper, so
  ``monkeypatch.setattr(module, "_urlopen", ...)`` still works.
- ``urlopen`` honors ``monkeypatch.setattr(urllib.request, "urlopen", fake)``:
  the redirect-refusing opener is used ONLY while ``urllib.request.urlopen``
  is still the stdlib original (``module_urlopen`` lets a caller pass the
  original it captured at its own import, preserving per-module seams).
"""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

STDLIB_URLOPEN = urllib.request.urlopen
DEFAULT_MAX_BODY = 8 * 1024 * 1024
_ALLOWED_SCHEMES = frozenset({"http", "https"})


class ResponseTooLarge(ValueError):
    """A response body exceeded the caller's byte limit."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a token-bearing request must never follow a
    3xx to another host. Surfaces as the original HTTPError (3xx)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp,
        )


def _build_safe_opener() -> urllib.request.OpenerDirector:
    """Build an opener with explicit HTTP(S)-only handlers (no Proxy/File/FTP)."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        NoRedirectHandler(),
    ):
        opener.add_handler(handler)
    return opener


_NO_REDIRECT_OPENER = _build_safe_opener()


def _check_http_scheme(req: urllib.request.Request | str) -> None:
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    scheme = (urllib.parse.urlsplit(url).scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"refused non-HTTP(S) URL scheme: {scheme!r}")


def urlopen(req: urllib.request.Request, timeout: float = 30,
            module_urlopen: Callable[..., Any] | None = None):
    """Open ``req`` without following redirects, proxies, or file:// schemes."""
    _check_http_scheme(req)
    original = module_urlopen if module_urlopen is not None else STDLIB_URLOPEN
    try:
        if urllib.request.urlopen is original:
            resp = _NO_REDIRECT_OPENER.open(req, timeout=timeout)
            if timeout is not None:
                try:
                    resp._fl4write_read_timeout = float(timeout)  # type: ignore[attr-defined]
                except (AttributeError, TypeError):
                    pass
            return resp
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 400:
            try:
                raw_err = exc.read(512)
            except (OSError, ValueError, AttributeError):
                raw_err = b""
            if isinstance(raw_err, (bytes, bytearray)):
                exc._fl4write_body_snippet = raw_err.decode("utf-8", errors="replace")  # type: ignore[attr-defined]
        exc.close()
        raise


_READ_CHUNK_BYTES = 65536


def bounded_read(resp: Any, limit: int = DEFAULT_MAX_BODY,
                 *, timeout: float | None = None) -> bytes:
    """Read at most ``limit`` bytes within optional total ``timeout`` seconds."""
    eff_timeout = timeout if timeout is not None else getattr(resp, "_fl4write_read_timeout", None)
    if eff_timeout is None:
        try:
            data = resp.read(limit + 1)
        except TypeError:
            data = resp.read()
        if isinstance(data, str):
            data = data.encode("utf-8")
        if len(data) > limit:
            raise ResponseTooLarge(f"response exceeds {limit} bytes")
        return data
    deadline = time.monotonic() + eff_timeout
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError(f"response body read exceeded {eff_timeout}s deadline")
        want = min(_READ_CHUNK_BYTES, (limit + 1) - total)
        try:
            piece = resp.read(want)
        except TypeError:
            piece = resp.read()
            if isinstance(piece, str):
                piece = piece.encode("utf-8")
            chunks.append(piece)
            total += len(piece)
            break
        if isinstance(piece, str):
            piece = piece.encode("utf-8")
        if not piece:
            break
        chunks.append(piece)
        total += len(piece)
        if total > limit:
            raise ResponseTooLarge(f"response exceeds {limit} bytes")
    if time.monotonic() > deadline:
        raise TimeoutError(f"response body read exceeded {eff_timeout}s deadline")
    if total > limit:
        raise ResponseTooLarge(f"response exceeds {limit} bytes")
    return b"".join(chunks)
