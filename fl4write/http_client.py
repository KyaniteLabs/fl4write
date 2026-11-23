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

import urllib.error
import urllib.request
from typing import Any, Callable

STDLIB_URLOPEN = urllib.request.urlopen
DEFAULT_MAX_BODY = 8 * 1024 * 1024


class ResponseTooLarge(ValueError):
    """A response body exceeded the caller's byte limit."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a token-bearing request must never follow a
    3xx to another host. Surfaces as the original HTTPError (3xx)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirectHandler())


def urlopen(req: urllib.request.Request, timeout: float = 30,
            module_urlopen: Callable[..., Any] | None = None):
    """Open ``req`` without following redirects, staying monkeypatch-compatible.

    ``module_urlopen`` is the stdlib ``urlopen`` the calling module captured at
    import; when ``urllib.request.urlopen`` is no longer that object a test (or
    the transport collector) replaced it and the replacement is called as-is.
    """
    original = module_urlopen if module_urlopen is not None else STDLIB_URLOPEN
    try:
        if urllib.request.urlopen is original:
            return _NO_REDIRECT_OPENER.open(req, timeout=timeout)
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # An HTTPError wraps the failed (or refused-redirect) response. No
        # caller reads error bodies — they use .code/.headers, which survive
        # close() — and many catch it as a plain URLError and chain it with
        # `raise ... from exc`, which kept the socket open for the life of
        # the chained error. Release it here, once, for every lane.
        exc.close()
        raise


def bounded_read(resp: Any, limit: int = DEFAULT_MAX_BODY) -> bytes:
    """Read at most ``limit`` bytes; more raises ``ResponseTooLarge``.

    Reads ``limit + 1`` so overflow is detectable without buffering an
    unbounded body. Mock responses whose ``read()`` takes no argument fall
    back to a plain read (still length-checked). ``str`` bodies are encoded.
    """
    try:
        data = resp.read(limit + 1)
    except TypeError:
        data = resp.read()
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > limit:
        raise ResponseTooLarge(f"response exceeds {limit} bytes")
    return data
