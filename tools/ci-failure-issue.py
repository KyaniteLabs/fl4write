#!/usr/bin/env python3
"""Make unattended CI failures visible: open/update/close one tracking issue.

Scheduled and post-merge runs have no PR author watching them (the mutation
lane once failed 13 nights in a row unnoticed). This posts to the forge's
issue tracker instead:

  fail     open an issue titled TITLE, or comment on the open one (no dupes)
  resolve  comment + close the open issue titled TITLE, if any (no-op otherwise)
  selftest open an issue titled TITLE and immediately close it (proves the
           token really has issues:write; run from a manual dispatch)

Works against GitHub (https://api.github.com) and Forgejo/Gitea
(<server>/api/v1): both expose the same issues/comments REST shape. The token
comes from $CI_ISSUE_TOKEN (the job's automatic token with `issues: write`).
Any API failure exits non-zero so a broken notifier is itself loud.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from fl4write.telemetry import TelemetryCustodyError
from fl4write.writeguard import OutOfBoundsWrite

Transport = Callable[[str, str, "dict[str, Any] | None"], Any]

MAX_PAGES = 10
MAX_BODY = 4 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp,
        )


def _safe_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        _NoRedirectHandler(),
    ):
        opener.add_handler(handler)
    return opener


_OPENER = _safe_opener()


def _http_transport(token: str) -> Transport:
    def call(method: str, url: str, data: dict[str, Any] | None = None) -> Any:
        scheme = (urllib.parse.urlsplit(url).scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"refused non-HTTP(S) URL scheme: {scheme!r}")
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method, headers={
            "Authorization": f"token {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "fl4write-ci-failure-issue/1",
        })
        with _OPENER.open(req, timeout=20) as resp:
            raw = resp.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise RuntimeError(f"response exceeds {MAX_BODY} bytes")
        return json.loads(raw) if raw else None
    return call


def find_open_issue(call: Transport, api: str, repo: str, title: str) -> int | None:
    """Number of the open (non-PR) issue whose title matches exactly."""
    for page in range(1, MAX_PAGES + 1):
        q = urllib.parse.urlencode({"state": "open", "type": "issues", "per_page": 50,
                                    "limit": 50, "page": page})
        items = call("GET", f"{api}/repos/{repo}/issues?{q}", None)
        if not isinstance(items, list):
            raise RuntimeError(f"unexpected issues listing payload: {type(items).__name__}")
        for it in items:
            if not isinstance(it, dict) or it.get("pull_request") is not None:
                continue
            num = it.get("number")
            if it.get("title") == title and isinstance(num, int) and not isinstance(num, bool):
                return num
        if not items:
            return None
    return None


def report(call: Transport, api: str, repo: str, mode: str, title: str, body: str) -> str:
    api = api.rstrip("/")
    existing = find_open_issue(call, api, repo, title)
    if mode == "fail":
        if existing is not None:
            call("POST", f"{api}/repos/{repo}/issues/{existing}/comments", {"body": body})
            return f"commented on open issue #{existing}"
        created = call("POST", f"{api}/repos/{repo}/issues", {"title": title, "body": body})
        num = created.get("number") if isinstance(created, dict) else None
        if not isinstance(num, int) or isinstance(num, bool):
            raise RuntimeError(f"issue creation returned no number: {created!r}"[:300])
        return f"opened issue #{num}"
    if mode == "resolve":
        if existing is None:
            return "no open issue to resolve"
        call("POST", f"{api}/repos/{repo}/issues/{existing}/comments", {"body": body})
        call("PATCH", f"{api}/repos/{repo}/issues/{existing}", {"state": "closed"})
        return f"resolved and closed issue #{existing}"
    if mode == "selftest":
        created = call("POST", f"{api}/repos/{repo}/issues", {"title": title, "body": body})
        num = created.get("number") if isinstance(created, dict) else None
        if not isinstance(num, int) or isinstance(num, bool):
            raise RuntimeError(f"selftest issue creation returned no number: {created!r}"[:300])
        call("PATCH", f"{api}/repos/{repo}/issues/{num}", {"state": "closed"})
        return f"selftest ok: opened and closed issue #{num}"
    raise ValueError(f"unknown mode {mode!r}")


def main(argv: list[str] | None = None, transport: Transport | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("mode", choices=["fail", "resolve", "selftest"])
    p.add_argument("--api", required=True, help="API base, e.g. https://api.github.com or <server>/api/v1")
    p.add_argument("--repo", required=True, help="owner/name")
    p.add_argument("--title", required=True)
    p.add_argument("--body", required=True)
    a = p.parse_args(argv)
    if transport is None:
        token = os.environ.get("CI_ISSUE_TOKEN", "")
        if not token:
            print("ci-failure-issue: CI_ISSUE_TOKEN is empty", file=sys.stderr)
            return 1
        transport = _http_transport(token)
    try:
        print("ci-failure-issue:", report(transport, a.api, a.repo, a.mode, a.title, a.body))
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise  # the law: these propagate as themselves, never reported as a tool error
    except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
        print(f"ci-failure-issue: FAILED to {a.mode} tracking issue: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
