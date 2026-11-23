"""Forge adapters — GitHub and Forgejo/Gitea over one interface.

Adapter laws (ralplan-approved):
- The engine speaks only normalized entities (models.py); adapters translate.
- Rendering degradation is ADAPTER responsibility: what a forge cannot render
  degrades to prose, never drops a finding.
- Capability flags: `supports_fork_ci_approval` etc.; a required-but-absent
  capability fails closed into a "manual action needed" note, never silence.
- Mirrors: adapters report the SAME PR identity (head SHA) so the engine's
  dedupe layer drops mirror copies without a second review.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any

from .config import ForgeBinding
from .forge_urls import is_github_base as _is_github_base  # Cycle-2 leaf re-export
from . import http_client
from . import renderer
from . import writeguard
from .models import PullRequest
from .timestamps import parse_iso as _parse_iso

import logging

log = logging.getLogger("fl4write.forges")

try:
    from importlib.metadata import PackageNotFoundError, version as _pkg_version
    USER_AGENT = f"fl4write/{_pkg_version('fl4write')}"
except PackageNotFoundError:  # running from a clone without install
    USER_AGENT = "fl4write/dev"

# MECE round-4 (M3 F4-D08): hard page bound for the ci-watch check-runs scan
# — a server that keeps returning full pages must not spin the cycle forever.
_CHECK_RUN_PAGE_CAP = 100

# The app was renamed kyanitelabs -> fl4write (2026-09-01), which changed the
# bot login. Comments authored under EITHER slug are ours; both are accepted
# so pre-rename comments still edit-in-place instead of duplicating.
# fl4write[bot] is in the LEGACY set too: under PAT-fallback auth the
# expected login is the personal account, but our app-authored comments
# must still be recognized as ours (audit F8 — storm reborn via dep gap).
LEGACY_BOT_LOGINS = ("kyanitelabs[bot]", "fl4write[bot]")


def _log_row(adapter_name, label, row) -> str:
    """F14-D014: malformed-row logs carry forge content — credential-shaped
    titles used to print verbatim; redact before truncation."""
    from . import scrub as _scrub
    return f"{adapter_name} {label}: {_scrub.redact_credentials(str(row))[:120]}"


def is_own_identity(author: str, bot_login: str) -> bool:
    # Cycle-6: forge login casing is not stable — fold before comparing so
    # a case-variant own login cannot slip the uncertain-id guard in one
    # lane (duplicate post) while matching in another. Empty strings fail closed.
    if not isinstance(author, str) or not isinstance(bot_login, str):
        return False
    a = author.strip()
    b = bot_login.strip()
    if not a or not b:
        return False
    folded = a.casefold()
    return folded == b.casefold() \
        or folded in {slug.casefold() for slug in LEGACY_BOT_LOGINS}


# Retryable HTTP statuses for idempotent GETs (POSTs never blind-retry:
# double-post risk). Shared by _call/_call_text so throttle handling
# cannot drift between the JSON and text lanes (cycle-2 deduplication).
_RETRYABLE_HTTP = (403, 429, 500, 502, 503, 504)
_ORIG_URLOPEN = urllib.request.urlopen


_NoRedirect = http_client.NoRedirectHandler  # back-compat alias
_NO_REDIRECT_OPENER = http_client._NO_REDIRECT_OPENER


def _urlopen(req: urllib.request.Request, timeout: float = 30):
    """Block HTTP redirects on real network calls while staying monkeypatch-compatible."""
    return http_client.urlopen(req, timeout=timeout, module_urlopen=_ORIG_URLOPEN)


def _throttle_wait(exc: urllib.error.HTTPError) -> float:
    """Seconds to sleep before one GET retry. Honors Retry-After up to
    30s; missing header means retry-now, NaN/negative means bounded 1s
    (never time.sleep(raw) crashes or instant-spin)."""
    wait = 0.0
    if exc.headers and exc.headers.get("Retry-After"):
        try:
            _raw = float(exc.headers["Retry-After"].strip())
        except (ValueError, AttributeError):
            _raw = float("nan")
        wait = min(_raw, 30.0) if math.isfinite(_raw) and _raw >= 0 else 1.0
    return wait


class ForgeError(RuntimeError):
    pass


# Cycle-2: bound every forge body read (a hostile/compromised forge or a
# runaway diff endpoint must not OOM the cycle). Mirrors model_proxy's
# read(MAX+1) overflow shape; callers already degrade ForgeError to
# None (unqueryable), so oversize degrades, never crashes.
MAX_BODY = 8 * 1024 * 1024


def _bounded_read(resp: Any, forge: str, method: str, path: str) -> bytes:
    try:
        return http_client.bounded_read(resp, MAX_BODY)
    except http_client.ResponseTooLarge:
        raise ForgeError(f"{forge} {method} {path}: response exceeds {MAX_BODY} bytes") from None


class ForgeAdapter:
    name = "base"
    page_size_param = "per_page"  # Gitea/Forgejo uses `limit`

    def __init__(self, binding: ForgeBinding) -> None:
        self.binding = binding
        self.base = binding.api_base.rstrip("/")

    def _headers(self) -> dict[str, str]:
        h = {"Accept": "application/json", "User-Agent": USER_AGENT}
        token = os.environ.get(self.binding.token_env, "")
        if token:
            h["Authorization"] = f"token {token}"
        return h

    def _call(self, method: str, path: str, payload: dict[str, Any] | None = None,
              _retry: bool = True) -> Any:
        """One API call. GETs retry ONCE on throttle/transient (403/429/5xx),
        honoring Retry-After up to 30s; POSTs never blind-retry (double-post
        risk). Every failure names the forge, method, and path.

        Every MUTATING method is checked by the outbound write guard before
        the request (and socket) is built: a target outside the allowlist
        raises OutOfBoundsWrite and never leaves the process."""
        writeguard.check_forge_write(self.base, method, path, caller=f"{self.name}._call")
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={**self._headers(), "Content-Type": "application/json"},
            method=method,
        )
        try:
            with _urlopen(req, timeout=30) as resp:
                body = _bounded_read(resp, self.name, method, path).decode()
                try:
                    return json.loads(body) if body else {}
                except ValueError as exc:  # MECE round-3 (terra F3-002): a 2xx
                    # non-JSON body (proxy/HTML) must degrade as ForgeError,
                    # not leak JSONDecodeError past the boundaries
                    raise ForgeError(f"{self.name} {method} {path}: non-JSON response") from exc
        except urllib.error.HTTPError as exc:
            if method == "GET" and _retry and exc.code in _RETRYABLE_HTTP:
                time.sleep(_throttle_wait(exc))
                return self._call(method, path, payload, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if method == "GET" and _retry:
                time.sleep(1)
                return self._call(method, path, payload, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: {exc}") from exc
        except (OSError, UnicodeDecodeError, ValueError,
               http.client.HTTPException) as exc:
            # F6-306: ConnectionReset/other OSErrors and decode failures used
            # to escape as raw exceptions past the ForgeError boundary.
            # F12-D008: ValueError (malformed URL from a bad api_base) too.
            # F14-D006: IncompleteRead and friends (http.client) too
            if method == "GET" and _retry:
                time.sleep(1)
                return self._call(method, path, payload, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: {exc}") from exc

    def _call_text(self, method: str, path: str, _retry: bool = True) -> str:
        """One API call returning RAW TEXT (the Gitea .diff endpoint is
        text/plain — json.loads would crash on it). Same retry/throttle
        semantics as _call; mutating methods cross the same write guard."""
        writeguard.check_forge_write(self.base, method, path, caller=f"{self.name}._call_text")
        req = urllib.request.Request(
            f"{self.base}{path}", headers=self._headers(), method=method
        )
        try:
            with _urlopen(req, timeout=30) as resp:
                return _bounded_read(resp, self.name, method, path).decode()
        except urllib.error.HTTPError as exc:
            if method == "GET" and _retry and exc.code in _RETRYABLE_HTTP:
                time.sleep(_throttle_wait(exc))
                return self._call_text(method, path, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if method == "GET" and _retry:
                time.sleep(1)
                return self._call_text(method, path, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: {exc}") from exc
        except (OSError, UnicodeDecodeError, ValueError, http.client.HTTPException) as exc:
            # F6-306: same wrap as _call
            if method == "GET" and _retry:
                time.sleep(1)
                return self._call_text(method, path, _retry=False)
            raise ForgeError(f"{self.name} {method} {path}: {exc}") from exc

    # Subclass responsibilities -------------------------------------------
    def list_open_prs(self, repo: str) -> list[PullRequest]:  # pragma: no cover - interface
        raise NotImplementedError

    def list_merged_prs(self, repo: str, since_iso: str) -> list[PullRequest]:  # pragma: no cover - interface
        """PRs merged AFTER since_iso (exclusive), oldest first. The post-merge
        sweep's discovery mechanism — a merged PR is invisible to list_open_prs."""
        raise NotImplementedError

    bot_login: str = "fl4write[bot]"

    def _paginated(
        self,
        path: str,
        page_size: int,
        max_pages: int = 10,
        *,
        stop_before: datetime | None = None,
    ) -> list[dict]:
        """Page through until a short page (finding 6: PRs/comments past
        page one must not be invisible).

        When ``stop_before`` is provided on descending-by-updated_at listings
        (closed PR sweeps), stop cleanly once a full page is proven
        monotonically descending by ``updated_at`` and its final row is
        strictly older than ``stop_before``. Avoids tripping the 10-page cap
        on mature repos (>500 historical closed PRs such as KyaniteLabs/liminal)
        while staying fail-closed whenever >500 PRs actually updated inside the
        window or page ordering cannot be proven.
        """
        out: list[dict] = []
        for page in range(1, max_pages + 1):
            batch = self._call(
                "GET", f"{path}{'&' if '?' in path else '?'}page={page}&{self.page_size_param}={page_size}"
            )
            if not isinstance(batch, list):
                raise ForgeError(f"paginated {path}: unexpected shape")
            out.extend(batch)
            if len(batch) < page_size:
                break
            if stop_before is not None and batch:
                updated = [
                    _parse_iso(r.get("updated_at"))
                    if isinstance(r, dict) and isinstance(r.get("updated_at"), str)
                    else None
                    for r in batch
                ]
                stamps = [ts for ts in updated if ts is not None]
                if (
                    len(stamps) == len(updated)
                    and all(stamps[i] >= stamps[i + 1] for i in range(len(stamps) - 1))
                    and stamps[-1] < stop_before
                ):
                    break
        else:
            # MECE round-1 (luna F1-008): stopped at max_pages with every page
            # full — rows past the cap exist. F12-D002 (reopened): returning
            # the partial list as COMPLETE let the engine prune live PR state
            # and issue collection advance past unseen issues; capped
            # enumeration now degrades LOUD so callers hold watermarks and
            # block destructive actions
            raise ForgeError(
                f"paginated {path}: stopped at {max_pages} FULL pages "
                f"(page_size={page_size}) — enumeration incomplete, refusing "
                "the partial list")
        return out

    def reaction_summary(self, repo: str, comment_id: int) -> dict[str, dict[str, int]] | None:
        """Reactions on one of OUR comments: {content: {login: 1}} — best-effort,
        returns None when the forge/repo has the endpoint disabled."""
        try:
            rows = self._paginated(f"/repos/{repo}/issues/comments/{comment_id}/reactions", page_size=100)
        except ForgeError:
            return None
        out: dict[str, dict[str, int]] = {}
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict):
                # F11-004 (round 11, terra DOM-D, reopened F2-205): one
                # malformed row used to raise AttributeError and discard every
                # subsequent VALID acceptance reaction — undercounting metrics
                continue
            content = r.get("content")
            user = r.get("user")
            login = user.get("login") if isinstance(user, dict) else None
            if not isinstance(content, str) or not content \
                    or not isinstance(login, str) or not login:
                continue
            out.setdefault(content, {})[login] = 1
        return out

    # CI-watch surface. None everywhere = "cannot query" (the step degrades,
    # never crashes the cycle). check-runs (Actions/GHA) only in v1; commit
    # statuses API not polled.
    def head_check_runs(self, repo: str) -> tuple[str, list[dict]] | None:  # pragma: no cover - interface
        """(default-branch HEAD sha, check-run dicts) or None unqueryable."""
        raise NotImplementedError

    def get_pr_diff(self, repo: str, number: int) -> tuple[set[str], str] | None:  # pragma: no cover - interface
        """(changed-file set, unified diff text) or None when unfetchable.
        GitHub uses the gh-CLI path in cli.make_get_diff; adapters without a
        native endpoint must return None, never a fake empty diff."""
        raise NotImplementedError

    def path_exists(self, repo: str, path: str, ref: str | None = None) -> bool | None:
        """Does `path` exist at `ref` (current default branch when omitted)? True/False, or
        None when unqueryable (the retro freshness gate fails OPEN on None —
        keep the finding, a dropped real finding is worse than a stale one)."""
        from urllib.parse import quote

        try:
            endpoint = f"/repos/{repo}/contents/{quote(path, safe='')}"
            if ref is not None:
                endpoint += "?ref=" + quote(ref, safe="")
            data = self._call("GET", endpoint)
        except ForgeError as exc:
            if "HTTP 404" in str(exc):
                return False
            return None
        # F6-315: a 2xx response that is NOT a contents object (null, scalar,
        # error-shaped JSON) proves nothing — None (unqueryable), so the
        # adoption-loss alert is never suppressed by a malformed success
        if isinstance(data, dict) and ("type" in data or "content" in data or "sha" in data):
            return True
        if isinstance(data, list):
            return True  # directory listing: the path exists
        return None

    def path_is_file(self, repo: str, path: str, ref: str | None = None) -> bool | None:
        """Is `path` a FILE (not a directory) at `ref` (default branch when
        None)? The contents API answers directories with a LIST — an HTTP 200
        is not a file. Live 2026-09-03: GH Actions run-level annotations anchor
        at the workflow dir (path ".github"), and the fix lane cannot fetch a
        directory. True/False, or None when unqueryable (callers keep the
        finding on None — fail-open, a dropped real finding is worse than a
        stale one)."""
        from urllib.parse import quote

        q = f"/repos/{repo}/contents/{quote(path, safe='')}"
        if ref:
            q += f"?ref={quote(ref, safe='')}"
        try:
            data = self._call("GET", q)
        except ForgeError as exc:
            if "HTTP 404" in str(exc):
                return False
            return None
        # MECE round-1 (sol F1-004): a valid ZERO-BYTE file has empty content
        # but is still a file — judge by the base64 encoding marker, not by
        # content truthiness; directories answer with a LIST.
        if isinstance(data, dict):
            # F12-D004: content must be a real (possibly empty) string — a
            # null/numeric content value is a malformed envelope, not a file
            return data.get("encoding") == "base64" \
                and isinstance(data.get("content"), str)
        if isinstance(data, list):
            return False  # directory: queryable answer, not a file
        # F6-314: any other malformed-success payload is UNQUERYABLE (None),
        # never False — the ci_watch contract keeps findings on None
        return None

    def check_annotations(self, repo: str, check_run_id: int | str) -> list[dict] | None:
        """Annotations for one check-run: [{path, start_line, message, level}]."""
        try:
            rows = self._paginated(f"/repos/{repo}/check-runs/{check_run_id}/annotations", page_size=50)
        except ForgeError:
            return None
        out = []
        for a in rows if isinstance(rows, list) else []:
            if not isinstance(a, dict):  # MECE round-5 (luna F5-001): null /
                # non-object rows from a shape-drifted forge must degrade here,
                # not AttributeError past the adapter into the cycle
                continue
            out.append({
                "path": a.get("path") or "",
                "start_line": a.get("start_line") or a.get("line") or 0,
                "message": a.get("message") or "",
                "level": a.get("annotation_level") or "",
            })
        return out

    # Omnisweep surface (issue-backed report + tree discovery). None/False
    # everywhere = degrade (findings live in state; the report retries).
    def open_issue(self, repo: str, title: str, body: str) -> int | None:  # pragma: no cover - interface
        """Create an issue; return its number, or None when creation failed."""
        raise NotImplementedError

    def update_issue(self, repo: str, number: int, body: str) -> bool:  # pragma: no cover - interface
        """Edit an issue body in place (edit-in-place never re-notifies)."""
        raise NotImplementedError

    def list_tree_files(self, repo: str) -> tuple[list[tuple[str, int]], bool] | None:
        """([(path, size_bytes), ...], truncated) for the default-branch HEAD,
        or None when unqueryable. One recursive git-trees call; `truncated`
        flags GitHub's 100k-entry/7MB cap — the caller must ALERT on it."""
        try:
            from urllib.parse import quote

            repo_info = self._call("GET", f"/repos/{repo}")
            if not isinstance(repo_info, dict):
                return None  # F8-003: intermediate envelope validated
            # F10-D004: the branch must be a real string — a truthy non-string
            # default_branch reached urllib.parse.quote as a raw TypeError
            branch = repo_info.get("default_branch")
            if not isinstance(branch, str) or not branch:
                branch = "main"
            # MECE round-4 (M3 F4-D07): quote branch names containing path
            # chars (e.g. 'release/1.x' default branches) in URL paths
            head = self._call("GET", f"/repos/{repo}/commits/{quote(branch, safe='')}")
            if not isinstance(head, dict):
                return None  # F8-003: commit envelope validated
            sha = head.get("sha")
            # Round-4 hunt: non-string SHAs flowed into URLs/anchors.
            if not isinstance(sha, str) or not sha:
                return None
            tree = self._call("GET", f"/repos/{repo}/git/trees/{sha}?recursive=1")
            if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
                # F6-309: response-level shape validation
                raise ForgeError(f"{self.name} tree response shape drift on {repo}")
            # MECE round-5 (luna F5-002): malformed (non-object) tree entries
            # must degrade — never AttributeError past the adapter into the
            # cycle. F6-309: sizes coerce-or-drop per row.
            files = []
            listing_truncated = bool(tree.get("truncated"))
            for e in tree.get("tree") or []:
                if not isinstance(e, dict):
                    # F14-D009: garbage rows are invisible files — the
                    # listing is untrustworthy, mark truncated
                    listing_truncated = True
                    continue
                if e.get("type") != "blob":
                    continue
                # F11-001 (round 11, terra DOM-D, reopened F10-C003): rows must
                # NOT be coerced into validity — {path:0,size:true} used to
                # become ('',1) and let a malformed listing certify COMPLETE.
                path = e.get("path")
                size = e.get("size")
                if not isinstance(path, str) or not path \
                        or isinstance(size, bool) or not isinstance(size, int) \
                        or size < 0:
                    listing_truncated = True  # malformed row = untrustworthy
                    continue
                files.append((path, size))
            return files, listing_truncated
        except ForgeError:
            return None

    def get_file(self, repo: str, path: str, ref: str) -> str | None:
        """File content at an exact ref, or None when unfetchable. Refuses
        non-base64/empty responses (the >1MB vacuous-premise law — the model
        must never 'review' or fix an empty file it didn't get)."""
        import base64
        import binascii
        from urllib.parse import quote

        try:
            data = self._call("GET", f"/repos/{repo}/contents/{quote(path, safe='')}?ref={quote(ref, safe='')}")
        except ForgeError:
            return None
        # F10-D005 (luna-max DOM-D, reopened F9-D001): a successful LIST or
        # scalar payload is NOT a contents envelope — .get() on it used to
        # raise raw AttributeError out of the adapter
        if not isinstance(data, dict):
            return None
        # F14-D017: content must be a real string before normalization —
        # int/list/dict contents raised raw AttributeError on .split()
        if data.get("encoding") != "base64" \
                or not isinstance(data.get("content"), str) \
                or not data.get("content"):
            return None
        try:
            # MECE round-1 (sol F1-003): validate=True rejects lenient garbage
            # that would decode to b"" or partial bytes (binascii.Error too).
            # F11-002 (round 11, terra DOM-D, reopened F8-001): line-wrapped
            # base64 is legitimate API content — compact whitespace BEFORE the
            # strict decode (executor does the same on patch content).
            # F13-D004 (reopened F1-024): whitespace-ONLY content compacts to
            # b'' — an empty payload must read as unfetchable (None), never
            # become a real file the model 'reviews'
            compact = "".join(data["content"].split())
            raw = base64.b64decode(compact, validate=True)
            if not raw:
                return None
            return raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return None

    def get_persistent_comment(self, repo: str, number: int) -> tuple[int, str] | None:  # id, body  # pragma: no cover
        raise NotImplementedError

    def _row_pr(self, repo: str, p: dict) -> PullRequest | None:
        """ONE shared translation + guard for adapter PR rows (F10-D001/D002,
        luna-max DOM-D, reopened F7-D004): typed scalars are validated BEFORE
        construction — a numeric head.sha, non-string title/body/author, or a
        boolean number must skip THIS row, never abort the page translation
        and never let pydantic coerce a fabricated identity (bool -> PR #1,
        123 -> head_sha '123'). Returns None for a malformed row."""
        # F10-D002: raw positive non-bool integer only
        n = p.get("number")
        if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
            return None
        head_raw, user_raw = p.get("head"), p.get("user")
        head = head_raw if isinstance(head_raw, dict) else None
        head_sha = head.get("sha") if head else None
        title, body = p.get("title"), p.get("body")
        user = user_raw if isinstance(user_raw, dict) else {}
        login = user.get("login")
        if head is None or not isinstance(head_sha, str) or not head_sha \
                or not isinstance(title, (str, type(None))) \
                or not isinstance(body, (str, type(None))) \
                or not isinstance(login, (str, type(None))):
            return None
        head_repo_raw = head.get("repo")
        head_repo = head_repo_raw.get("full_name") if isinstance(head_repo_raw, dict) else None
        # Fail closed on missing/deleted head.repo (GitHub/Forgejo set head.repo=null
        # when a fork author deletes their fork): unknown origin is treated as a fork.
        is_fork = not (isinstance(head_repo, str) and head_repo.casefold() == repo.casefold())
        try:
            return PullRequest(
                forge=self.name,
                number=n,
                repo=repo,
                title=title or "",
                body=body or "",
                head_sha=head_sha,
                is_fork=is_fork,
                author=login or "",
                is_bot_author=str(user.get("type", "")).lower() == "bot",
                merged_at=p.get("merged_at") or "",
            )
        except Exception as exc:  # noqa: BLE001 — pydantic rejection of a
            # still-odd row degrades THIS row; the listing survives
            log.warning("%s PR row rejected (%s): %s", self.name, exc, _log_row(self.name, "", p))
            return None

    def create_comment(self, repo: str, number: int, body: str) -> int:  # pragma: no cover
        raise NotImplementedError

    def update_comment(self, repo: str, number: int, comment_id: int, body: str) -> None:  # pragma: no cover
        raise NotImplementedError


class GitHubAdapter(ForgeAdapter):
    name = "github"
    supports_fork_ci_approval = True

    def list_open_prs(self, repo: str) -> list[PullRequest]:
        data = self._paginated(f"/repos/{repo}/pulls?state=open", page_size=50)
        prs = []
        self._pr_rows_dropped = 0
        for p in data:
            if not isinstance(p, dict):  # F7-D004/F10-D001: one bad row never
                self._pr_rows_dropped += 1
                continue  # kills the page translation (log-loud below)
            pr = self._row_pr(repo, p)
            if pr is None:
                log.warning(_log_row(self.name, "open-pr row malformed (skipped)", p))
                self._pr_rows_dropped += 1
                continue
            prs.append(pr)
        # F14-D007: malformed rows were discarded — the enumeration is
        # INCOMPLETE; returning a filtered list as complete lets the engine
        # prune live state or advance watermarks past unseen rows
        if getattr(self, "_pr_rows_dropped", 0):
            raise ForgeError(
                f"{self.name} list_open_prs on {repo}: listing incomplete "
                f"({self._pr_rows_dropped} malformed row(s) dropped)")
        return prs

    def list_merged_prs(self, repo: str, since_iso: str) -> list[PullRequest]:
        # state=closed includes unmerged (closed-without-merge) PRs: filter on
        # merged_at. sort=updated&direction=desc keeps freshly-touched PRs
        # first so _paginated stops once updated_at crosses below since.
        since = _parse_iso(since_iso)
        path = f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc"
        if since is not None and getattr(self._paginated, "__func__", None) is ForgeAdapter._paginated:
            data = self._paginated(path, page_size=50, stop_before=since)
        else:
            data = self._paginated(path, page_size=50)
        dated: list[tuple[datetime, PullRequest]] = []
        self._pr_rows_dropped = 0
        for p in data:
            if not isinstance(p, dict):  # F7-D004: row guard
                self._pr_rows_dropped = getattr(self, "_pr_rows_dropped", 0) + 1
                continue
            merged_raw = p.get("merged_at")
            if not isinstance(merged_raw, str) or not merged_raw:
                continue  # F10-D001: a non-string merged_at is unusable
            merged = _parse_iso(merged_raw)
            if merged is None:
                # F11-003 (round 11, terra DOM-D): an unparseable merged_at is
                # not a merge event — translating it would let a malformed row
                # into the post-merge review lane
                log.warning(_log_row(self.name, "merged-pr row malformed (skipped)", p))
                continue
            # STRICT less-than: PRs merged in the SAME second as the watermark
            # stay visible. Bulk waves merge same-second; if the per-cycle cap
            # splits such a pair, the deferred sibling must remain listable —
            # already-terminal ones are skipped free by the head-SHA guard.
            if since is not None and merged is not None and merged < since:
                continue
            pr = self._row_pr(repo, p)
            if pr is None:
                log.warning(_log_row(self.name, "merged-pr row malformed (skipped)", p))
                self._pr_rows_dropped += 1
                continue
            dated.append((merged, pr))
        # oldest instant first (stable: same-instant rows keep listing order);
        # merged is _parse_iso(pr.merged_at), already validated non-None
        dated.sort(key=lambda row: row[0])
        prs = [pr for _, pr in dated]
        # F14-D007: malformed rows were discarded — the enumeration is
        # INCOMPLETE; returning a filtered list as complete lets the engine
        # prune live state or advance watermarks past unseen rows
        if getattr(self, "_pr_rows_dropped", 0):
            raise ForgeError(
                f"{self.name} list_merged_prs on {repo}: listing incomplete "
                f"({self._pr_rows_dropped} malformed row(s) dropped)")
        return prs

    def get_persistent_comment(self, repo: str, number: int) -> tuple[int, str] | None:
        # max_pages=100: our persistent comment must stay findable even on
        # pathological PRs (MECE round-4 M3 F4-D01: the 10-page default made
        # it invisible past 1000 comments → duplicate post). Cost is zero on
        # normal PRs — the loop stops at the first short page.
        for c in self._paginated(
            f"/repos/{repo}/issues/{number}/comments", page_size=100, max_pages=100
        ):
            if not isinstance(c, dict):  # F6-312: row-shape guard
                continue
            cid = c.get("id")
            cbody = c.get("body")
            cuser = c.get("user")
            clogin = cuser.get("login") if isinstance(cuser, dict) else None
            # F14-D008: an OWN marked comment with an unusable id is
            # UNCERTAIN, never absence — the engine used to create a duplicate
            if isinstance(cbody, str) and isinstance(clogin, str) \
                    and any(prefix in cbody for prefix in renderer.LEGACY_MARKER_PREFIXES) \
                    and is_own_identity(clogin, self.bot_login) \
                    and (isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0):
                raise ForgeError(
                    f"{self.name} comment on {repo}#{number}: own marker with "
                    "unusable id — refusing (at-most-once)")
            if not isinstance(cid, int) or isinstance(cid, bool) or cid <= 0 \
                    or not isinstance(cbody, str) \
                    or not isinstance(clogin, str):
                # F7-D005: rows need usable identity fields before marker
                # matching — malformed forge content never escapes
                log.warning(_log_row(self.name, "comment row malformed (skipped)", c))
                continue
            body = cbody
            author = clogin.lower()
            # Marker substring alone is hijackable by any commenter (review
            # finding 2): require BOTH marker and our own authorship.
            if any(prefix in body for prefix in renderer.LEGACY_MARKER_PREFIXES) and is_own_identity(
                author, self.bot_login
            ):
                return cid, body
        return None

    def create_comment(self, repo: str, number: int, body: str) -> int:
        resp = self._call("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
        _cid = resp.get("id") if isinstance(resp, dict) else None
        if not isinstance(_cid, int) or isinstance(_cid, bool) or _cid <= 0:
            # F6-313/F9-D003: an absent/null/bool/zero id is an UNCERTAIN side
            # effect — refuse (ForgeError defers the PR; at-most-once wins)
            raise ForgeError(f"{self.name} POST comment {repo}#{number}: no usable id in response")
        return _cid

    def update_comment(self, repo: str, number: int, comment_id: int, body: str) -> None:
        self._call("PATCH", f"/repos/{repo}/issues/comments/{comment_id}", {"body": body})

    def head_check_runs(self, repo: str) -> tuple[str, list[dict]] | None:
        try:
            from urllib.parse import quote

            repo_info = self._call("GET", f"/repos/{repo}")
            if not isinstance(repo_info, dict):
                return None  # F8-003: repo envelope validated
            # F10-D004: typed default_branch (non-string truthy = main)
            branch = repo_info.get("default_branch")
            if not isinstance(branch, str) or not branch:
                branch = "main"
            head = self._call("GET", f"/repos/{repo}/commits/{quote(branch, safe='')}")
            if not isinstance(head, dict):
                return None  # F8-003: commit envelope validated
            sha = head.get("sha")
            # Round-4 hunt: same untyped-passthrough class as the Forgejo
            # head_sha lane — int/bool SHAs flowed into anchors/URLs.
            if not isinstance(sha, str) or not sha:
                return None
            page = 1
            check_runs: list[dict] = []
            while True:  # MECE round-3 (terra F3-001): failures beyond the
                # default page were invisible — ci_watch could call a red HEAD
                # clean
                if page > _CHECK_RUN_PAGE_CAP:  # MECE round-4 (M3 F4-D08):
                    # bounded pages — a misbehaving server must not spin the
                    # cycle forever. F13-D003: capped evidence is INCOMPLETE —
                    # returning the partial prefix let ci_watch certify a
                    # potentially-red HEAD clean; degrade to None instead
                    import logging as _log
                    _log.getLogger("fl4write.forges").warning(
                        "head_check_runs %s: >%d full pages — capped (None)",
                        repo, _CHECK_RUN_PAGE_CAP)
                    return None
                runs = self._call(
                    "GET",
                    f"/repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}")
                if not isinstance(runs, dict):
                    # F6-308: non-mapping envelope -> cannot trust the page
                    raise ForgeError(f"{self.name} check-runs shape drift on {repo}")
                _cr = runs.get("check_runs")
                if not isinstance(_cr, list):
                    raise ForgeError(f"{self.name} check_runs not a list on {repo}")
                batch = list(_cr)
                if not all(isinstance(c, dict) for c in batch):
                    # F14-D010: malformed check-run rows make the page
                    # untrustworthy — partial results can certify green
                    raise ForgeError(f"{self.name} check-runs rows malformed on {repo}")
                check_runs += batch
                if len(batch) < 100:
                    break
                page += 1
            return sha, check_runs
        except ForgeError:
            return None

    def head_sha(self, repo: str) -> str | None:
        """Default-branch HEAD commit sha (parity with ForgejoAdapter)."""
        try:
            from urllib.parse import quote
            ri = self._call("GET", f"/repos/{repo}")
            if not isinstance(ri, dict):
                return None
            b = ri.get("default_branch")
            if not isinstance(b, str) or not b:
                b = "main"
            h = self._call("GET", f"/repos/{repo}/commits/{quote(b, safe='')}")
            sha = h.get("sha") if isinstance(h, dict) else None
            return sha if isinstance(sha, str) and sha else None
        except ForgeError:
            return None

    def open_issue(self, repo: str, title: str, body: str) -> int | None:
        try:
            resp = self._call("POST", f"/repos/{repo}/issues", {"title": title, "body": body})
        except ForgeError:
            return None
        # F7-D006: key presence is not a usable identifier — {'number': null}
        # must read as an UNCERTAIN write (None -> caller retries), never a
        # false success that later mints duplicate audit issues
        if not isinstance(resp, dict):
            return None
        n = resp.get("number")
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            return None  # F9-D004: True == 1 must never read as an issue id
        return n

    def update_issue(self, repo: str, number: int, body: str) -> bool:
        try:
            self._call("PATCH", f"/repos/{repo}/issues/{number}", {"body": body})
            return True
        except ForgeError:
            return False


class ForgejoAdapter(ForgeAdapter):
    """Forgejo/Gitea share the v1 API shape; differences degrade to prose."""

    name = "forgejo"
    supports_fork_ci_approval = False
    # MECE round-1 (sol F1-001): Gitea/Forgejo pagination param is `limit`,
    # not `per_page` — the inherited value was silently ignored by the server,
    # capping every Forgejo list at the server default page size.
    page_size_param = "limit"

    def list_open_prs(self, repo: str) -> list[PullRequest]:
        data = self._paginated(f"/repos/{repo}/pulls?state=open", page_size=50)
        prs = []
        self._pr_rows_dropped = 0
        for p in data:
            if not isinstance(p, dict):  # F7-D004: row guard
                self._pr_rows_dropped = getattr(self, "_pr_rows_dropped", 0) + 1
                continue
            pr = self._row_pr(repo, p)
            if pr is None:
                log.warning(_log_row(self.name, "open-pr row malformed (skipped)", p))
                self._pr_rows_dropped += 1
                continue
            prs.append(pr)
        # F14-D007: malformed rows were discarded — the enumeration is
        # INCOMPLETE; returning a filtered list as complete lets the engine
        # prune live state or advance watermarks past unseen rows
        if getattr(self, "_pr_rows_dropped", 0):
            raise ForgeError(
                f"{self.name} list_open_prs on {repo}: listing incomplete "
                f"({self._pr_rows_dropped} malformed row(s) dropped)")
        return prs

    def list_merged_prs(self, repo: str, since_iso: str) -> list[PullRequest]:
        # Forgejo/Gitea: closed pulls carry `merged` + `merged_at`;
        # sort=recentupdate returns newest updated_at first so _paginated
        # stops cleanly past since instead of tripping the 10-page cap on
        # high-history repos (e.g. KyaniteLabs/liminal).
        since = _parse_iso(since_iso)
        path = f"/repos/{repo}/pulls?state=closed&sort=recentupdate"
        if since is not None and getattr(self._paginated, "__func__", None) is ForgeAdapter._paginated:
            data = self._paginated(path, page_size=50, stop_before=since)
        else:
            data = self._paginated(path, page_size=50)
        dated: list[tuple[datetime, PullRequest]] = []
        self._pr_rows_dropped = 0
        for p in data:
            if not isinstance(p, dict):  # F8-004: per-row guard like GitHub
                self._pr_rows_dropped = getattr(self, "_pr_rows_dropped", 0) + 1
                continue
            merged_raw = p.get("merged_at")
            if (not isinstance(merged_raw, str) or not merged_raw
                    or p.get("merged") is not True):
                continue  # F11-003: truthy 'merged' strings are not merges
            merged = _parse_iso(merged_raw)
            if merged is None:
                # F11-003: an unparseable timestamp is not a merge event
                log.warning(_log_row(self.name, "merged-pr row malformed (skipped)", p))
                continue
            # STRICT less-than: PRs merged in the SAME second as the watermark
            # stay visible. Bulk waves merge same-second; if the per-cycle cap
            # splits such a pair, the deferred sibling must remain listable —
            # already-terminal ones are skipped free by the head-SHA guard.
            if since is not None and merged is not None and merged < since:
                continue
            pr = self._row_pr(repo, p)
            if pr is None:
                log.warning(_log_row(self.name, "merged-pr row malformed (skipped)", p))
                self._pr_rows_dropped += 1
                continue
            dated.append((merged, pr))
        dated.sort(key=lambda row: row[0])  # oldest instant first (stable)
        prs = [pr for _, pr in dated]
        # F14-D007: malformed rows were discarded — the enumeration is
        # INCOMPLETE; returning a filtered list as complete lets the engine
        # prune live state or advance watermarks past unseen rows
        if getattr(self, "_pr_rows_dropped", 0):
            raise ForgeError(
                f"{self.name} list_merged_prs on {repo}: listing incomplete "
                f"({self._pr_rows_dropped} malformed row(s) dropped)")
        return prs

    def get_persistent_comment(self, repo: str, number: int) -> tuple[int, str] | None:
        # max_pages=100 (MECE round-4 M3 F4-D01): see GitHub variant — a
        # persistent comment past page 10 must stay findable, never double-post
        for c in self._paginated(
            f"/repos/{repo}/issues/{number}/comments", page_size=50, max_pages=100
        ):
            if not isinstance(c, dict):  # F6-312: row-shape guard
                continue
            cid = c.get("id")
            cbody = c.get("body")
            cuser = c.get("user")
            clogin = cuser.get("login") if isinstance(cuser, dict) else None
            # F14-D008: an OWN marked comment with an unusable id is
            # UNCERTAIN, never absence — the engine used to create a duplicate
            if isinstance(cbody, str) and isinstance(clogin, str) \
                    and any(prefix in cbody for prefix in renderer.LEGACY_MARKER_PREFIXES) \
                    and is_own_identity(clogin, self.bot_login) \
                    and (isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0):
                raise ForgeError(
                    f"{self.name} comment on {repo}#{number}: own marker with "
                    "unusable id — refusing (at-most-once)")
            if not isinstance(cid, int) or isinstance(cid, bool) or cid <= 0 \
                    or not isinstance(cbody, str) \
                    or not isinstance(clogin, str):
                # F7-D005: rows need usable identity fields before marker
                # matching — malformed forge content never escapes
                log.warning(_log_row(self.name, "comment row malformed (skipped)", c))
                continue
            body = cbody
            author = clogin.lower()
            if any(prefix in body for prefix in renderer.LEGACY_MARKER_PREFIXES) and is_own_identity(
                author, self.bot_login
            ):
                return cid, body
        return None

    def create_comment(self, repo: str, number: int, body: str) -> int:
        resp = self._call("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
        _cid = resp.get("id") if isinstance(resp, dict) else None
        if not isinstance(_cid, int) or isinstance(_cid, bool) or _cid <= 0:
            # F6-313/F9-D003: uncertain write — no usable id: degrade
            raise ForgeError(f"{self.name} POST comment {repo}#{number}: no usable id in response")
        return _cid

    def update_comment(self, repo: str, number: int, comment_id: int, body: str) -> None:
        self._call("PATCH", f"/repos/{repo}/issues/comments/{comment_id}", {"body": body})

    def head_check_runs(self, repo: str) -> tuple[str, list[dict]] | None:
        return None  # v1: check-runs (GHA) only; Forgejo commit statuses unsupported

    def head_sha(self, repo: str) -> str | None:
        """Default-branch HEAD commit sha (F11-C005): Forgejo has no
        check-runs, but the omnisweep anchor needs SOME content identity or
        same-size edits pass undetected and a multi-cycle sweep gets certified
        unanchored. None when unqueryable (sweep defers, never guesses)."""
        try:
            from urllib.parse import quote
            ri = self._call("GET", f"/repos/{repo}")
            if not isinstance(ri, dict):
                return None
            b = ri.get("default_branch")
            if not isinstance(b, str) or not b:
                b = "main"
            h = self._call("GET", f"/repos/{repo}/commits/{quote(b, safe='')}")
            # Zero-findings review: non-string SHAs (int/bool from a
            # shape-drifted forge) flowed into sweep anchors and URLs via
            # f-string — the GitHub lane type-checks; so does this one now.
            sha = h.get("sha") if isinstance(h, dict) else None
            return sha if isinstance(sha, str) and sha else None
        except ForgeError:
            return None

    def list_tree_files(self, repo: str) -> tuple[list[tuple[str, int]], bool] | None:
        """Forgejo variant: Gitea's ?recursive=true TRUNCATES at 1000 entries
        (live-caught on KyaniteLabs/liminal: 862 of a much larger tree) and
        Gitea accepts a branch NAME in the trees path — so walk manually:
        root non-recursive, then per-subtree descent. Complete at any size."""
        try:
            from urllib.parse import quote

            repo_info = self._call("GET", f"/repos/{repo}")
            if not isinstance(repo_info, dict):
                # F7-D003: the repo envelope is an intermediate contract too
                return None
            # F10-D004: typed default_branch (non-string truthy = main)
            branch = repo_info.get("default_branch")
            if not isinstance(branch, str) or not branch:
                branch = "main"
            # MECE round-4 (M3 F4-D07): a default branch containing '/' or
            # other path chars must not corrupt the trees URL — quote the name
            branch_q = quote(branch, safe="")
            out: list[tuple[str, int]] = []
            truncated = False
            fetch_budget = 2000  # F6-311: bounded API walk

            def add_blob(e: dict, prefix: str) -> None:
                nonlocal truncated
                # F7-D003: one coerce-or-drop helper for EVERY blob row (root
                # and subtree) — nonnumeric sizes never ValueError a cycle.
                # F11-001: rows are validated BEFORE coercion — a malformed
                # row marks the listing truncated (completion-blocked), it
                # never masquerades as a valid (path, size) pair.
                if len(out) >= 500_000:
                    truncated = True
                    return
                path = e.get("path")
                size = e.get("size")
                if not isinstance(path, str) or not path \
                        or isinstance(size, bool) or not isinstance(size, int) \
                        or size < 0:
                    truncated = True
                    return
                out.append((prefix + path, size))

            root = self._call("GET", f"/repos/{repo}/git/trees/{branch_q}")
            if not isinstance(root, dict) or not isinstance(root.get("tree"), list):
                # F6-310: malformed/truncated ROOT response -> truncated,
                # never a silent partial tree
                return out, True
            if root.get("truncated"):
                truncated = True

            # F7-D001: iterative worklist — deep acyclic trees used to hit
            # Python's recursion limit before the old call guard fired.
            # F7-D002: cycle detection is ANCESTRY-only (explicit frames keep
            # every open ancestor on_stack) — a content-addressed subtree
            # shared by two prefixes is legitimate and replays from the cache
            # under every prefix; only an ancestor reference truncates.
            tree_cache: dict[str, list] = {}
            _push_budget = 200_000
            on_stack: set[str] = set()
            # (sha, prefix, entries) frames and (EXIT, sha) markers
            stack: list[tuple[str, str, list] | tuple[str, str]] = []

            def entries_of(sha: str) -> list:
                nonlocal truncated, fetch_budget
                if sha in tree_cache:
                    return tree_cache[sha]
                if fetch_budget <= 0:
                    truncated = True
                    return []
                t = self._call("GET", f"/repos/{repo}/git/trees/{sha}")
                fetch_budget -= 1
                if not isinstance(t, dict) or not isinstance(t.get("tree"), list):
                    truncated = True
                    tree_cache[sha] = []
                    return []
                if t.get("truncated"):
                    truncated = True
                # F14-D009: keep RAW rows — a premature dict-filter here hid
                # garbage from the row guards below (which mark truncated)
                tree_cache[sha] = list(t.get("tree") or [])
                return tree_cache[sha]

            def push_task(sha: str, prefix: str) -> None:
                nonlocal _push_budget, truncated
                if sha in on_stack:
                    truncated = True  # ancestry cycle
                    return
                if _push_budget <= 0:
                    truncated = True
                    return
                _push_budget -= 1
                stack.append((sha, prefix, entries_of(sha)))

            for e in root.get("tree") or []:
                if not isinstance(e, dict):
                    truncated = True  # F13-D002: garbage root rows
                    continue
                if e.get("type") == "blob":
                    add_blob(e, "")
                elif e.get("type") == "tree":
                    # F12-D001: a subtree row without a usable sha hides every
                    # file beneath it — drop it ONLY with a truncation mark
                    sha = e.get("sha")
                    tpath = e.get("path")
                    if not isinstance(sha, str) or not sha or not isinstance(tpath, str) or not tpath:
                        truncated = True
                        continue
                    push_task(sha, tpath + "/")
            while stack:
                item = stack.pop()
                # discriminate by arity, not by a sha value a forge controls
                if len(item) == 2:
                    # F8-002: ancestors stay on_stack until ALL descendants
                    # finished (EXIT marker below the children we pushed)
                    on_stack.discard(item[1])
                    continue
                sha, prefix, entries = item
                on_stack.add(sha)
                stack.append(("\x00exit", sha))
                for e in entries:
                    if not isinstance(e, dict):
                        truncated = True  # F13-D002: garbage descendant rows
                        continue
                    if e.get("type") == "blob":
                        add_blob(e, prefix)
                    elif e.get("type") == "tree":
                        sha = e.get("sha")
                        tpath = e.get("path")
                        if not isinstance(sha, str) or not sha or not isinstance(tpath, str) or not tpath:
                            truncated = True  # F12-D001: subtree w/o a sha or path
                            continue
                        push_task(sha, prefix + tpath + "/")
            return out, truncated
        except ForgeError:
            return None

    def open_issue(self, repo: str, title: str, body: str) -> int | None:
        try:
            resp = self._call("POST", f"/repos/{repo}/issues", {"title": title, "body": body})
        except ForgeError:
            return None
        # F7-D006: key presence is not a usable identifier — {'number': null}
        # must read as an UNCERTAIN write (None -> caller retries), never a
        # false success that later mints duplicate audit issues
        if not isinstance(resp, dict):
            return None
        n = resp.get("number")
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            return None  # F9-D004: True == 1 must never read as an issue id
        return n

    def update_issue(self, repo: str, number: int, body: str) -> bool:
        try:
            self._call("PATCH", f"/repos/{repo}/issues/{number}", {"body": body})
            return True
        except ForgeError:
            return False

    def get_pr_diff(self, repo: str, number: int) -> tuple[set[str], str] | None:
        """(changed-file set, unified diff text) or None when unfetchable.
        Gitea/Forgejo native: the .diff endpoint (probe-verified live on
        git.kyanitelabs.tech, 2026-09-01). Non-diff payloads return None —
        an error page must never masquerade as an empty diff (LEARNINGS #3)."""
        try:
            raw = self._call_text("GET", f"/repos/{repo}/pulls/{number}.diff")
        except ForgeError:
            return None
        if not raw or not raw.startswith("diff --git"):
            return None
        # Shared complete-block destination parsing handles rename ambiguity
        # and Git's quoted paths consistently with analyzer grounding.
        from .diff_texts import _diff_path_texts
        files = set(_diff_path_texts(raw))
        if not files:
            files = set(re.findall(r"^\+\+\+ b/(.+)$", raw, re.MULTILINE))
        if not files:
            return None
        return files, raw



def adapter_for(binding: ForgeBinding) -> ForgeAdapter:
    """Fail-loud adapter selection — unknown forge names abort the cycle."""
    # The binding's api_base distinguishes github.com vs a Forgejo host.
    # (F7-D007: hostname equality, never substring.)
    if _is_github_base(binding.api_base):
        return GitHubAdapter(binding)
    return ForgejoAdapter(binding)
