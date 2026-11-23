"""Listing translation for the forge adapters (split out of forges.py).

Tree discovery for both adapters (GitHub's one recursive git-trees call and
the Forgejo manual, cycle-safe descent) plus the Forgejo/Gitea PR and
persistent-comment row translation. Every function takes the adapter and calls
``adapter._call`` / ``adapter._paginated`` at call time, so instance-level
fakes keep applying. ``forges`` imports this module lazily inside the adapter
methods, so there is no import cycle.
"""

from __future__ import annotations

import logging
from datetime import datetime
from urllib.parse import quote

from . import renderer
from .forges import ForgeAdapter, ForgeError, _log_row, is_own_identity
from .models import PullRequest
from .timestamps import parse_iso as _parse_iso

log = logging.getLogger("fl4write.forges")

TreeListing = tuple[list[tuple[str, int]], bool]


def recursive_tree_files(adapter: ForgeAdapter, repo: str) -> TreeListing | None:
    """([(path, size_bytes), ...], truncated) for the default-branch HEAD,
    or None when unqueryable. One recursive git-trees call; `truncated`
    flags GitHub's 100k-entry/7MB cap — the caller must ALERT on it."""
    try:
        repo_info = adapter._call("GET", f"/repos/{repo}")
        if not isinstance(repo_info, dict):
            return None  # F8-003: intermediate envelope validated
        # F10-D004: the branch must be a real string — a truthy non-string
        # default_branch reached urllib.parse.quote as a raw TypeError
        branch = repo_info.get("default_branch")
        if not isinstance(branch, str) or not branch:
            branch = "main"
        # MECE round-4 (M3 F4-D07): quote branch names containing path
        # chars (e.g. 'release/1.x' default branches) in URL paths
        head = adapter._call("GET", f"/repos/{repo}/commits/{quote(branch, safe='')}")
        if not isinstance(head, dict):
            return None  # F8-003: commit envelope validated
        sha = head.get("sha")
        # Round-4 hunt: non-string SHAs flowed into URLs/anchors.
        if not isinstance(sha, str) or not sha:
            return None
        tree = adapter._call("GET", f"/repos/{repo}/git/trees/{sha}?recursive=1")
        if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
            # F6-309: response-level shape validation
            raise ForgeError(f"{adapter.name} tree response shape drift on {repo}")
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


def forgejo_tree_files(adapter: ForgeAdapter, repo: str) -> TreeListing | None:
    """Forgejo variant: Gitea's ?recursive=true TRUNCATES at 1000 entries
    (live-caught on KyaniteLabs/liminal: 862 of a much larger tree) and
    Gitea accepts a branch NAME in the trees path — so walk manually:
    root non-recursive, then per-subtree descent. Complete at any size."""
    try:
        repo_info = adapter._call("GET", f"/repos/{repo}")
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
        root = adapter._call("GET", f"/repos/{repo}/git/trees/{branch_q}")
        if not isinstance(root, dict) or not isinstance(root.get("tree"), list):
            # F6-310: malformed/truncated ROOT response -> truncated,
            # never a silent partial tree
            return [], True
        walk = _ForgejoTreeWalk(adapter, repo)
        if root.get("truncated"):
            walk.truncated = True
        return walk.run(root.get("tree") or [])
    except ForgeError:
        return None


class _ForgejoTreeWalk:
    """Iterative, bounded descent below the root tree.

    F7-D001: iterative worklist — deep acyclic trees used to hit Python's
    recursion limit before the old call guard fired.
    F7-D002: cycle detection is ANCESTRY-only (explicit frames keep every
    open ancestor on_stack) — a content-addressed subtree shared by two
    prefixes is legitimate and replays from the cache under every prefix;
    only an ancestor reference truncates.
    """

    _FILE_CAP = 500_000

    def __init__(self, adapter: ForgeAdapter, repo: str) -> None:
        self.adapter = adapter
        self.repo = repo
        self.out: list[tuple[str, int]] = []
        self.truncated = False
        self.fetch_budget = 2000  # F6-311: bounded API walk
        self.push_budget = 200_000
        self.tree_cache: dict[str, list] = {}
        self.on_stack: set[str] = set()
        # (sha, prefix, entries) frames and (EXIT, sha) markers
        self.stack: list[tuple[str, str, list] | tuple[str, str]] = []

    def run(self, root_entries: list) -> TreeListing:
        self.visit(root_entries, "")
        while self.stack:
            item = self.stack.pop()
            # discriminate by arity, not by a sha value a forge controls
            if len(item) == 2:
                # F8-002: ancestors stay on_stack until ALL descendants
                # finished (EXIT marker below the children we pushed)
                self.on_stack.discard(item[1])
                continue
            sha, prefix, entries = item
            self.on_stack.add(sha)
            self.stack.append(("\x00exit", sha))
            self.visit(entries, prefix)
        return self.out, self.truncated

    def visit(self, entries: list, prefix: str) -> None:
        """Record every blob row and queue every subtree row of one tree."""
        for e in entries:
            if not isinstance(e, dict):
                self.truncated = True  # F13-D002: garbage root/descendant rows
                continue
            if e.get("type") == "blob":
                self.add_blob(e, prefix)
            elif e.get("type") == "tree":
                # F12-D001: a subtree row without a usable sha hides every
                # file beneath it — drop it ONLY with a truncation mark
                sha = e.get("sha")
                tpath = e.get("path")
                if not isinstance(sha, str) or not sha or not isinstance(tpath, str) or not tpath:
                    self.truncated = True
                    continue
                self.push_task(sha, prefix + tpath + "/")

    def add_blob(self, e: dict, prefix: str) -> None:
        # F7-D003: one coerce-or-drop helper for EVERY blob row (root
        # and subtree) — nonnumeric sizes never ValueError a cycle.
        # F11-001: rows are validated BEFORE coercion — a malformed
        # row marks the listing truncated (completion-blocked), it
        # never masquerades as a valid (path, size) pair.
        if len(self.out) >= self._FILE_CAP:
            self.truncated = True
            return
        path = e.get("path")
        size = e.get("size")
        if not isinstance(path, str) or not path \
                or isinstance(size, bool) or not isinstance(size, int) \
                or size < 0:
            self.truncated = True
            return
        self.out.append((prefix + path, size))

    def entries_of(self, sha: str) -> list:
        if sha in self.tree_cache:
            return self.tree_cache[sha]
        if self.fetch_budget <= 0:
            self.truncated = True
            return []
        t = self.adapter._call("GET", f"/repos/{self.repo}/git/trees/{sha}")
        self.fetch_budget -= 1
        if not isinstance(t, dict) or not isinstance(t.get("tree"), list):
            self.truncated = True
            self.tree_cache[sha] = []
            return []
        if t.get("truncated"):
            self.truncated = True
        # F14-D009: keep RAW rows — a premature dict-filter here hid
        # garbage from the row guards below (which mark truncated)
        self.tree_cache[sha] = list(t.get("tree") or [])
        return self.tree_cache[sha]

    def push_task(self, sha: str, prefix: str) -> None:
        if sha in self.on_stack:
            self.truncated = True  # ancestry cycle
            return
        if self.push_budget <= 0:
            self.truncated = True
            return
        self.push_budget -= 1
        self.stack.append((sha, prefix, self.entries_of(sha)))


def forgejo_open_prs(adapter: ForgeAdapter, repo: str) -> list[PullRequest]:
    """Forgejo open-PR listing; raises ForgeError when any row was dropped."""
    data = adapter._paginated(f"/repos/{repo}/pulls?state=open", page_size=50)
    prs = []
    adapter._pr_rows_dropped = 0
    for p in data:
        if not isinstance(p, dict):  # F7-D004: row guard
            adapter._pr_rows_dropped = getattr(adapter, "_pr_rows_dropped", 0) + 1
            continue
        pr = adapter._row_pr(repo, p)
        if pr is None:
            log.warning(_log_row(adapter.name, "open-pr row malformed (skipped)", p))
            adapter._pr_rows_dropped += 1
            continue
        prs.append(pr)
    # F14-D007: malformed rows were discarded — the enumeration is
    # INCOMPLETE; returning a filtered list as complete lets the engine
    # prune live state or advance watermarks past unseen rows
    if getattr(adapter, "_pr_rows_dropped", 0):
        raise ForgeError(
            f"{adapter.name} list_open_prs on {repo}: listing incomplete "
            f"({adapter._pr_rows_dropped} malformed row(s) dropped)")
    return prs


def forgejo_merged_prs(adapter: ForgeAdapter, repo: str, since_iso: str) -> list[PullRequest]:
    """Forgejo/Gitea: closed pulls carry `merged` + `merged_at`;
    sort=recentupdate returns newest updated_at first so _paginated
    stops cleanly past since instead of tripping the 10-page cap on
    high-history repos (e.g. KyaniteLabs/liminal)."""
    since = _parse_iso(since_iso)
    path = f"/repos/{repo}/pulls?state=closed&sort=recentupdate"
    if since is not None and getattr(adapter._paginated, "__func__", None) is ForgeAdapter._paginated:
        data = adapter._paginated(path, page_size=50, stop_before=since)
    else:
        data = adapter._paginated(path, page_size=50)
    dated: list[tuple[datetime, PullRequest]] = []
    adapter._pr_rows_dropped = 0
    for p in data:
        if not isinstance(p, dict):  # F8-004: per-row guard like GitHub
            adapter._pr_rows_dropped = getattr(adapter, "_pr_rows_dropped", 0) + 1
            continue
        merged_raw = p.get("merged_at")
        if (not isinstance(merged_raw, str) or not merged_raw
                or p.get("merged") is not True):
            continue  # F11-003: truthy 'merged' strings are not merges
        merged = _parse_iso(merged_raw)
        if merged is None:
            # F11-003: an unparseable timestamp is not a merge event
            log.warning(_log_row(adapter.name, "merged-pr row malformed (skipped)", p))
            continue
        # STRICT less-than: PRs merged in the SAME second as the watermark
        # stay visible. Bulk waves merge same-second; if the per-cycle cap
        # splits such a pair, the deferred sibling must remain listable —
        # already-terminal ones are skipped free by the head-SHA guard.
        if since is not None and merged is not None and merged < since:
            continue
        pr = adapter._row_pr(repo, p)
        if pr is None:
            log.warning(_log_row(adapter.name, "merged-pr row malformed (skipped)", p))
            adapter._pr_rows_dropped += 1
            continue
        dated.append((merged, pr))
    dated.sort(key=lambda row: row[0])  # oldest instant first (stable)
    prs = [pr for _, pr in dated]
    # F14-D007: malformed rows were discarded — the enumeration is
    # INCOMPLETE; returning a filtered list as complete lets the engine
    # prune live state or advance watermarks past unseen rows
    if getattr(adapter, "_pr_rows_dropped", 0):
        raise ForgeError(
            f"{adapter.name} list_merged_prs on {repo}: listing incomplete "
            f"({adapter._pr_rows_dropped} malformed row(s) dropped)")
    return prs


def forgejo_persistent_comment(adapter: ForgeAdapter, repo: str,
                               number: int) -> tuple[int, str] | None:
    """Our marked persistent comment on a Forgejo PR: (id, body) or None."""
    # max_pages=100 (MECE round-4 M3 F4-D01): see GitHub variant — a
    # persistent comment past page 10 must stay findable, never double-post
    for c in adapter._paginated(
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
                and is_own_identity(clogin, adapter.bot_login) \
                and (isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0):
            raise ForgeError(
                f"{adapter.name} comment on {repo}#{number}: own marker with "
                "unusable id — refusing (at-most-once)")
        if not isinstance(cid, int) or isinstance(cid, bool) or cid <= 0 \
                or not isinstance(cbody, str) \
                or not isinstance(clogin, str):
            # F7-D005: rows need usable identity fields before marker
            # matching — malformed forge content never escapes
            log.warning(_log_row(adapter.name, "comment row malformed (skipped)", c))
            continue
        body = cbody
        author = clogin.lower()
        if any(prefix in body for prefix in renderer.LEGACY_MARKER_PREFIXES) and is_own_identity(
            author, adapter.bot_login
        ):
            return cid, body
    return None
