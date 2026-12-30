"""Fix lane: verdict -> worktree -> PR -> CI-gated merge of OWN PRs only.

Rails (ralplan-approved + Lane B/C/E adopts), all asserted IN CODE at the
call sites, not only in config:

- Fork PRs: comment-only. Forever. A config edit cannot enable otherwise.
- Own-PR merge: the merge path re-verifies authorship + CI green at the
  call site (`merge_own_pr` raises otherwise).
- Fix-depth cap: at most config.fix.max_fix_depth rounds per finding per PR;
  on exceed, escalate to a human-action comment and stop.
- Dependency PRs (bot-authored): treated as read-only artifacts — skipped per
  config.fix.dependency_policy; never mutated.
- Loop prevention: a finding already attempted at this depth is not re-fixed.
"""

from __future__ import annotations

import re

from . import mergepolicy, scrub
from .config import RepoConfig
from .forges import is_own_identity
from .models import Finding, PullRequest


class FixLaneBlocked(RuntimeError):
    """Rail fired. The cycle records this and posts the escalation instead."""


def fix_allowed(pr: PullRequest, config: RepoConfig, depth_used: int) -> str | None:
    """Return None if a fix may proceed, else the blocking reason (posted as
    an escalation comment — never silently skipped)."""
    if isinstance(depth_used, bool) or not isinstance(depth_used, int) or depth_used < 0:
        raise FixLaneBlocked(f"invalid fix depth_used={depth_used!r}")
    if pr.is_fork:
        # fork_policy knob is comment-only by schema AND by code rail — the
        # knob exists so the policy is VISIBLE in config; the rail is here.
        # Cycle-3: explicit raise, not assert — `python -O` strips asserts
        # and would silently drop the config/code consistency check.
        if config.fix.fork_policy != "comment-only":
            raise FixLaneBlocked(
                "fork_policy must be comment-only (code rail diverged from config)")
        return "fork PR — comment-only by code rail"
    if pr.is_bot_author:
        return "bot-authored (dependency) PR — read-only artifact by policy"
    if not config.fix.enabled:
        return "fix lane disabled for this repo"
    if depth_used >= config.fix.max_fix_depth:
        return f"fix depth cap reached ({config.fix.max_fix_depth}) — human action required; fl4write will not loop"
    return None


_SKIP_ALWAYS_RE = re.compile(r"\b(?:lockfile|pin|pinned|pins|digest)\b|\block[ -]?file\s+maintenance\b")
_PATCH_RE = re.compile(r"\bpatch\b")


def dependency_depth(pr: PullRequest, title: str, config: RepoConfig) -> str:
    """Lane C policy: how deeply to review dependency PRs."""
    if not pr.is_bot_author:
        return "full"
    title_l = title.lower()
    if config.fix.dependency_policy == "skip-all":
        return "skip"
    # Whole-word matching (GitHub PR #30 mutation bug): substring tests fired
    # on "typing-extensions" / "pinia" (pin) and "dispatcher" (patch).
    if _SKIP_ALWAYS_RE.search(title_l):
        return "skip"
    if config.fix.dependency_policy == "skip-patch" and _PATCH_RE.search(title_l):
        return "skip"
    return "shallow"


def merge_precheck(
    author: str,
    bot_identity: str,
    ci_green: bool,
    config: RepoConfig,
) -> None:
    """The non-I/O half of THE merge gate.

    Shared with the merge scan so a PR that cannot merge (config off, foreign
    author, red CI) never spends API calls on protected-path classification —
    while both paths agree on the exact same rules.
    """
    if not config.fix.merge_own_prs:
        raise FixLaneBlocked("merge_own_prs disabled")
    if not is_own_identity(author, bot_identity):  # current + legacy bot slugs
        raise FixLaneBlocked(f"refusing to merge PR authored by {author!r}, not {bot_identity!r}")
    if ci_green is not True:
        raise FixLaneBlocked("CI not green — merge refused")


def merge_own_pr(
    author: str,
    bot_identity: str,
    ci_green: bool,
    config: RepoConfig,
    merge_decision: "mergepolicy.MergeDecision | None" = None,
    *,
    expected_head: str | None = None,
    expected_repo: str | None = None,
) -> None:
    """THE merge gate. Config cannot open this: authorship is re-verified here.

    A protected-path change can NEVER pass: the caller must supply the
    protected-path classifier's decision for THIS PR head, and only an
    allowed decision proceeds. A missing decision fails closed (a caller that
    forgot to classify must not merge), and a refused decision emits its one
    ``merge_blocked`` telemetry event here, at the gate, before raising.
    """
    merge_precheck(author=author, bot_identity=bot_identity, ci_green=ci_green, config=config)
    if not isinstance(merge_decision, mergepolicy.MergeDecision):
        raise FixLaneBlocked("no protected-merge decision supplied — merge refused")
    if expected_head is not None and merge_decision.head != expected_head:
        raise FixLaneBlocked(
            f"merge refused: decision head {merge_decision.head!r} != {expected_head!r}"
        )
    if expected_repo is not None and merge_decision.repo.casefold() != expected_repo.casefold():
        raise FixLaneBlocked(
            f"merge refused: decision repo {merge_decision.repo!r} != {expected_repo!r}"
        )
    if merge_decision.allowed is not True:
        mergepolicy.record_block(merge_decision)
        raise FixLaneBlocked(f"merge refused: {merge_decision.describe()}")


def escalate(pr: PullRequest, findings: list[Finding], reason: str) -> str:
    """The human-escalation comment body for a blocked fix lane."""
    from .renderer import path_plain  # MECE round-5 (terra F5-002): a repo
    # filename can forge comment structure or leak credential-shaped content —
    # render paths via the display transform (scrub + structure chars + redact)

    safe_reason = scrub.inline(str(reason), 240)
    listing = "\n".join(
        f"- [{scrub.inline(str(f.severity), 24)}] {path_plain(f.path)}:{f.line} — {scrub.inline(f.message, 100)}"
        for f in findings
    )
    body = (
        f"## FL4WRITE fix lane — human action required\n\n"
        f"Blocked: {safe_reason}\n\nOutstanding findings:\n{listing or '(none recorded)'}\n\n"
        "_This is an escalation, not a retry; the lane stops here by design._"
    )
    scrub.assert_clean(body)
    return body
