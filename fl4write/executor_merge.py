"""Own-fix-PR merge lane (split out of executor.py).

``check_and_merge_own_prs`` scans our own open fix PRs and merges those whose
CI is completed green, after the fixlane gate (authorship + CI re-verified IN
CODE) and the protected-path classifier. Per-PR containment: a blocked or
not-green PR skips; it never aborts the scan.

Seams the suite monkeypatches (``_gh_api``, ``_forge_api``, ``_call_api``,
``_commit_ci_green``, ``_pr_changed_files``, ...) live on ``fl4write.executor``
and are resolved through it at CALL time, so a patch on the executor module
still reaches this code. ``fl4write.executor`` re-exports the names below.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from . import mergepolicy, writeguard
from .config import ForgeBinding, RepoConfig
from .fixlane import FixLaneBlocked
from .telemetry import TelemetryCustodyError

log = logging.getLogger("fl4write.executor")


def _commit_ci_green(config: RepoConfig, sha: str, number: int,
                     deadline: float | None = None) -> bool | None:
    """Full green evaluation for one head SHA: paginated check-runs plus
    legacy combined commit status. False on any red/pending/vacuous/capped
    evidence — callers treat False as do-not-merge. None on deadline
    expiry (fail-safe: callers defer rather than merge blind). _gh_api
    failures propagate to the row-level containment belt (skip)."""
    forgejo = _ex._forgejo_binding(_ex._primary_forge_binding(config))
    if forgejo is not None:
        return _ex._forgejo_ci_green(config, forgejo, sha, number, deadline)
    page = 1
    check_runs: list[dict] = []
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            log.warning("check-runs scan on %s#%s: deadline reached — deferring",
                        config.repo, number)
            return None
        if page > 20:
            # F11-B008/F12-B004: capped evidence is INCOMPLETE — never merges.
            log.warning("check-runs scan on %s#%s: >20 full pages — capped "
                        "(ci_green forced false)", config.repo, number)
            return False
        checks = _ex._gh_api(
            "GET",
            f"/repos/{config.repo}/commits/{sha}/check-runs"
            f"?per_page=100&page={page}")
        if not isinstance(checks, dict) or not isinstance(checks.get("check_runs"), list):
            log.warning("check-runs scan on %s#%s: malformed envelope — ci_green forced false",
                        config.repo, number)
            return False
        raw_batch = checks["check_runs"]
        if any(c is not None and not isinstance(c, dict) for c in raw_batch):
            log.warning("check-runs scan on %s#%s: malformed check-run row — ci_green forced false",
                        config.repo, number)
            return False
        batch = [c for c in raw_batch if isinstance(c, dict)]
        check_runs += batch
        if len(raw_batch) < 100:
            break
        page += 1
    runs = [c for c in check_runs if c.get("status") == "completed"]
    pending = [c for c in check_runs if c.get("status") != "completed"]
    # Non-vacuous gate: no checks at all is NOT green; pending runs
    # are NOT green (all([]) used to bless both).
    if not (bool(runs) and not pending
            and all(c.get("conclusion") == "success" for c in runs)):
        return False
    # F8-005: legacy commit STATUSES also gate.
    return _ex._combined_status(config, sha) == "success"


def _forgejo_ci_green(config: RepoConfig, binding: ForgeBinding, sha: str,
                      number: int, deadline: float | None = None) -> bool | None:
    """Forgejo has no check-runs: green = commit STATUSES, latest per context,
    non-empty, all `success`. Same fail-closed shape as the GitHub scan —
    malformed/capped/pending/vacuous evidence is False, deadline expiry None."""
    latest: dict[str, dict] = {}
    page = 1
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            log.warning("status scan on %s#%s: deadline reached — deferring",
                        config.repo, number)
            return None
        if page > 20:
            log.warning("status scan on %s#%s: >20 full pages — capped "
                        "(ci_green forced false)", config.repo, number)
            return False
        rows = _ex._forge_api(binding, "GET",
                              f"/repos/{config.repo}/commits/{sha}/statuses?limit=50&page={page}")
        if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
            log.warning("status scan on %s#%s: malformed envelope — ci_green forced false",
                        config.repo, number)
            return False
        for row in rows:
            context, ident = row.get("context"), row.get("id")
            if not isinstance(context, str) or not context \
                    or isinstance(ident, bool) or not isinstance(ident, int):
                log.warning("status scan on %s#%s: malformed status row — ci_green forced false",
                            config.repo, number)
                return False
            if context not in latest or ident > latest[context]["id"]:
                latest[context] = row
        if not rows:
            break
        page += 1
    # Non-vacuous: no statuses at all is NOT green; pending is NOT green.
    return bool(latest) and all(r.get("status") == "success" for r in latest.values())


def _combined_status(config: RepoConfig, sha: str) -> str | None:
    """Combined commit-status state for one SHA, or None when unqueryable
    (probe failure reads as not-green at every call site)."""
    try:
        combined = _ex._gh_api("GET", f"/repos/{config.repo}/commits/{sha}/status")
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 - status probe failure = not green
        # GH #56: fail-closed is right, but a refused merge with no reason in
        # the log reads like red CI; name the probe failure
        log.warning("combined-status probe failed for %s@%s (%s: %s) — treated as not green",
                    config.repo, sha[:12], type(exc).__name__, exc)
        return None
    return (combined or {}).get("state") if isinstance(combined, dict) else None


def _pr_changed_files(repo: str, number: int,
                      binding: ForgeBinding | None = None) -> list[dict] | None:
    """The PR's changed-file list — the ONLY input to protected-path classification.

    Returns None when the list cannot be read COMPLETELY (transport error,
    non-list payload, or the 20-page cap). The classifier treats None as
    "every merge is protected" (fail closed): partial evidence must never
    authorize a merge.
    """
    files: list[dict] = []
    page = 1
    param, size = _ex._list_page_params(binding)
    while True:
        if page > 20:  # same liveness bound as the check-run scan
            log.warning("changed-file scan on %s#%s: >20 full pages — capped "
                        "(merge forced closed)", repo, number)
            return None
        try:
            batch = _ex._call_api(binding, "GET",
                                  f"/repos/{repo}/pulls/{number}/files?{param}={size}&page={page}")
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — unreadable evidence = fail closed
            log.warning("changed-file scan failed for %s#%s: %s", repo, number, exc)
            return None
        if not isinstance(batch, list):
            log.warning("changed-file scan for %s#%s returned %s — merge forced closed",
                        repo, number, type(batch).__name__)
            return None
        files += batch
        if len(batch) < size:
            return files
        page += 1


def _forgejo_merge(binding: ForgeBinding, repo: str, number: int,
                   head_sha: str) -> dict[str, Any]:
    """Squash-merge on Forgejo with the head-sha precondition, then PROVE it.

    Forgejo answers a successful merge with an EMPTY 200, so the response
    proves nothing: read the PR back and require merged:true, the same head
    sha, and a real merge-commit sha. Anything else returns {} (not proven)."""
    _ex._forge_api(binding, "POST", f"/repos/{repo}/pulls/{number}/merge",
                   {"Do": "squash", "head_commit_id": head_sha})
    observed = _ex._forge_api(binding, "GET", f"/repos/{repo}/pulls/{number}")
    if (not isinstance(observed, dict) or observed.get("merged") is not True
            or not isinstance(observed.get("head"), dict)
            or observed["head"].get("sha") != head_sha):
        return {}
    merge_sha = observed.get("merge_commit_sha")
    if not isinstance(merge_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", merge_sha):
        return {}
    return {"merged": True, "sha": merge_sha}


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def check_and_merge_own_prs(config: RepoConfig, bot_identity: str,
                               deadline: float | None = None) -> list[dict]:
    """Check our own open fix PRs; merge those with ALL checks completed green.

    Per-PR containment: a blocked/not-green PR skips; it never aborts the scan
    (the gate used to raise outside the try that was written to catch it).
    Cycle-3: deadline-aware — each page and each PR rechecks, so a CI-heavy
    repo cannot stall the cycle after the engine's one gate passed.
    """
    merged: list[dict] = []
    owner = config.repo.split("/")[0]
    binding = _ex._primary_forge_binding(config)
    forgejo = _ex._forgejo_binding(binding)
    page_param, page_size = _ex._list_page_params(binding)
    try:
        prs = _list_open_prs_for_merge(config, binding, page_param, page_size, deadline)
    except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — scan failure degrades cleanly

        log.warning("own-PR scan failed for %s: %s", config.repo, exc)
        return merged
    if prs is None:
        return merged  # listing hit the deadline: defer the whole scan
    for pr_data in prs:
        number = None  # F7-B001: excepts below must never NameError
        if _expired(deadline):
            log.warning("own-PR scan on %s: deadline reached — deferring remainder",
                        config.repo)
            return merged
        try:  # F7-B001: row-level containment starts BEFORE field access —
            # a malformed row must skip, never kill the scan for later PRs
            if not isinstance(pr_data, dict):
                log.warning("own-PR scan: malformed row skipped: %s", str(pr_data)[:120])
                continue
            # F10-B004: booleans are not numbers — int(True) == 1 would make a
            # forged boolean row target PR #1
            number = pr_data.get("number")
            if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
                log.warning("own-PR scan: unusable row number %r skipped", number)
                continue
            head_sha = _own_fix_head_sha(pr_data, config, number)
            if head_sha is None:
                continue
            done = _merge_own_fix_pr(config, bot_identity, binding, forgejo,
                                     pr_data, number, head_sha, deadline)
            if done is None:
                return merged  # deadline reached mid-row: defer the remainder
            if not done:
                continue
            merged.append({"pr": number, "status": "merged"})
            log.info("merged own fix PR #%s on %s (owner=%s)", number, config.repo, owner)
        except (writeguard.OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except FixLaneBlocked as exc:
            log.info("PR #%s not mergeable yet: %s", number, exc)  # per-PR skip, scan continues
        except Exception as exc:  # noqa: BLE001 — per-PR failure skips only this row

            log.warning("merge failed for #%s: %s", number, exc)
    return merged


def _list_open_prs_for_merge(config: RepoConfig, binding: ForgeBinding | None,
                             page_param: str, page_size: int,
                             deadline: float | None) -> list | None:
    """Every open PR row the scan can see, or None when the deadline hit
    mid-listing (the caller defers the WHOLE scan, evaluating nothing)."""
    prs: list = []
    page = 1
    while True:  # MECE round-3 (sol F3-007): paginate — fix PRs past the
        # first page were never evaluated or merged
        if _expired(deadline):
            log.warning("own-PR scan on %s: deadline reached — deferring remainder",
                        config.repo)
            return None
        if page > 20:
            # F11-B008: a liveness bound — a forge that keeps returning
            # full pages must not block the cycle forever
            log.warning("own-PR scan on %s: >20 full pages — capped "
                        "(rows past the cap invisible to this scan)", config.repo)
            break
        batch = _ex._call_api(binding, "GET",
                              f"/repos/{config.repo}/pulls?state=open&{page_param}={page_size}&page={page}")
        if not isinstance(batch, list):
            # Round-3 hunt: a shape-drifted envelope used to end the
            # scan silently (zero merges, no signal). Name it loudly;
            # rows collected so far still get evaluated below.
            log.warning("own-PR scan on %s: non-list envelope on page %s (%s) — "
                        "stopping scan, collected rows still evaluated",
                        config.repo, page, type(batch).__name__)
            break
        prs += batch
        if len(batch) < page_size:
            break
        page += 1
    return prs


def _own_fix_head_sha(pr_data: dict, config: RepoConfig, number: int) -> str | None:
    """The head sha of one of OUR fix PRs (fl4write/ branch, 40-hex sha,
    same-repo head), or None to skip the row."""
    head_obj = pr_data.get("head")
    if not isinstance(head_obj, dict):
        return None
    head_ref = head_obj.get("ref")
    if not isinstance(head_ref, str) or not head_ref.startswith("fl4write/fix-"):
        return None
    head_sha = head_obj.get("sha")
    if not isinstance(head_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha):
        log.warning("own-PR scan: unusable head sha on #%s skipped", number)
        return None
    hr = head_obj.get("repo")
    hr_name = hr.get("full_name") if isinstance(hr, dict) else None
    if not isinstance(hr_name, str) or hr_name.casefold() != config.repo.casefold():
        log.warning("own-PR scan: refusing fork/deleted-fork/unattributed PR #%s", number)
        return None
    return head_sha


def _merge_own_fix_pr(config: RepoConfig, bot_identity: str, binding: ForgeBinding | None,
                      forgejo: ForgeBinding | None, pr_data: dict, number: int,
                      head_sha: str, deadline: float | None) -> bool | None:
    """Gate and merge ONE own fix PR. True = merged and proven, False = the
    merge did not prove completion (skip), None = deadline reached (defer
    the remainder). FixLaneBlocked from the gate propagates (per-PR skip)."""
    author = (pr_data.get("user") or {}).get("login", "")
    # MECE round-1 (luna F1-05): check-runs must be PAGINATED — the
    # default page (~100) hid failing runs on CI-heavy repos, which
    # would let the merge gate bless a red PR as green.
    ci_green = _ex._commit_ci_green(config, head_sha, number,
                                    deadline=deadline)
    if ci_green is None:
        return None  # scan hit the deadline: defer the remainder
    # Cycle-5 review: re-evaluate IMMEDIATELY before the PUT — the
    # scan above can be minutes old on CI-heavy repos. Same full
    # predicate (check-runs + statuses), so a flip in either lane
    # defers. Narrows, not closes: no atomic primitive exists.
    if ci_green:
        if _expired(deadline):
            log.warning("merge of %s#%s deferred: deadline reached "
                        "before final re-probe", config.repo, number)
            return None
        fresh = _ex._commit_ci_green(config, head_sha, number,
                                     deadline=deadline)
        if fresh is None:
            log.warning("merge of %s#%s deferred: CI re-probe inconclusive/deadline",
                        config.repo, number)
            return None
        if not fresh:
            log.warning("merge of %s#%s deferred: CI flipped since scan",
                        config.repo, number)
            ci_green = False
    # The gate re-verifies authorship + CI IN CODE. is_own_identity
    # accepts the current + legacy bot slugs across renames.
    # E2 (t_5a7e1b77): guard/auth/merge changes NEVER auto-merge. The
    # cheap gate checks run first (no API call for a PR that cannot
    # merge anyway); the classifier then decides from the PR's
    # changed-file list ONLY — never from title, commit message or
    # author. merge_own_pr re-checks the decision at the gate itself.
    _ex.merge_precheck(author=author, bot_identity=bot_identity,
                       ci_green=ci_green, config=config)
    merge_decision = mergepolicy.decide(
        repo=config.repo, pr=number, head=head_sha,
        changed_files=(_ex._pr_changed_files(config.repo, number) if forgejo is None
                       else _ex._pr_changed_files(config.repo, number, binding=binding)),
        gate_policy=config.gate)
    _ex.merge_own_pr(author=author, bot_identity=bot_identity, ci_green=ci_green,
                     config=config, merge_decision=merge_decision,
                     expected_head=head_sha, expected_repo=config.repo)
    if forgejo is None:
        _resp = _ex._gh_api("PUT", f"/repos/{config.repo}/pulls/{number}/merge", {
            "merge_method": "squash",
            "sha": pr_data["head"]["sha"],  # F8-004: precondition
        })
    else:
        _resp = _ex._forgejo_merge(forgejo, config.repo, number, head_sha)
    # F13-B007: a merge is real only when the API PROVES it — the
    # response used to be discarded and every non-exception outcome
    # reported as merged
    # F14-B003: a squash merge returns the NEW merge-commit sha —
    # the head-sha precondition stays on the REQUEST; the response
    # proves completion via merged:true plus a real returned sha
    if not isinstance(_resp, dict) or _resp.get("merged") is not True \
            or not isinstance(_resp.get("sha"), str) \
            or not re.fullmatch(r"[0-9a-fA-F]{40}", _resp["sha"]):
        log.warning("merge of %s#%s did not prove completion: %s",
                    config.repo, number, str(_resp)[:160])
        return False
    return True


# Bound LAST (import-order safe in both directions): executor re-exports this
# module's names at its own end, and every seam above resolves through it at
# call time so monkeypatches on fl4write.executor keep applying.
from . import executor as _ex  # noqa: E402
