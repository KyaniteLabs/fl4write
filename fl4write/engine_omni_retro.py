"""engine_omni_retro: the retro-audit lane behind run_cycle (split from engine_omni).

Walks merged PRs older than the forward post-merge watermark, newest-first,
capped per cycle and cursor-resumable; each PR runs the post-merge review
pipeline plus a freshness gate (`_retro_review_pr`).

Seams tests patch on ``fl4write.engine_omni`` (``_retro_review_pr``) and the
facade's shared helpers are resolved through that module at call time, never
bound here at import — a patch on the facade must reach this lane.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from . import renderer, state
from .config import RepoConfig
from .forges import ForgeAdapter, ForgeError
from .models import CycleReport, Finding, PullRequest
from .outcomes import ReviewMark, ReviewStep
from .timestamps import parse_iso

if TYPE_CHECKING:
    from .engine_omni import ShadowSink

log = logging.getLogger("fl4write.engine_omni")


@dataclass
class _RetroRun:
    """One retro sweep's inputs plus the belts its per-PR steps mutate."""

    config: RepoConfig
    primary: ForgeAdapter
    state_path: Path
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None]
    shadow_sink: ShadowSink | None
    st: dict[str, Any]
    report: CycleReport
    seen: set[int]
    shadow_belt: dict[str, str]
    parked: dict[Any, Any]
    considered: set[int] = field(default_factory=set)
    oldest_processed: str | None = None


def _retro_sweep(
    config: RepoConfig,
    primary: ForgeAdapter,
    state_path: Path,
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None],
    shadow_sink: ShadowSink | None,
    st: dict[str, Any],
    report: CycleReport,
    deadline: float | None,
) -> set[int]:
    """Retro audit (CEO ask: catch any OLD mistakes): walk merged PRs OLDER
    than the forward post-merge watermark — newest-first, capped per cycle,
    cursor-resumable (`retro_cursor` = oldest merged_at processed; everything
    above it is pending until done). Freshness gate drops findings whose path
    no longer exists on HEAD (zombies on fixed code); an all-zombie PR posts
    NOTHING. Guards: cursor (primary), retro_seen set (same-second belt),
    head-SHA records (suspenders). Returns considered numbers for prune."""
    from . import engine_omni as _eo

    if config.shadow:
        # MECE round-6 (luna-max F6-C006): retro under shadow is a dry run —
        # ARCH-2 NOTE (2026-09-16): this early return SUBSUMES the
        # retro_shadow_seen belt machinery below (belt load/write and the
        # per-PR shadow branch are unreachable while this return stands);
        # they are retained for history. Do not "restore" shadow retro by
        # deleting this return without deleting the belt code too.
        # with no consumer and every outcome path leaked live state (seen
        # belts, cursors, clean/deferred/park records) — skip entirely.
        log.info("retro: shadow mode — sweep skipped (dry-run law)")
        return set()
    if st.get("retro_complete"):
        return set()
    boundary = (
        datetime.now(timezone.utc) - timedelta(days=config.retro_audit.lookback_days)
    ).isoformat()
    cursor, cursor_instant = _retro_cursor(st)

    listed = _retro_listing(config, primary, boundary, report)
    if listed is None:
        return set()
    dated_listed, dropped_rows = _retro_dated_rows(listed, report)
    listed = [p for _, p in dated_listed]

    run = _RetroRun(
        config=config, primary=primary, state_path=state_path, get_diff=get_diff,
        shadow_sink=shadow_sink, st=st, report=report,
        seen=_retro_seen_numbers(st), shadow_belt=_retro_shadow_belt(config, st),
        parked=_retro_parked(st),
    )
    now_i = int(time.time())
    # MECE round-5 (sol F5-009): parked PRs re-arm AUTOMATICALLY after their
    # window — no false "re-arms on the next repo commit" promise, no manual
    # reset needed
    active_park = {int(k) for k, v in run.parked.items() if v > now_i}
    expired_park = {int(k) for k, v in run.parked.items() if v <= now_i}
    pending = _retro_pending(run, dated_listed, cursor_instant, active_park, expired_park)

    # A listed parked PR remains unresolved even when the work cap or deadline
    # postpones its retry. Preserve its identity through end-of-cycle pruning.
    parked_ids = active_park | expired_park
    run.considered = {p.number for p in listed if p.number in parked_ids}
    for pr in pending:
        run.considered.add(pr.number)
        if deadline is not None and (deadline - time.monotonic()) < _eo.REVIEW_BUDGET_S:
            report.alerts.append("retro sweep deferred — cycle deadline reached")
            break
        if not _retro_step_pr(run, pr):
            break

    _retro_finish(run, cursor, cursor_instant, pending, active_park, dropped_rows)
    return run.considered


def _retro_cursor(st: dict[str, Any]) -> tuple[Any, datetime]:
    """The retro cursor and its instant; absent/invalid falls back to the
    forward watermark (itself falling back to now)."""
    upper = state.merged_watermark(st)
    upper_instant = parse_iso(upper)
    if upper_instant is None:
        upper_instant = datetime.now(timezone.utc)
        upper = upper_instant.isoformat()
    cursor = st.get("retro_cursor")
    cursor_instant = parse_iso(cursor)
    if cursor_instant is None:
        cursor, cursor_instant = upper, upper_instant
    return cursor, cursor_instant


def _retro_listing(
    config: RepoConfig, primary: ForgeAdapter, boundary: str, report: CycleReport,
) -> list[Any] | None:
    """Merged PRs since the lookback boundary; None = listing failed or came
    back in the wrong envelope (skipped this cycle, flagged incomplete)."""
    try:
        listed = primary.list_merged_prs(config.repo, boundary)
    except ForgeError as exc:
        report.alerts.append(f"retro listing failed (skipped this cycle): {exc}")
        report._merged_listing_incomplete = True
        report.note_listing_failure()
        return None
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # UltraQA round 2: API shape drift degrades the lane, never crashes
        report.alerts.append(f"retro listing degraded (skipped this cycle): {exc}")
        report._merged_listing_incomplete = True
        report.note_listing_failure()
        return None

    # F9-C001: envelope guard — a truthy dict iterated its keys as 'rows',
    # became an empty list and falsely declared the audit COMPLETE
    if not isinstance(listed, list):
        report.alerts.append(
            f"retro listing wrong envelope ({type(listed).__name__}; skipped this cycle)")
        report._merged_listing_incomplete = True
        report.note_listing_failure()
        return None
    return listed


def _retro_dated_rows(
    listed: list[Any], report: CycleReport,
) -> tuple[list[tuple[datetime, PullRequest]], int]:
    """Well-formed (merged instant, PR) rows plus the malformed-row count."""
    # row-shape guard (UltraQA round 2): one malformed merged row must not
    # abort the sweep. F10-C001: a malformed listing must never become a
    # terminal 'clean audit' — completion is blocked while rows are bad
    _dropped_rows = sum(1 for p in listed
                        if not isinstance(p, PullRequest) or parse_iso(p.merged_at) is None)
    if _dropped_rows:
        report._merged_listing_incomplete = True
        report.note_listing_failure()
        report.alerts.append(
            f"retro listing: {_dropped_rows} malformed merged rows — "
            "completion BLOCKED (retry next cycle)")
    dated_listed = [(merged, p) for p in listed
                    if isinstance(p, PullRequest)
                    and (merged := parse_iso(p.merged_at)) is not None]
    return dated_listed, _dropped_rows


def _retro_seen_numbers(st: dict[str, Any]) -> set[int]:
    # MECE round-2 (terra F2-002): JSON persistence turns int keys into
    # strings — the seen-set belt was comparing int numbers against str keys
    # and NEVER excluded (masked by the strict '<' cursor). Normalize here.
    _rs = st.get("retro_seen")
    if not isinstance(_rs, dict):
        _rs = {}  # MECE round-4 (luna F4-003): null/wrong-shape state degrades
    return {number for k in _rs if (number := state.parse_number_key(k)) is not None}


def _retro_shadow_belt(config: RepoConfig, st: dict[str, Any]) -> dict[str, str]:
    # MECE round-5 (sol F5-001): shadow runs keep their own dedupe belt and
    # never touch live cursors/belts — the live cutover must re-audit what
    # shadow only looked at
    shadow_belt: dict[str, str] = {}  # unreachable under the F6-C006 early return (ARCH-2)
    if config.shadow:
        sb = st.get("retro_shadow_seen")
        if isinstance(sb, dict):
            shadow_belt = {str(k): v for k, v in sb.items() if isinstance(v, str)}
    return shadow_belt


def _retro_parked(st: dict[str, Any]) -> dict[Any, Any]:
    """Persisted park ledger normalized to {str(number): int(expiry)}."""
    parked = st.get("retro_parked", {})
    if not isinstance(parked, dict):
        parked = {}
    return {str(number): expiry for k, v in parked.items()
            if (number := state.parse_number_key(k)) is not None
            and (expiry := state.parse_number_key(v)) is not None}


def _retro_pending(
    run: _RetroRun, dated_listed: list[tuple[datetime, PullRequest]],
    cursor_instant: datetime, active_park: set[int], expired_park: set[int],
) -> list[PullRequest]:
    """Unprocessed merged PRs at/below the cursor (or whose park expired),
    newest first, capped per cycle."""
    config, shadow_belt = run.config, run.shadow_belt
    return [p for _, p in sorted(
        ((merged, p) for merged, p in dated_listed
         if (merged <= cursor_instant or p.number in expired_park) and p.number not in run.seen
         and p.number not in active_park
         and (not config.shadow or shadow_belt.get(str(p.number)) != p.head_sha)),
        key=lambda row: row[0],
        reverse=True,  # newest unprocessed first: recent mistakes matter most
    )][: config.retro_audit.max_per_cycle]


def _retro_step_pr(run: _RetroRun, pr: PullRequest) -> bool:
    """Process one pending PR; False = stop the sweep this cycle."""
    from . import engine_omni as _eo

    config, st, report = run.config, run.st, run.report
    run.seen.add(pr.number)
    if not config.shadow:  # MECE round-6 (sol F6-E01): shadow runs never
        # touch the LIVE seen belt — the local set dedupes the run only
        st["retro_seen"] = {int(n): True for n in run.seen}
    if not state.needs_review(st, pr.number, pr.head_sha):
        report.already_done += 1  # poll-invariant no-op: counted, never silent
        if not config.shadow:
            run.parked.pop(str(pr.number), None)
            run.parked.pop(pr.number, None)
            st["retro_parked"] = run.parked
            run.oldest_processed = pr.merged_at
        return True  # already reviewed at this SHA while it was open — nothing to catch
    try:
        # resolved through the facade: tests patch engine_omni._retro_review_pr
        outcome = ReviewStep(_eo._retro_review_pr(
            pr, config, run.primary, run.get_diff, run.shadow_sink, st, report,
        ))
    except ForgeError as exc:
        # MECE round-3 (glm F3-1): per-PR containment like post-merge —
        # a forge hiccup defers THIS PR, never crashes the cycle
        report.alerts.append(f"retro #{pr.number}: forge error contained: {exc}")
        run.seen.discard(pr.number)
        if not config.shadow:
            st["retro_seen"] = {int(n): True for n in run.seen}
        state.save_state(run.state_path, st)
        return False
    if outcome is ReviewStep.SHADOW:
        run.shadow_belt[str(pr.number)] = pr.head_sha
        if not config.shadow:
            run.oldest_processed = pr.merged_at
        return True
    if outcome is ReviewStep.DEFERRED:
        _retro_deferred(run, pr)
        return False
    # F11-C016: a deferred retry counter dies with its reason — terminal
    # success clears it (one- or two-attempt counters used to survive
    # successful reviews forever)
    st.pop(f"retro_defer:{pr.number}:{pr.head_sha[:10]}", None)
    run.parked.pop(str(pr.number), None)
    run.parked.pop(pr.number, None)
    st["retro_parked"] = run.parked
    run.oldest_processed = pr.merged_at
    return True


def _retro_deferred(run: _RetroRun, pr: PullRequest) -> None:
    """A deferred retro PR: un-see it for retry, park after bounded tries,
    and checkpoint the corrected belts (the sweep stops after this)."""
    config, st, report = run.config, run.st, run.report
    run.seen.discard(pr.number)  # retry next cycle
    if not config.shadow:
        st["retro_seen"] = {str(n): True for n in run.seen}
    if getattr(report, "_plane_down", False):
        # Model plane outage: park cleanly with zero defer/park counters.
        state.save_state(run.state_path, st)
        return
    # MECE round-4 (luna F4-004): consecutive deferrals on one PR burn
    # the lane every cycle while the model/env is down — park after a
    # bounded retry count, surfaced by the alert
    key = f"retro_defer:{pr.number}:{pr.head_sha[:10]}"
    tries = int(st.get(key, 0)) + 1
    st[key] = tries
    if tries >= 3:
        # MECE round-5 (sol F5-009): parked entries carry an expiry —
        # the PR is retried automatically after the window, re-parked
        # only while the deferral cause persists
        st.pop(key, None)
        st["retro_parked"] = {**{str(k): v for k, v in run.parked.items()},
                              str(pr.number): int(time.time()) + 86400}
        run.parked = st["retro_parked"]
        report.alerts.append(
            f"retro #{pr.number}: deferred {tries}x (model/env) — parked 24h; "
            "retried automatically after the window")
    state.save_state(run.state_path, st)  # MECE round-5 (sol F5-003): the
    # corrected seen-set/park state is saved HERE — the old
    # save-before-classification checkpointed the pre-discard seen-set
    # (a kill between the two left the PR permanently skipped)


def _retro_finish(
    run: _RetroRun, cursor: Any, cursor_instant: datetime, pending: list[PullRequest],
    active_park: set[int], dropped_rows: int,
) -> None:
    """End-of-sweep bookkeeping: shadow belt, cursor advance, completion."""
    config, st, report = run.config, run.st, run.report
    if config.shadow and run.shadow_belt:
        st["retro_shadow_seen"] = run.shadow_belt
        while len(st["retro_shadow_seen"]) > 2000:  # bounded belt
            st["retro_shadow_seen"].pop(next(iter(st["retro_shadow_seen"])))
    elif not config.shadow and isinstance(st.get("retro_shadow_seen"), dict):
        st.pop("retro_shadow_seen", None)  # live runs stop honoring the belt
    if run.oldest_processed:
        # min(cursor, oldest_processed) by instant; ties keep the cursor
        oldest_instant = parse_iso(run.oldest_processed)
        st["retro_cursor"] = (run.oldest_processed
                              if oldest_instant is not None and oldest_instant < cursor_instant
                              else cursor)
    if run.oldest_processed is None and not pending and not active_park and not config.shadow:
        # window exhausted between boundary and cursor — nothing left to audit
        # (also fires for repos with no merges in the window: stop re-listing).
        # MECE round-6 (sol F6-E01): shadow runs never set live completion;
        # F10-C001: neither do malformed listings
        if not dropped_rows:
            st["retro_complete"] = True
            report.alerts.append(
                f"retro audit complete: {len(run.seen)} merged PRs within "
                f"{config.retro_audit.lookback_days}d swept"
            )


def _retro_review_pr(
    pr: PullRequest,
    config: RepoConfig,
    primary: ForgeAdapter,
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None],
    shadow_sink: ShadowSink | None,
    st: dict[str, Any],
    report: CycleReport,
) -> str:
    """One retro review: same pipeline as post-merge, plus the freshness gate.
    Returns 'reviewed' | 'shadow' | 'deferred' (deferred = retried later)."""
    from . import engine_omni as _eo
    from .analyzer import ModelPlaneDown, ModelTruncated, ModelUnavailable, analyze
    from . import gatekeeper

    if getattr(report, "_plane_down", False):
        # t_0a2166a1: the open/post-merge lane already classified the plane
        # down this cycle — defer the retro too, zero spend while parked.
        report.model_parked += 1
        return ReviewStep.DEFERRED
    diff = get_diff(pr)
    if diff is None:
        report.skipped_diff_unavailable += 1
        return ReviewStep.DEFERRED
    diff_files, diff_text = diff

    try:
        doc = analyze(pr, diff_files, diff_text, config)
    except ModelPlaneDown as exc:
        # t_0a2166a1: dead plane — defer without a counter. Retro never
        # caps, so this is cost/noise control (a dead plane would otherwise
        # burn a diff fetch + model attempt per retro PR every cycle).
        if not report.model_parked:
            report.alerts.append(
                f"model plane down — retro reviews PARKED this cycle: {exc}")
        report.model_parked += 1
        report._plane_down = True
        return ReviewStep.DEFERRED
    except ModelTruncated:
        # GH #53: answered but cut off at the token budget — not model-down.
        report.model_truncated += 1
        return ReviewStep.DEFERRED  # retro never caps: the cursor already passed it; retry is free
    except ModelUnavailable:
        report.model_unavailable += 1
        return ReviewStep.DEFERRED  # retro never caps: the cursor already passed it; retry is free

    findings = doc.findings
    dropped_here = 0  # MECE round-4 (luna F4-006): per-PR count for the comment
    if findings and config.gatekeeper:
        findings, dropped, _fo = gatekeeper.filter_findings(findings, config)
        report.gatekeeper_dropped += dropped
        dropped_here = dropped

    if findings and config.retro_audit.freshness_gate:
        fresh: list = []
        for f in findings:
            exists = primary.path_exists(config.repo, f.path)
            if exists is False:
                report.retro_zombies += 1  # path gone from HEAD: fixed/moved code
                continue
            fresh.append(f)  # True or None (unqueryable → fail open, keep)
        findings = fresh

    if not findings and not _has_prior_findings(primary, config, pr.number):
        # all-zombie or clean: post NOTHING on the old PR (zero-noise law);
        # the state record is the audit trail.
        state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.RETRO, 0)
        return ReviewStep.REVIEWED

    rh = f"{pr.head_sha[:12]}{len(findings):04x}"
    previous: list[Finding] = []
    existing = primary.get_persistent_comment(config.repo, pr.number)
    if existing:
        previous = _eo._prior_findings(existing[1])
    body = renderer.render_review(
        pr, findings, config, rh, previous, post_merge=True,
        gatekeeper_dropped=dropped_here or 0,
        diff_truncated=bool(doc.digest.get("_diff_truncated")),
    )
    if config.shadow:
        if shadow_sink:
            shadow_sink(config.repo, pr.number, body)
        report.shadow_only = True
        state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.SHADOW, len(findings))
        report.retro_reviewed += 1
        return ReviewStep.SHADOW
    if existing:
        primary.update_comment(config.repo, pr.number, existing[0], body)
    else:
        primary.create_comment(config.repo, pr.number, body)
    state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.RETRO, len(findings))
    report.retro_reviewed += 1
    return ReviewStep.REVIEWED


def _has_prior_findings(primary: ForgeAdapter, config: RepoConfig, number: int) -> bool:
    """Does our own persistent comment on this PR already carry findings?
    (Edit-in-place continues the thread; clean/zombie results stay silent.)"""
    existing = primary.get_persistent_comment(config.repo, number)
    return bool(existing and renderer.parse_finding_lines(existing[1]))
