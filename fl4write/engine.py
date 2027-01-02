"""Engine: one poll-invariant cycle per repo — collect, dedupe, review, fix, triage.

Design laws (ralplan-approved):
- The head-SHA predicate decides re-review; trigger reason is annotation only.
- get_diff is REQUIRED: grounding without a real diff file-set is vacuous.
- ONE state owner per cycle: this module loads once and saves once; lanes
  mutate the dict (a lane doing its own load+save caused the email-storm
  lost update — LEARNINGS #17). Checkpoint saves after each PR keep a
  mid-cycle kill from losing the whole cycle's memory.
- Per-PR containment: one PR's forge/model failure never aborts the others
  and never loses the cycle's state (the mirror degrade law, extended to
  primaries).

Audit 2026-09-01:
- previous_findings now parses the RENDERER's actual format via
  renderer.parse_finding_lines (the old regex matched a format nothing
  emitted — every finding was 🆕 forever and ✅ resolution never existed).
- config.gatekeeper and config.issues_enabled are honored (dead knobs).
- A model-failure retry cap per (PR, SHA) stops the infinite retry loop on
  permanently unparseable generations.
- Deadline awareness: start no new PR when the remaining budget can't fit a
  review, so a runner kill can't livelock the repo (LEARNINGS #24 class).
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any, Callable

from . import fixlane, gatekeeper, renderer, state  # noqa: F401 — tests patch engine.gatekeeper/renderer
from .config import RepoConfig
from .forges import ForgeAdapter, ForgeError, adapter_for
from .models import CycleReport  # CycleReport moved to models (L6 split)
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite
# sweep family moved to engine_omni (L6 split); run_cycle calls the steps,
# the aliased names stay re-exported because the tests import them from here
from .engine_omni import REVIEW_BUDGET_S as REVIEW_BUDGET_S  # noqa: F401 re-export
from .engine_omni import (ShadowSink, _ci_watch_step,
                          _fix_freshness_gate, _omnisweep_step, _retro_sweep)
from .engine_omni import _CI_BENIGN as _CI_BENIGN  # noqa: F401 re-export
from .engine_omni import _has_prior_findings as _has_prior_findings
from .engine_omni import _omni_completed_actions as _omni_completed_actions
from .engine_omni import _omni_fix_phase as _omni_fix_phase
from .engine_omni import _omni_readiness as _omni_readiness
from .engine_omni import _omni_report_body as _omni_report_body
from .engine_omni import _omni_reset_sweep as _omni_reset_sweep
from .engine_omni import _omni_upsert_issue as _omni_upsert_issue
from .engine_omni import _prior_findings as _prior_findings
from .engine_omni import _probe_head as _probe_head
from .engine_omni import _retro_review_pr as _retro_review_pr
from .models import Finding, PullRequest
from .outcomes import (FIX_FAILURES, TERMINAL_STEPS, FixResume, FixStatus, ReviewMark,
                       ReviewStep)
from .outcomes import fix_status as _fix_status
from .outcomes import raw_fix_status as _raw_status
from .state import CycleLock, CycleLockHeld
# single-decision steps moved to engine_steps (L6 split); the test-used names
# stay re-exported here
from .engine_steps import (_Cycle, _PMStep, _budget_short, _escalate_non_github,
                           _fixable_findings, _gate_findings, _is_dependency_skip,
                           _list_merged_guarded, _list_open_prs_guarded, _load_pm_shadow,
                           _merged_since, _on_model_unavailable, _park_plane_down,
                           _pm_belt_hit, _publish_review, _run_static_gate, _run_verify_gate)
from .engine_steps import MODEL_FAILURE_CAP as MODEL_FAILURE_CAP  # noqa: F401 re-export
from .engine_steps import _DIR_TEST_RE as _DIR_TEST_RE  # noqa: F401 re-export
from .engine_steps import _TEST_FILE_RE as _TEST_FILE_RE  # noqa: F401 re-export
from .engine_steps import _is_test_path as _is_test_path  # noqa: F401 re-export

log = logging.getLogger("fl4write.engine")


def _mirror_shas(mirrors: list[ForgeAdapter], repo: str, report: CycleReport) -> set[str]:
    """Mirror completeness set — degradation law: unreachable mirror logs+skips."""
    shas: set[str] = set()
    for m in mirrors:
        try:
            shas |= {pr.head_sha for pr in m.list_open_prs(repo)}
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — mirror degrade law

            report.mirror_degraded += 1
            log.warning("mirror %s degraded (log+skip, never abort): %s", m.name, exc)
    return shas


def _review_pr(
    pr: PullRequest,
    config: RepoConfig,
    primary: ForgeAdapter,
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None],
    shadow_sink: ShadowSink | None,
    st: dict[str, Any],
    report: CycleReport,
    run_fixes: bool,
    post_merge: bool = False,
    deadline: float | None = None,
) -> ReviewStep:
    """Review one PR. Contained: any failure logs and returns — the cycle and
    its state survive. The post-merge sweep treats "reviewed" and
    "model-failed-cap" as terminal. It records "shadow" separately for live
    cutover and stops on deferred outcomes ("diff-unavailable",
    "model-unavailable", "model-parked", "deferred", "fix-deferred") for
    later retry.
    Dependency filtering occurs separately before this function is called."""
    from .analyzer import ModelPlaneDown, ModelTruncated, ModelUnavailable, analyze

    if getattr(report, "_plane_down", False):
        # t_0a2166a1: a sibling review this cycle already classified the
        # plane as down — later PRs skip even the diff fetch and the verify
        # lane; zero spend while parked, and parked SHAs stay retryable.
        report.model_parked += 1
        return ReviewStep.MODEL_PARKED
    diff = get_diff(pr)
    if diff is None:
        # Diff fetch failed: DO NOT review (vacuous grounding posts 🎉 over
        # real findings — LEARNINGS #3) and DO NOT mark reviewed.
        report.skipped_diff_unavailable += 1
        report.alerts.append(f"diff unavailable for #{pr.number} — not reviewed, will retry")
        return ReviewStep.DIFF_UNAVAILABLE
    diff_files, diff_text = diff
    findings: list[Finding] = []
    deferred = _run_verify_gate(pr, config, primary, diff_files, findings, report, deadline)
    if deferred is not None:
        return deferred
    _run_static_gate(pr, config, primary, diff_files, diff_text, findings, report)
    if config.static_only:
        findings, dropped_here = _gate_findings(findings, [], config, report)
        _publish_review(pr, findings, False, dropped_here, config, primary,
                        shadow_sink, st, report, post_merge)
        return ReviewStep.SHADOW if config.shadow else ReviewStep.REVIEWED

    try:
        doc = analyze(pr, diff_files, diff_text, config)
    except ModelPlaneDown as exc:
        return _park_plane_down(pr, findings, config, primary, shadow_sink, report,
                                post_merge, exc)
    except ModelTruncated as exc:
        # GH #53: the provider answered but the completion was cut off at the
        # token budget — counted as a truncation, never as model-down.
        return _on_model_unavailable(pr, findings, config, primary, shadow_sink, st,
                                     report, post_merge, exc, truncated=True)
    except ModelUnavailable as exc:
        return _on_model_unavailable(pr, findings, config, primary, shadow_sink, st,
                                     report, post_merge, exc)
    st.get("model_failures", {}).pop(f"{pr.number}:{pr.head_sha[:10]}", None)

    findings, dropped_here = _gate_findings(findings, doc.findings, config, report)
    _publish_review(pr, findings, bool(doc.digest.get("_diff_truncated")), dropped_here,
                    config, primary, shadow_sink, st, report, post_merge)

    if run_fixes and config.fix.enabled and not config.shadow:
        fix_step = _dispatch_fixes(pr, findings, config, primary, st, report,
                                   post_merge=post_merge, deadline=deadline)
        if fix_step is not None:
            return fix_step

    return ReviewStep.SHADOW if config.shadow else ReviewStep.REVIEWED


def _dispatch_fixes(pr: PullRequest, findings: list[Finding], config: RepoConfig,
                    primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
                    *, post_merge: bool, deadline: float | None) -> ReviewStep | None:
    """Route a live review's findings to the fix lane (GitHub) or a single
    escalation (other forges). FIX_DEFERRED when fixes remain pending."""
    findings_for_fix = _fixable_findings(pr, findings, report)
    if primary.name != "github":
        _escalate_non_github(pr, findings_for_fix, config, primary, report)
        return None
    _fix_lane(pr, findings_for_fix, config, primary, st, report,
              post_merge=post_merge, deadline=deadline)
    if st["prs"][str(pr.number)].get("pending_fixes"):
        return ReviewStep.FIX_DEFERRED
    return None


def _fix_lane(
    pr: PullRequest,
    findings: list[Finding],
    config: RepoConfig,
    primary: ForgeAdapter,
    st: dict[str, Any],
    report: CycleReport,
    *, post_merge: bool = False, deadline: float | None = None,
) -> None:
    """Attempt fixes for Critical/Major findings; capped by fix_depth in state
    (which now PERSISTS across pushes — mark_reviewed merges, not replaces)."""
    from . import executor

    pr_state = st["prs"].setdefault(str(pr.number), {})
    pending = [f for f in findings if f.severity in ("Critical", "Major")]
    pr_state["pending_fix_sha"] = pr.head_sha
    pr_state["pending_fixes"] = [f.model_dump() for f in pending]
    for f in pending:
        if deadline is not None and time.monotonic() >= deadline:
            report.alerts.append(f"#{pr.number}: fix work deferred — cycle deadline reached")
            return
        depth = max(0, int(pr_state.get("fix_depth", 0)))
        try:
            blocked = fixlane.fix_allowed(pr, config, depth)
        except fixlane.FixLaneBlocked as exc:
            # Cycle-3 review: the -O-proof rail raise must not escape the
            # lane and kill the cycle — escalate exactly like a rail block.
            blocked = f"fix rail diverged from config ({exc})"
        if blocked is not None:
            body = fixlane.escalate(pr, [f], blocked)
            primary.create_comment(config.repo, pr.number, body)
            report.fix_escalations += 1
            if pr_state["pending_fixes"]:
                pr_state["pending_fixes"].pop(0)
            continue
        if not _fix_freshness_gate(primary, config, f, None if post_merge else pr.head_sha):
            if pr_state["pending_fixes"]:
                pr_state["pending_fixes"].pop(0)
            continue
        if deadline is not None and time.monotonic() >= deadline:
            report.alerts.append(f"#{pr.number}: fix work deferred — cycle deadline reached")
            return
        report.fix_attempts += 1
        try:
            result = executor.attempt_fix(pr, f, config, depth_used=depth)
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 — unexpected escape past the
            # containment belts must not lose the pending entry: it stays
            # queued and is re-derived next cycle (entries rebuild per lane).
            report.alerts.append(f"#{pr.number}: fix attempt crashed, entry kept: {type(exc).__name__}")
            report.fix_failures += 1
            continue
        if pr_state["pending_fixes"]:
            pr_state["pending_fixes"].pop(0)
        status = _fix_status(result)
        if status is FixStatus.PR_OPENED:
            report.fix_prs_opened += 1
            pr_state["fix_depth"] = depth + 1
        elif status in FIX_FAILURES:
            # enumerated failure classes (the Architect's V2): every outcome
            # is COUNTED; the summarizing alert fires once at cycle end
            report.fix_failures += 1
            report._fix_failure_notes.append(
                f"#{pr.number} {status.value}: {str(result.get('reason'))[:80]}")
        elif status is FixStatus.BLOCKED:
            report.fix_escalations += 1
        elif status is FixStatus.SKIPPED:
            # policy skip (dependency PR): not a failure, but never silent
            report._fix_failure_notes.append(f"#{pr.number} skipped: {result.get('reason')}")
        else:
            # Sol audit: malformed results had no denominator — count + surface
            report.fix_failures += 1
            report._fix_failure_notes.append(f"#{pr.number} unknown-status {_raw_status(result)!r}")
    pr_state.pop("pending_fixes", None)
    pr_state.pop("pending_fix_sha", None)


def _resume_fix_lane(pr, config, primary, st, report, run_fixes, deadline, *, post_merge=False):
    """Resume only unattempted fixes; a completed review stays completed.

    Returns a FixResume: "shadow" in shadow mode, "gated-off" when the fix lane is
    structurally disabled (fix.enabled=false or non-GitHub primary),
    "skipped-no-flag" when fix.enabled=true but --fixes was not passed on this
    run, "dropped" when a stale/malformed record was cleared, and "attempted"
    when the lane actually executed for this PR."""
    if config.shadow:
        return FixResume.SHADOW
    if not config.fix.enabled or primary.name != "github":
        return FixResume.GATED_OFF
    if not run_fixes:
        return FixResume.SKIPPED_NO_FLAG
    rec = st["prs"].get(str(pr.number), {})
    if rec.get("pending_fix_sha") != pr.head_sha:
        rec.pop("pending_fixes", None)
        rec.pop("pending_fix_sha", None)
        return FixResume.DROPPED
    from pydantic import ValidationError
    try:
        rows = rec.get("pending_fixes", [])
        if not isinstance(rows, list):
            raise ValueError("pending fixes must be a list")
        findings = [Finding.model_validate(row) for row in rows]
    except (ValidationError, ValueError, TypeError):
        rec.pop("pending_fixes", None)
        rec.pop("pending_fix_sha", None)
        report.alerts.append(f"#{pr.number}: malformed pending fixes dropped")
        return FixResume.DROPPED
    try:
        _fix_lane(pr, findings, config, primary, st, report,
                  post_merge=post_merge, deadline=deadline)
    except ForgeError as exc:
        report.alerts.append(f"#{pr.number}: deferred fix forge error contained: {exc}")
    return FixResume.ATTEMPTED


def _poll_fix_merges(config: RepoConfig, primary: ForgeAdapter, report: CycleReport,
                     deadline: float | None = None) -> None:
    """Revisit owned fix PRs even when no source PR needs another review."""
    from . import executor

    try:
        # bot_identity REQUIRED (post-merge build): the merge gate re-verifies
        # authorship against it — a missing identity fails every merge closed.
        merged = executor.check_and_merge_own_prs(config, primary.bot_login, deadline=deadline)
        report.fix_prs_merged += len(merged)  # Sol audit: was int += list
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — merge scan must not kill the cycle
        log.warning("merge scan failed for %s: %s", config.repo, exc)
        report.alerts.append("owned fix merge scan unavailable — will retry")



def _pm_dependency_skip(c: _Cycle, pr: PullRequest, pm_shadow: dict[str, str]) -> _PMStep | None:
    """None = not a dependency PR (review it normally)."""
    if not _is_dependency_skip(pr, c.config):
        return None
    c.report.skipped_dependency += 1
    if c.config.shadow:
        # F11-C002 (reopened F5-201): shadow NEVER writes live
        # per-PR terminal state nor advances the live watermark —
        # the old dependency-skip branch did both, so a live cutover
        # could miss a shadow-processed PR entirely
        pm_shadow[str(pr.number)] = pr.head_sha + ":dep"
        return _PMStep.SKIP
    state.mark_reviewed(c.st, pr.number, pr.head_sha, ReviewMark.DEPENDENCY_SKIP)
    return _PMStep.TERMINAL


def _pm_already_reviewed(c: _Cycle, pr: PullRequest, since: str) -> _PMStep:
    """Merged PR already reviewed at this SHA: resume pending fixes only."""
    config, st, report = c.config, c.st, c.report
    report.already_done += 1  # poll-invariant no-op: counted, never silent
    resume = FixResume(_resume_fix_lane(pr, config, c.primary, st, report, c.run_fixes,
                                        c.deadline, post_merge=True))
    state.save_state(c.state_path, st)
    if not st["prs"][str(pr.number)].get("pending_fixes"):
        return _PMStep.TERMINAL  # already reviewed at this SHA (e.g. while open)
    if config.shadow:
        # shadow touches no live belts — skip without mutation
        return _PMStep.SKIP
    if resume is FixResume.GATED_OFF:
        # PM 2026-09-16 (adversarial finding A1): a structurally
        # off fix lane (Forgejo cutover, fixes disabled, shadow)
        # used to wedge the merged sweep on this PR forever —
        # silent, un-healing, blocking every later merge. The
        # config opted out of fixes; the review itself is
        # complete, so drop the stale record WITH an alert and
        # let the sweep proceed.
        st["prs"][str(pr.number)].pop("pending_fixes", None)
        st["prs"][str(pr.number)].pop("pending_fix_sha", None)
        state.save_state(c.state_path, st)
        report.alerts.append(
            f"#{pr.number}: stale pending fixes dropped — fix lane is off "
            "(fixes disabled, shadow, or non-GitHub primary); review itself complete"
        )
        return _PMStep.TERMINAL
    # attempted-but-deferred (e.g. deadline): the record stays
    # for the next cycle's resume — but never silently
    report.alerts.append(
        f"#{pr.number}: merged sweep stalled — pending fixes await resume"
    )
    if not config.shadow:  # A2 (2026-09-16): shadow never owns the live watermark
        st.setdefault("merged_since", since)
    return _PMStep.STOP


def _pm_review(c: _Cycle, pr: PullRequest, pm_shadow: dict[str, str], since: str) -> _PMStep:
    try:
        outcome = ReviewStep(_review_pr(
            pr, c.config, c.primary, c.get_diff, c.shadow_sink, c.st, c.report, c.run_fixes,
            post_merge=True, deadline=c.deadline,
        ))
    except ForgeError as exc:
        c.report.alerts.append(f"#{pr.number}: forge error contained: {exc}")
        return _PMStep.STOP  # do not advance the watermark past unprocessed PRs
    state.save_state(c.state_path, c.st)  # checkpoint after each merged PR
    if outcome is ReviewStep.SHADOW:
        pm_shadow[str(pr.number)] = pr.head_sha
        c.report.postmerge_reviewed += 1
        return _PMStep.SKIP  # NOT terminal — the live cutover re-reviews and posts
    if outcome is ReviewStep.FIX_DEFERRED:
        c.report.postmerge_reviewed += 1
        if not c.config.shadow:  # A2 (2026-09-16): shadow never owns the live watermark
            c.st.setdefault("merged_since", since)
        return _PMStep.STOP
    if outcome in TERMINAL_STEPS:
        if outcome is ReviewStep.REVIEWED:
            c.report.postmerge_reviewed += 1
        return _PMStep.TERMINAL
    return _PMStep.STOP  # deferred (diff/model): watermark stops before this PR


def _store_pm_shadow(config: RepoConfig, st: dict[str, Any], pm_shadow: dict[str, str]) -> None:
    if config.shadow and pm_shadow:
        if len(pm_shadow) > 200:
            # F11-C016: the shadow belt is bounded — a long shadow soak must
            # not grow state without limit (entries beyond the newest 200 are
            # stale merges the live cutover has long passed)
            pm_shadow = dict(list(pm_shadow.items())[-200:])
        st["pm_shadow_seen"] = pm_shadow
    elif not config.shadow and isinstance(st.get("pm_shadow_seen"), dict):
        st.pop("pm_shadow_seen", None)


def _advance_pm_watermark(config: RepoConfig, st: dict[str, Any], merged_prs: list[PullRequest],
                          terminal: int, row_gap: int) -> None:
    # Shadow uses pm_shadow_seen as its private dedupe belt. Advancing the live
    # cursor here can bury earlier shadow-only rows when later rows are already
    # terminal in live state: `terminal` counts those later rows, while the
    # prefix slice still contains the shadow rows. A shadow sweep therefore
    # never owns the live watermark.
    if terminal and not config.shadow:
        if row_gap >= 0 and terminal > row_gap:
            # MECE round-6 (luna-max F6-C013): never advance past a malformed
            # row — the sweep re-lists it next cycle and the alert persists
            terminal = row_gap
        terminal_prs = [p for p in merged_prs[:terminal]]
        if terminal_prs:
            state.advance_merged_watermark(st, terminal_prs[-1].merged_at)


def _post_merge_sweep(
    config: RepoConfig,
    primary: ForgeAdapter,
    state_path: Path,
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None],
    shadow_sink: ShadowSink | None,
    st: dict[str, Any],
    report: CycleReport,
    run_fixes: bool,
    deadline: float | None,
) -> set[int]:
    """Post-merge review mode (LEARNINGS #24): review PRs merged since the
    watermark — this org's PRs open and merge in ~60s, invisible to the
    open-PR poller. Findings land as post-merge comments; fixes ride follow-up
    PRs off the PR head (an ancestor of main once merged).

    Watermark law: it only advances past TERMINALLY-processed PRs (oldest
    first), so deferred ones (diff/model unavailable) are retried next cycle.
    At-most-once never depends on it: the head-SHA predicate + persistent-
    comment marker hold even on a full rewind. Returns the PR numbers this
    sweep considered — prune keeps their records one cycle so a rewind
    re-list hits the head-SHA guard, not a fresh model call."""
    since = _merged_since(st, config)
    listed = _list_merged_guarded(primary, config, report, since)
    if listed is None:
        return set()
    merged_prs, row_gap = listed
    c = _Cycle(config, primary, state_path, get_diff, shadow_sink, st, report, run_fixes, deadline)

    # The cap bounds MODEL WORK (reviews), not list position: PRs already
    # terminal at this SHA (reviewed while open, dependency-skipped) pass
    # through free — otherwise a free-to-skip PR could starve a same-second
    # sibling behind it (caught by the same-second cap-split regression).
    terminal = 0  # watermark position: PRs terminally processed, oldest first
    reviewed_budget = 0
    considered: set[int] = set()
    pm_shadow = _load_pm_shadow(config, st)
    for pr in merged_prs:
        considered.add(pr.number)
        if _pm_belt_hit(pm_shadow, pr):
            continue  # already shadow-reviewed at this SHA — belt, not terminal
        if _budget_short(deadline):
            report.alerts.append("post-merge sweep deferred — cycle deadline reached")
            break
        step = _pm_dependency_skip(c, pr, pm_shadow)
        if step is None and not state.needs_review(st, pr.number, pr.head_sha):
            step = _pm_already_reviewed(c, pr, since)
        elif step is None:
            if reviewed_budget >= config.post_merge.max_per_cycle:
                report.alerts.append(
                    f"post-merge backlog: merged PRs pending beyond this cycle's cap "
                    f"({config.post_merge.max_per_cycle}) — resuming next cycle"
                )
                break  # watermark stops BEFORE this unprocessed PR
            step = _pm_review(c, pr, pm_shadow, since)
            reviewed_budget += 1
        if step is _PMStep.STOP:
            break
        if step is _PMStep.TERMINAL:
            terminal += 1

    _store_pm_shadow(config, st, pm_shadow)
    _advance_pm_watermark(config, st, merged_prs, terminal, row_gap)
    return considered


def _bind_adapters(config: RepoConfig) -> tuple[ForgeAdapter, list[ForgeAdapter]]:
    primary_name = next(k for k, b in config.forges.items() if b.role == "primary")
    primary: ForgeAdapter = adapter_for(config.forges[primary_name])
    primary.bot_login = config.bot_login
    mirrors = [adapter_for(b) for b in config.forges.values() if b.role == "mirror"]
    for m in mirrors:
        m.bot_login = config.bot_login
    return primary, mirrors


def _resume_open_pr(c: _Cycle, pr: PullRequest) -> None:
    """Open PR already reviewed at this SHA: resume pending fixes only."""
    st, report = c.st, c.report
    resume = FixResume(_resume_fix_lane(
        pr, c.config, c.primary, st, report, c.run_fixes, c.deadline))
    if resume is FixResume.GATED_OFF:
        # Round-3 hunt: the twin post-merge path drops stale
        # records with an alert; the open path wedged silently
        # every cycle. Same drop, same alert, same rationale
        # (config opted out; the review itself is complete).
        rec = st.get("prs", {}).get(str(pr.number), {})
        if rec.pop("pending_fixes", None) is not None:
            rec.pop("pending_fix_sha", None)
            report.alerts.append(
                f"#{pr.number}: stale pending fixes dropped — fix lane is off "
                "(fixes disabled, shadow, or non-GitHub primary); review itself complete"
            )
    if resume is FixResume.ATTEMPTED:
        # Zero-findings review: mirror the post-merge stall
        # alert — attempted-but-deferred fixes here were
        # equally silent while the watermark moved on.
        pending = st.get("prs", {}).get(str(pr.number), {}).get("pending_fixes") or []
        if pending:
            report.alerts.append(
                f"#{pr.number}: open-PR sweep stalled — "
                f"{len(pending)} pending fixes await resume"
            )


def _open_pr_step(c: _Cycle, pr: PullRequest, mirror_shas: set[str], trigger_reason: str) -> None:
    config, st, report = c.config, c.st, c.report
    mirror_seen = pr.head_sha in mirror_shas
    if mirror_seen and trigger_reason == "mirror":
        report.mirror_dedup += 1  # SHA-dedup skip: counted, never silent
        return  # mirrored PRs are never reviewed twice
    if _is_dependency_skip(pr, config):
        report.skipped_dependency += 1
        if config.shadow:
            # F14-C001 (reopened F5-201): shadow never writes the
            # live reviewed marker — a later LIVE run must still
            # see this PR as unreviewed
            return
        state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.DEPENDENCY_SKIP)
        return
    if not state.needs_review(st, pr.number, pr.head_sha):
        report.already_done += 1  # poll-invariant no-op: counted, never silent
        _resume_open_pr(c, pr)
        state.save_state(c.state_path, st)
        return
    try:
        _review_pr(pr, config, c.primary, c.get_diff, c.shadow_sink, st, report, c.run_fixes,
                   deadline=c.deadline)
    except ForgeError as exc:
        # Per-PR containment (audit C7): a throttled/broken call
        # must not abort the cycle or lose already-reviewed state.
        report.alerts.append(f"#{pr.number}: forge error contained: {exc}")
        log.warning("forge error on %s#%s (contained): %s", config.repo, pr.number, exc)
    state.save_state(c.state_path, st)  # checkpoint after each PR


def _open_pr_sweep(c: _Cycle, prs: list[PullRequest], mirror_shas: set[str],
                   trigger_reason: str) -> tuple[set[int], bool]:
    """Review the open PRs. Returns (open_numbers, truncated_by_deadline)."""
    open_numbers: set[int] = set()
    for pr in prs:
        open_numbers.add(pr.number)
        c.report.scanned += 1
        if _budget_short(c.deadline):
            c.report.alerts.append("cycle deadline reached — remaining PRs deferred to next cycle")
            return open_numbers, True
        _open_pr_step(c, pr, mirror_shas, trigger_reason)
    return open_numbers, False


def _merged_lanes(c: _Cycle) -> tuple[set[int], bool]:
    """Post-merge, ci_watch, retro and omnisweep lanes, in that order.
    Returns (merged_keep, merged_lane_failed) — the prune barrier inputs."""
    config, report, deadline = c.config, c.report, c.deadline
    merged_keep: set[int] = set()
    merged_lane_failed = False  # F13-C002: prune barrier
    if config.post_merge.enabled:
        # BEFORE prune_closed: the sweep's head-SHA guard must see this
        # cycle's merged records before prune could drop them.
        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — post-merge deferred")
            report._merged_listing_incomplete = True
        else:
            try:
                merged_keep = _post_merge_sweep(
                    config, c.primary, c.state_path, c.get_diff, c.shadow_sink, c.st,
                    report, c.run_fixes, deadline,
                )
            except ForgeError as exc:
                # F13-C002: a failed merged listing must not authorize
                # destructive pruning (empty keep set = closed!)
                report.alerts.append(f"post-merge degraded ({exc}) — prune barred")
                merged_lane_failed = True
                report.note_listing_failure()

    if config.ci_watch.enabled:
        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — ci_watch deferred")
        else:
            _ci_watch_step(config, c.primary, c.st, report, c.run_fixes, deadline)

    if config.retro_audit.enabled:
        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — retro deferred")
            report._merged_listing_incomplete = True
        else:
            try:
                merged_keep |= _retro_sweep(
                    config, c.primary, c.state_path, c.get_diff, c.shadow_sink, c.st,
                    report, deadline,
                )
            except ForgeError as exc:
                report.alerts.append(f"retro degraded ({exc}) — prune barred")
                merged_lane_failed = True
                report.note_listing_failure()

    if config.omnisweep.enabled:
        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — omnisweep deferred")
        else:
            _omnisweep_step(
                config, c.primary, c.state_path, c.shadow_sink, c.st, report, deadline,
            )
    return merged_keep, merged_lane_failed


def _issues_lane(c: _Cycle) -> None:
    from . import issues as issues_lane

    # F12-C004 (reopened F11-C011): re-check the budget BEFORE the
    # lane — earlier lanes may have consumed it (model/forge calls).
    # F13-C001: the summary must exist even when the lane is
    # deferred (UnboundLocalError used to abort the whole cycle)
    issue_summary: dict = {}
    if _budget_short(c.deadline):
        c.report.alerts.append("cycle deadline reached — issues lane deferred")
    else:
        issue_summary = issues_lane.run_issues_cycle(
            c.config, c.st, c.primary, deadline=c.deadline)
    c.report.issues_triaged = issue_summary.get("triaged", 0)
    # F10-B003: a foreign-marker quarantine is a STRUCTURED cycle
    # alert — the lane claims per-cycle visibility; the claim must
    # land where operators actually look
    qn = issue_summary.get("quarantined", 0)
    if qn:
        c.report.alerts.append(
            f"issues lane: {qn} foreign triage marker(s) quarantined "
            "(no duplicate posted, watermark held) — remove the "
            "marker or triage the issue manually")


def _closing_lanes(c: _Cycle) -> None:
    """Acceptance metrics, owned-fix merges, and the fix-failure summary."""
    config, primary, report, deadline = c.config, c.primary, c.report, c.deadline
    if not config.shadow:
        from . import metrics

        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — acceptance metrics skipped")
        else:
            report.acceptance = metrics.acceptance_snapshot(primary, config)

    if (c.run_fixes and primary.name == "github"
            and config.fix.enabled and config.fix.merge_own_prs
            and not config.shadow):
        if _budget_short(deadline):
            report.alerts.append("cycle deadline reached — owned fix merges deferred")
        else:
            _poll_fix_merges(config, primary, report, deadline=deadline)

    if report.fix_failures:
        # ONE summarizing alert per cycle (V2) — alert fatigue is a
        # named org incident class; never one line per finding
        report.alerts.append(
            f"fix failures: {report.fix_failures} — " + "; ".join(getattr(report, "_fix_failure_notes", [])[:5])
        )


def run_cycle(
    config: RepoConfig,
    state_path: Path,
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None],
    trigger_reason: str = "cron",
    shadow_sink: ShadowSink | None = None,
    run_issues: bool = False,
    run_fixes: bool = False,
    deadline: float | None = None,
    only_pr: int | None = None,
) -> CycleReport:
    """One poll-invariant cycle. `reason` is annotation only — the predicate
    in state.needs_review decides; nothing bypasses it. `get_diff` is
    REQUIRED and may return None on fetch failure (skip, don't fake)."""
    report = CycleReport(repo=config.repo, shadow_only=config.shadow)
    primary, mirrors = _bind_adapters(config)

    try:
        with CycleLock(state_path.with_suffix(".lock")):
            st = state.load_state(state_path)
            c = _Cycle(config, primary, state_path, get_diff, shadow_sink, st, report,
                       run_fixes, deadline)
            mirror_shas = _mirror_shas(mirrors, config.repo, report)
            prs, listing_failed = _list_open_prs_guarded(primary, config, report)
            if only_pr is not None:
                prs = [p for p in prs if p.number == only_pr]
            open_numbers, truncated_by_deadline = _open_pr_sweep(c, prs, mirror_shas, trigger_reason)

            # Targeted single-PR invocation never touches unrelated lanes or state pruning.
            if only_pr is not None:
                state.save_state(state_path, st)
                return report

            # F11-C011 (reopened F6-C016/C017): every post-review lane checks
            # the remaining budget BEFORE starting — the deadline used to stop
            # review work but the issues/metrics lanes still ran model/forge
            # calls past expiry, defeating the inner budget (outer kill risk)
            if _budget_short(deadline):
                report.alerts.append("cycle deadline reached — post-review lanes deferred to next cycle")
                state.save_state(state_path, st)
                return report
            merged_keep, merged_lane_failed = _merged_lanes(c)

            # MECE round-4 (luna F4-002): never prune on a listing FAILURE or
            # deadline truncation — empty open_numbers would delete every
            # per-PR record as if the PRs had closed (re-review storms + lost
            # fix-depth/model-failure state on the next healthy cycle)
            # MECE round-6 (luna-max F6-C003): never prune under shadow either
            # — a dry-run must not delete live records
            if (not listing_failed and not truncated_by_deadline
                    and not config.shadow and not merged_lane_failed
                    and not report._merged_listing_incomplete):
                st["open_ids"] = sorted(open_numbers)  # F8-C002: for tiers
                state.prune_closed(st, open_numbers | merged_keep)

            if run_issues and config.issues_enabled:
                _issues_lane(c)
            _closing_lanes(c)
            state.save_state(state_path, st)
    except CycleLockHeld as exc:
        log.warning("cycle lock held — skipping this cycle (never double-post): %s", exc)
        report.alerts.append(f"LOCK HELD: {exc}")
        report.scanned = 0
    except state.StateIOError as exc:
        report.alerts.append(str(exc))
    return report
