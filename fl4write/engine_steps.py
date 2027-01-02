"""Engine steps: the single-decision helpers the engine's sweeps compose.

Extracted from engine.py (structure-debt split). Every helper here is one
phase of a review or a listing guard; the ORCHESTRATION (run_cycle, the
post-merge sweep, the fix lane) stays in engine.py so its module-level names
remain the patch seams tests rely on. Nothing here calls an engine-level name.
"""

from __future__ import annotations

import logging
import re
import time
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from . import fixlane, gatekeeper, renderer, state
from .config import RepoConfig
from .engine_omni import REVIEW_BUDGET_S, ShadowSink, _prior_findings
from .forges import ForgeAdapter, ForgeError
from .models import CycleReport, Finding, PullRequest
from .outcomes import ReviewMark, ReviewStep
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite

# same logger name as the engine: operators and tests filter on it
log = logging.getLogger("fl4write.engine")

MODEL_FAILURE_CAP = 3  # per (PR, head SHA); exceed = alert-and-stop retrying
_TRUNCATION_LABEL = "completion truncated at the token budget (not model-down)"  # GH #53

# F10-E004 (sol DOM-E): test discovery must cover the standard conventions —
# *_test.go/_test.rs/_test.ts/_test.js, *.test.* and *.spec.* for the JS/TS
# families, python test_* files, and the __tests__/ + tests?/ directory
# conventions for non-python files. Widening matters: a changed test that
# discovery misses bypasses the deterministic verifier SILENTLY (no UNVERIFIED
# state); one it flags but cannot target degrades to UNVERIFIED, never a false
# Critical.
_TEST_FILE_RE = re.compile(
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.(go|rs|ts|js)|"
    r"[^/]+\.(test|spec)\.(ts|js|tsx|jsx|mjs|cjs)|tests?\.py)$"
)
_DIR_TEST_RE = re.compile(
    r"(^|/)(__tests__/|tests?/)[^/]+\.(ts|js|tsx|jsx|mjs|cjs|go|rs)$"
)


def _is_test_path(path: str) -> bool:
    """Single source of truth for 'is this changed file a test?' — used by
    the deterministic verify gate (python files are targetable by pytest;
    every other convention must reach the UNVERIFIED degrade, never silence)."""
    return bool(_TEST_FILE_RE.search(path) or _DIR_TEST_RE.search(path))


def _budget_short(deadline: float | None, margin: float = 0) -> bool:
    """True when the remaining cycle budget cannot fit one more review."""
    return deadline is not None and (deadline - time.monotonic()) < REVIEW_BUDGET_S + margin


@dataclass
class _Cycle:
    """The per-cycle context every sweep step shares (one state owner)."""

    config: RepoConfig
    primary: ForgeAdapter
    state_path: Path
    get_diff: Callable[[PullRequest], tuple[set[str], str] | None]
    shadow_sink: ShadowSink | None
    st: dict[str, Any]
    report: CycleReport
    run_fixes: bool
    deadline: float | None


# ---------------------------------------------------------------- review steps

def _verify_eligible(pr: PullRequest, config: RepoConfig, primary: ForgeAdapter,
                     test_like: list[str], deadline: float | None) -> bool:
    # Rails (audit A2): NEVER on fork PRs (hostile by org law); GitHub-only
    # (the fetch is github.com — on Forgejo it silently died per-cycle).
    # Budget (audit A7): verify can cost ~500s worst case — reserve it or skip.
    return bool(
        test_like and config.verify_tests and not config.shadow
        and not pr.is_fork and primary.name == "github"
        and (deadline is None or (deadline - time.monotonic()) > REVIEW_BUDGET_S + 500)
    )


def _count_unverified(pr: PullRequest, verify_outcome: dict[str, str], report: CycleReport) -> None:
    if verify_outcome.get("status") != "unverified":
        return
    if verify_outcome.get("kind") == "policy":
        report.verify_unverified_policy += 1
    else:
        report.verify_unverified_infra += 1
        report.alerts.append(
            f"#{pr.number}: diff's own tests UNVERIFIED (infra: "
            f"{verify_outcome.get('reason') or 'unknown'}) — deterministic check did not run"
        )


def _run_verify_gate(pr: PullRequest, config: RepoConfig, primary: ForgeAdapter,
                     diff_files: set[str], findings: list[Finding], report: CycleReport,
                     deadline: float | None) -> ReviewStep | None:
    """Deterministic spec check first: run the diff's own tests (sandboxed).
    Appends the failing-test Critical to `findings`; returns DEFERRED when
    verify consumed the review budget, else None (continue to the model)."""
    test_like = sorted(p for p in diff_files if _is_test_path(p))
    if not _verify_eligible(pr, config, primary, test_like, deadline):
        return None
    from . import executor as _ex

    verify_outcome: dict[str, str] = {}
    failing = _ex.verify_diff_tests(pr, config, test_like, deadline=deadline,
                                    outcome=verify_outcome)
    _count_unverified(pr, verify_outcome, report)
    if failing is not None:
        findings.append(failing)
        report.alerts.append(
            f"#{pr.number}: diff's own tests FAIL at head — deterministic Critical filed"
        )
        # MECE round-6 (luna-max F6-C016): verify consumed the budget —
        # re-check BEFORE starting model work even when it FAILED (the
        # deterministic finding posts on a later cycle with the model)
        if _budget_short(deadline):
            report.alerts.append(f"#{pr.number}: verify consumed the review budget — deferred")
            return ReviewStep.DEFERRED
    elif _budget_short(deadline, 5):
        # MECE round-3 (glm F3-3): verify_tests can consume ~500s of a
        # ~90s review budget — defer the analyze rather than overrun the
        # whole cycle on one PR (the old comment claimed a later gate
        # that never existed)
        report.alerts.append(f"#{pr.number}: verify consumed the review budget — deferred")
        return ReviewStep.DEFERRED
    return None


def _run_static_gate(pr: PullRequest, config: RepoConfig, primary: ForgeAdapter,
                     diff_files: set[str], diff_text: str, findings: list[Finding],
                     report: CycleReport) -> None:
    """Deterministic MP1-MP9 static/comorbidity check on changed PR files."""
    if not (config.static_checks or config.comorbidity_sweep):
        return
    from . import comorbidity  # noqa: PLC0415

    try:
        hits = comorbidity.scan_diff(
            diff_text,
            config,
            file_loader=lambda p: primary.get_file(config.repo, p, pr.head_sha),
            whole_file=config.comorbidity_sweep,
        )
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — static gate degrades without killing review
        log.warning("static gate failed for %s#%s: %s", config.repo, pr.number, exc)
        report.alerts.append(f"#{pr.number}: static check degraded: {type(exc).__name__}")
        return
    seen = {(f.path, f.line, f.message) for f in findings}
    for item in hits:
        key = (item.path, item.line, item.message)
        if key not in seen:
            seen.add(key)
            findings.append(item)


def _post_deterministic(pr: PullRequest, deterministic: list[Finding], config: RepoConfig,
                        primary: ForgeAdapter, shadow_sink: ShadowSink | None,
                        post_merge: bool) -> None:
    """Post ONLY the model-independent verify finding (model plane is out)."""
    rh = f"{pr.head_sha[:12]}{len(deterministic):04x}"
    body = renderer.render_review(
        pr, deterministic, config, rh, [], diff_truncated=False,
        post_merge=post_merge)
    if config.shadow:
        if shadow_sink:
            shadow_sink(config.repo, pr.number, body)
        return
    existing = primary.get_persistent_comment(config.repo, pr.number)
    if existing:
        primary.update_comment(config.repo, pr.number, existing[0], body)
    else:
        primary.create_comment(config.repo, pr.number, body)


def _park_plane_down(pr: PullRequest, findings: list[Finding], config: RepoConfig,
                     primary: ForgeAdapter, shadow_sink: ShadowSink | None,
                     report: CycleReport, post_merge: bool, exc: Exception) -> ReviewStep:
    """t_0a2166a1: NO route answered — 402 unfunded / refused / unset key.
    Post the deterministic verify finding if the verify lane produced one
    (F6-C007: verify evidence is model-independent), then PARK: zero
    model_failures counters, no terminal mark, no needs_review loss. The live
    burn this prevents: evo-x2-ec#5 hit 2/3 of its cap on the 2026-11-20
    18:00 cycle with the plane down; one more blind cycle would have
    terminalized a real PR SHA with no analysis ever produced."""
    deterministic = [f for f in findings if f.category in ("CI", "Static")]
    if deterministic:
        _post_deterministic(pr, deterministic, config, primary, shadow_sink, post_merge)
        report.reviewed += 1
        report.findings_total += len(deterministic)
        report.alerts.append(
            f"#{pr.number}: model plane down — deterministic verify finding "
            f"posted (model analysis parked, zero failure counters)")
    if not report.model_parked:
        report.alerts.append(
            f"model plane down — reviews PARKED this cycle, zero failure "
            f"counters written: {exc}")
    report.model_parked += 1
    report._plane_down = True
    log.warning("model plane down for %s#%s (parked, no counters): %s",
                config.repo, pr.number, exc)
    return ReviewStep.MODEL_PARKED


def _bump_model_failures(st: dict[str, Any], pr: PullRequest) -> int:
    key = f"{pr.number}:{pr.head_sha[:10]}"
    fails = int(st.get("model_failures", {}).get(key, 0)) + 1
    st.setdefault("model_failures", {})[key] = fails
    return fails


def _unavailable_after_deterministic(pr: PullRequest, deterministic: list[Finding],
                                     config: RepoConfig, primary: ForgeAdapter,
                                     shadow_sink: ShadowSink | None, st: dict[str, Any],
                                     report: CycleReport, post_merge: bool,
                                     truncated: bool = False) -> ReviewStep:
    # MECE round-6 (luna-max F6-C007): the deterministic verify
    # finding must never be swallowed by a model outage — post it now
    # (verify evidence is model-independent), then mark reviewed
    _post_deterministic(pr, deterministic, config, primary, shadow_sink, post_merge)
    report.reviewed += 1
    report.findings_total += len(deterministic)
    cause = _TRUNCATION_LABEL if truncated else "model unavailable"
    if config.shadow:
        report.alerts.append(
            f"#{pr.number}: {cause} — deterministic verify finding "
            f"posted to the shadow sink (live retries under its own cap)")
        return ReviewStep.MODEL_UNAVAILABLE
    # F11-C003 (reopened F6-C007): posting the deterministic finding
    # must NOT terminalize the SHA — the old mark_reviewed made
    # 'reviewed:1' and needs_review False, so the deferred model
    # analysis was NEVER retried and other defects at this SHA were
    # permanently invisible. The SHA stays reviewable under the
    # ordinary model-failure cap; the edit-in-place comment is
    # idempotent while only the deterministic finding exists.
    fails = _bump_model_failures(st, pr)
    report.alerts.append(
        f"#{pr.number}: {cause} — deterministic verify finding posted "
        f"(model analysis deferred; attempt {fails}/{MODEL_FAILURE_CAP} at this SHA)")
    if fails >= MODEL_FAILURE_CAP:
        state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.MODEL_FAILED_CAP)
        report.alerts.append(
            f"#{pr.number}: model failed {fails}x at this SHA after the "
            f"deterministic finding — needs human look")
        return ReviewStep.MODEL_FAILED_CAP
    return ReviewStep.MODEL_UNAVAILABLE


def _on_model_unavailable(pr: PullRequest, findings: list[Finding], config: RepoConfig,
                          primary: ForgeAdapter, shadow_sink: ShadowSink | None,
                          st: dict[str, Any], report: CycleReport, post_merge: bool,
                          exc: Exception, truncated: bool = False) -> ReviewStep:
    deterministic = [f for f in findings if f.category in ("CI", "Static")]
    if deterministic:
        return _unavailable_after_deterministic(
            pr, deterministic, config, primary, shadow_sink, st, report, post_merge,
            truncated=truncated)
    # GH #53: an answered-but-truncated completion is NOT model-down — its
    # own counter keeps `model_down` a truthful outage signal.
    if truncated:
        report.model_truncated += 1
    else:
        report.model_unavailable += 1
    cause = "completion truncated" if truncated else "model unavailable"
    # MECE round-6 (luna-max F6-C005): shadow runs must not consume the
    # LIVE model-failure counters or reach the live model-failed-cap — the
    # live cutover then never retries the SHA
    if config.shadow:
        log.warning("%s for %s#%s (shadow): %s", cause, config.repo, pr.number, exc)
        return ReviewStep.MODEL_UNAVAILABLE
    fails = _bump_model_failures(st, pr)
    if fails >= MODEL_FAILURE_CAP:
        # Terminal: stop retrying this SHA (the alert asks for a human);
        # mark it so a re-listed PR is not re-modeled every sweep.
        state.mark_reviewed(st, pr.number, pr.head_sha, ReviewMark.MODEL_FAILED_CAP)
        report.alerts.append(f"#{pr.number}: model failed {fails}x at this SHA — needs human look")
        return ReviewStep.MODEL_FAILED_CAP
    if truncated:
        # "retried" would be false wherever the raised-budget retry cannot run
        # (budget proxy, no headroom, an opted-out caller); that retry is
        # logged where it happens — this alert states only the deferral
        report.alerts.append(
            f"#{pr.number}: {_TRUNCATION_LABEL} — deferred; "
            f"attempt {fails}/{MODEL_FAILURE_CAP} at this SHA: {exc}")
    log.warning("%s for %s#%s: %s", cause, config.repo, pr.number, exc)
    return ReviewStep.MODEL_UNAVAILABLE


def _gate_findings(findings: list[Finding], model_findings: list[Finding],
                   config: RepoConfig, report: CycleReport) -> tuple[list[Finding], int]:
    """Gatekeeper-filter the model findings; returns (findings, dropped here)."""
    deterministic = [f for f in findings if f.category in ("CI", "Static")]
    findings = [f for f in findings if f.category not in ("CI", "Static")] + model_findings
    dropped_here = 0  # MECE round-4 (luna F4-006): per-PR count for the comment
    if findings and config.gatekeeper:
        findings, dropped, failed_open = gatekeeper.filter_findings(findings, config)
        report.gatekeeper_dropped += dropped
        dropped_here = dropped
        if failed_open:
            report.gatekeeper_failed += 1
    # the deterministic verify finding is NEVER gatekeeper-droppable (A4)
    return deterministic + findings, dropped_here


def _publish_review(pr: PullRequest, findings: list[Finding], diff_truncated: bool,
                    dropped_here: int, config: RepoConfig, primary: ForgeAdapter,
                    shadow_sink: ShadowSink | None, st: dict[str, Any],
                    report: CycleReport, post_merge: bool) -> None:
    """Render, post (or shadow-sink), mark reviewed, emit review telemetry."""
    rh = f"{pr.head_sha[:12]}{len(findings):04x}"
    previous: list[Finding] = []
    existing = primary.get_persistent_comment(config.repo, pr.number)
    if existing:
        previous = _prior_findings(existing[1])
    body = renderer.render_review(
        pr, findings, config, rh, previous,
        gatekeeper_dropped=dropped_here or 0,
        diff_truncated=diff_truncated,
        post_merge=post_merge,
    )
    if config.shadow:
        if shadow_sink:
            shadow_sink(config.repo, pr.number, body)
        report.shadow_only = True
    elif existing:
        primary.update_comment(config.repo, pr.number, existing[0], body)
    else:
        primary.create_comment(config.repo, pr.number, body)
    state.mark_reviewed(st, pr.number, pr.head_sha,
                        ReviewMark.SHADOW if config.shadow else ReviewMark.REVIEWED,
                        len(findings))
    report.reviewed += 1
    report.findings_total += len(findings)

    # finding-level severity into telemetry (the gap: the quality loop
    # couldn't measure "fixable findings per day" without this)
    from . import telemetry as _tel
    sev_counts = Counter(f.severity for f in findings)
    _tel.emit("review", repo=config.repo, pr=pr.number,
              findings_total=len(findings), severity=dict(sev_counts),
              lane="post-merge" if post_merge else "pr")


def _fixable_findings(pr: PullRequest, findings: list[Finding], report: CycleReport) -> list[Finding]:
    if any(f.category == "CI" for f in findings):
        # audit A5: a verify Critical anchors at the TEST file — the fix
        # lane patching it is structurally test-weakening. Human surface.
        report.alerts.append(
            f"#{pr.number}: failing-diff Critical posted for HUMAN action — "
            "the fix lane will not patch test files"
        )
        return [f for f in findings if f.category != "CI"]
    return findings


def _escalate_non_github(pr: PullRequest, findings_for_fix: list[Finding], config: RepoConfig,
                         primary: ForgeAdapter, report: CycleReport) -> None:
    # Comorbidity pass catch: the executor's PR/merge path is
    # GitHub-hardcoded — attempting anyway burns a model call then
    # dies as a contained error every cycle (silent feature death).
    # Fail LOUD as an escalation instead.
    blocked = "fix lane is GitHub-only in v1 — Forgejo repos are review/comment-only"
    # MECE round-1 (M3 DOM-C #7): escalate ONCE with the full finding
    # list — one comment per finding was comment-spam on FJ PRs
    escalatable = [f for f in findings_for_fix if f.severity in ("Critical", "Major")]
    if escalatable:
        primary.create_comment(config.repo, pr.number,
                               fixlane.escalate(pr, escalatable, blocked))
        report.fix_escalations += len(escalatable)


# -------------------------------------------------------------- listing guards

def _is_dependency_skip(pr: PullRequest, config: RepoConfig) -> bool:
    bot_authored = bool(pr.is_bot_author)
    return bot_authored and fixlane.dependency_depth(pr, pr.title, config) in ("skip",)


def _list_open_prs_guarded(primary: ForgeAdapter, config: RepoConfig,
                           report: CycleReport) -> tuple[list[PullRequest], bool]:
    """Open-PR listing with every degrade guard. Returns (prs, listing_failed);
    a failed or incomplete listing never authorizes destructive pruning."""
    try:
        prs = primary.list_open_prs(config.repo)
    except ForgeError as exc:
        report.note_listing_failure()
        report.alerts.append(f"primary unreachable: {exc}")
        log.warning("primary unreachable for %s: %s", config.repo, exc)
        return [], True
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # UltraQA round 2: a forge API SHAPE change (rows missing
        # fields, unexpected types) is an external-surface failure,
        # not a bug in the cycle — degrade this lane, never crash it.
        report.note_listing_failure()
        report.alerts.append(f"primary list_open_prs degraded: {exc}")
        log.warning("list_open_prs shape failure for %s (degraded): %s", config.repo, exc)
        return [], True

    # F9-C002: the listing ENVELOPE must be a list — a truthy dict
    # iterates its keys as 'rows' and used to pass the row guard while
    # listing_failed stayed False (prune then deleted live state)
    if not isinstance(prs, list):
        report.note_listing_failure()
        report.alerts.append(
            f"primary list_open_prs wrong envelope ({type(prs).__name__}; "
            "degraded this cycle)")
        return [], True

    # Adapter contract guard: garbage rows (None, dicts, strings from a
    # half-parsed API) are dropped with an alert — one bad row must not
    # crash the cycle (UltraQA round 2, ENG-garbage-rows). F11-C001:
    # a listing with dropped rows is INCOMPLETE — it must never
    # authorize destructive pruning or an open_ids replacement (the
    # drop used to leave listing_failed False and delete reviewed-PR
    # memory)
    if not all(isinstance(p, PullRequest) for p in prs):
        dropped_rows = sum(1 for p in prs if not isinstance(p, PullRequest))
        report.alerts.append(f"primary returned {dropped_rows} malformed PR rows (dropped)")
        log.warning("dropped %d malformed PR rows for %s", dropped_rows, config.repo)
        report.note_listing_failure()
        return [p for p in prs if isinstance(p, PullRequest)], True
    return prs, False


def _merged_since(st: dict[str, Any], config: RepoConfig) -> str:
    from datetime import datetime, timedelta, timezone

    since = state.merged_watermark(st)
    if not since:
        since = (
            datetime.now(timezone.utc) - timedelta(hours=config.post_merge.initial_lookback_h)
        ).isoformat()
    return since


def _merged_listing_failed(report: CycleReport, alert: str) -> None:
    report.alerts.append(alert)
    report._merged_listing_incomplete = True
    report.note_listing_failure()


def _list_merged_guarded(primary: ForgeAdapter, config: RepoConfig, report: CycleReport,
                         since: str) -> tuple[list[PullRequest], int] | None:
    """Merged-PR listing with degrade guards. None = lane skipped this cycle;
    else (rows, row_gap) where row_gap is the first malformed position (-1 =
    none) — the watermark may never cross it."""
    try:
        merged_prs = primary.list_merged_prs(config.repo, since)
    except ForgeError as exc:
        report.alerts.append(f"post-merge listing failed (skipped this cycle): {exc}")
        log.warning("merged-PR listing failed for %s: %s", config.repo, exc)
        report._merged_listing_incomplete = True
        report.note_listing_failure()
        return None
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        # UltraQA round 3: shape drift degrades the lane, never crashes
        _merged_listing_failed(report, f"post-merge listing degraded (skipped this cycle): {exc}")
        return None
    if not isinstance(merged_prs, list):
        # MECE round-6 (luna-max F6-C012): a truthy non-list envelope
        # (dict/None) crashed the row filter below — degrade loudly
        _merged_listing_failed(
            report,
            f"post-merge listing wrong shape ({type(merged_prs).__name__}; skipped this cycle)")
        return None
    _raw_rows = merged_prs
    merged_prs = [p for p in merged_prs if isinstance(p, PullRequest)]
    if len(merged_prs) == len(_raw_rows):
        return merged_prs, -1
    report._merged_listing_incomplete = True
    report.note_listing_failure()
    first_bad = next(i for i, r in enumerate(_raw_rows) if not isinstance(r, PullRequest))
    report.alerts.append(
        f"post-merge: {len(_raw_rows) - len(merged_prs)} malformed merged rows "
        f"(first at position {first_bad}) — watermark will NOT advance past them")
    return merged_prs, first_bad  # terminal may never cross the gap


class _PMStep(Enum):
    """What one merged PR did to the post-merge sweep's watermark walk."""

    SKIP = "skip"          # not terminal, keep walking (shadow belt)
    TERMINAL = "terminal"  # terminally processed: the watermark may pass it
    STOP = "stop"          # deferred: the watermark stops BEFORE this PR


def _load_pm_shadow(config: RepoConfig, st: dict[str, Any]) -> dict[str, str]:
    # MECE round-5 (sol F5-001): shadow runs keep their own dedupe belt and
    # never advance the live watermark — a shadow-reviewed merged PR must be
    # re-reviewed (posted) after the live cutover
    if config.shadow:
        sb = st.get("pm_shadow_seen")
        if isinstance(sb, dict):
            return {str(k): v for k, v in sb.items() if isinstance(v, str)}
    return {}


def _pm_belt_hit(pm_shadow: dict[str, str], pr: PullRequest) -> bool:
    """Already shadow-reviewed at this SHA — belt, not terminal. F13-C007:
    dependency skips are recorded as '<sha>:dep' — the bare compare
    re-considered the same shadow dependency every cycle."""
    _belt = pm_shadow.get(str(pr.number))
    return _belt == pr.head_sha or (_belt or "").startswith(pr.head_sha + ":dep")
