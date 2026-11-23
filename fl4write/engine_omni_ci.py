"""engine_omni_ci: the CI-watch lane behind run_cycle (split from engine_omni).

A red default-branch HEAD on an own repo summons review + fix: failing
check-runs are normalized, their annotations minted into findings, the fix
lane attempts one patch per finding, and no landed fix escalates to an issue.

Seams tests patch on ``fl4write.engine_omni`` (``_fix_freshness_gate``) are
resolved through that module at call time, never bound here at import.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from . import renderer, scrub
from .config import RepoConfig
from .forges import ForgeAdapter, ForgeError
from .models import CycleReport, Finding, PullRequest
from .outcomes import FIX_FAILURES, FixStatus, fix_status, raw_fix_status
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite

log = logging.getLogger("fl4write.engine_omni")

# CI-watch conclusions that mean RED (everything not in the benign set).
_CI_BENIGN = {"success", "skipped", "neutral", "canceled", "cancelled"}


def _ci_watch_step(
    config: RepoConfig,
    primary: ForgeAdapter,
    st: dict[str, Any],
    report: CycleReport,
    run_fixes: bool,
    deadline: float | None = None,
) -> None:
    """CEO directive 2026-09-01: a red default-branch HEAD on an OWN repo
    summons review + fix. SHA-keyed (state['ci_acted:{sha}']) — no timestamp
    watermark, self-healing on the next commit, same law as the head-SHA
    predicate. Findings come from the failing checks' annotations (a
    deterministic signal — the model is never asked to invent them); the fix
    lane attempts one patch per finding; no fix landing escalates to an issue.
    Contained: any failure logs and returns."""
    from . import engine_omni as _eo

    queried = _ci_head_and_runs(config, primary, report)
    if queried is None:
        return
    head, runs = queried
    failing = _ci_failing_runs(runs)[: config.ci_watch.max_checks]
    if not failing:
        st.pop("ci_red_sha", None)
        return
    report.ci_red_heads += 1
    if st.get(f"ci_acted:{head}"):
        return  # already acted at this SHA — a new commit re-arms the watch
    # MECE round-2 (terra F2-004): acted is set only after a SUCCESSFUL
    # action below; an escalation failure stays un-acted and retries.

    findings, summaries = _ci_findings_and_summaries(config, primary, failing)
    if findings:
        findings = _ci_keep_file_findings(config, primary, head, findings)

    if deadline is not None and (deadline - time.monotonic()) < _eo.REVIEW_BUDGET_S:
        # MECE round-6 (luna-max F6-C017): never start fix/escalation work
        # after the cycle budget expired — defer to a later cycle, and do NOT
        # persist the acted belt (the head stays summonable)
        report.alerts.append("ci_watch: cycle deadline reached — red head deferred to next cycle")
        return
    if findings and run_fixes and config.fix.enabled and not config.shadow and primary.name == "github":
        opened = _ci_fix_red_head(config, primary, report, head, findings, deadline)
    else:
        opened = 0

    if not opened and config.ci_watch.escalate_issues and not config.shadow:
        _ci_escalate(config, primary, st, report, head, failing, summaries, findings)
    elif opened:
        st[f"ci_acted:{head}"] = True
    elif not config.shadow:
        # no fix opened and no escalation channel: acting again next cycle
        # changes nothing — mark acted to keep the red-head count honest (one
        # summon per SHA). MECE round-6 (luna-max F6-C004): shadow runs never
        # persist the live belt — the live cutover must still act on the head
        st[f"ci_acted:{head}"] = True


def _ci_head_and_runs(
    config: RepoConfig, primary: ForgeAdapter, report: CycleReport,
) -> tuple[str, list[Any]] | None:
    """Query and validate the red-head envelope: a full hex SHA plus a list
    of check-runs. None = degraded this cycle (logged or alerted)."""
    queried = primary.head_check_runs(config.repo)
    if queried is None:
        log.info("ci_watch: head check-runs unqueryable for %s (degraded this cycle)", config.repo)
        return None
    if not isinstance(queried, (tuple, list)) or len(queried) != 2:
        report.alerts.append("ci_watch: head_check_runs wrong shape (degraded this cycle)")
        return None
    head, runs = queried
    if not isinstance(head, str) or not head:
        report.alerts.append("ci_watch: head value unusable (degraded this cycle)")
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{40}", head):
        # MECE round-7 (terra F7-003): a non-hex 'head' crashed the synthetic
        # PR number int(head[:6], 16) on fixes-enabled cycles — unusable head,
        # degrade before any action
        report.alerts.append(
            f"ci_watch: head {head[:12]!r} is not a full hex SHA (degraded this cycle)")
        return None
    if not isinstance(runs, list):
        report.alerts.append("ci_watch: check-runs wrong shape (degraded this cycle)")
        return None
    return head, runs


def _ci_failing_runs(runs: list[Any]) -> list[dict[str, Any]]:
    """Completed, non-benign check-runs with forge-external fields coerced."""
    # UltraQA round 3 (P2): check-run fields are forge-external — coerce types
    # so a numeric name or dict conclusion degrades instead of crashing
    # (a dict is unhashable against the benign set).
    failing = []
    for r in runs:
        run = _ci_normalized_run(r)
        if run is not None and run["conclusion"] not in _CI_BENIGN:
            failing.append(run)
    return failing


def _ci_normalized_run(r: Any) -> dict[str, Any] | None:
    """One completed check-run with str conclusion/name and a usable id;
    None = not a completed run or unusable identity (skip, never crash)."""
    if not isinstance(r, dict):
        return None
    if r.get("status") != "completed":
        return None
    conclusion = r.get("conclusion")
    if not isinstance(conclusion, str):
        conclusion = "?"
    name = r.get("name")
    if not isinstance(name, str):
        name = "unnamed check"
    run_id = r.get("id")
    if isinstance(run_id, bool) or not isinstance(run_id, (str, int)) \
            or not str(run_id).strip():
        # F12-C005: bool ids are ints to isinstance — True would address
        # /check-runs/True/annotations and lose every file finding
        return None  # unusable run identity: skip, never crash (UltraQA P2)
    return dict(r, conclusion=conclusion, name=name, id=run_id)


def _ci_findings_and_summaries(
    config: RepoConfig, primary: ForgeAdapter, failing: list[dict[str, Any]],
) -> tuple[list[Finding], list[str]]:
    """Per failing run: one scrubbed summary line, then its annotation findings."""
    findings: list[Finding] = []
    summaries: list[str] = []
    for run in failing:
        name = run.get("name")
        if not isinstance(name, str):
            name = "unnamed check"
        summaries.append(_ci_summary_line(run, name))
        findings.extend(_ci_run_findings(config, primary, run, name))
    return findings, summaries


def _ci_summary_line(run: dict[str, Any], name: str) -> str:
    conclusion = run.get("conclusion") or "?"
    if not isinstance(conclusion, str):
        conclusion = "?"
    out = run.get("output")
    summary = out.get("summary") if isinstance(out, dict) else None
    summary = summary.strip() if isinstance(summary, str) else ""
    # CI check text is forge-external: single-line it before it lands in an
    # escalation body (UltraQA round 2, P2 — annotations/summaries bypass
    # the analyzer, so the scrub that protects posted findings doesn't run)
    return (f"- **{scrub.inline(name, 60)}** — {scrub.inline(conclusion, 20)}"
            + (f": {scrub.inline(summary, 300)}" if summary else ""))


def _ci_run_findings(
    config: RepoConfig, primary: ForgeAdapter, run: dict[str, Any], name: str,
) -> list[Finding]:
    """Findings minted from one failing run's actionable annotations."""
    # run ids were validated (non-bool str|int) when `failing` was built
    run_id = run.get("id")
    _anns_raw = (primary.check_annotations(config.repo, run_id)
                 if isinstance(run_id, (str, int)) and not isinstance(run_id, bool)
                 else None)
    # MECE round-6 (luna-max F6-C012): adapter envelopes are forge-
    # external — a truthy non-list (dict/None) used to crash the slice
    anns = _anns_raw if isinstance(_anns_raw, list) else []
    # Informational rows cannot direct repairs or consume the failure cap.
    # Missing levels retain compatibility with legacy forge annotations.
    actionable = [a for a in anns if isinstance(a, dict)
                  and a.get("level") not in ("notice", "warning")]
    findings: list[Finding] = []
    for a in actionable[: config.ci_watch.max_annotations]:
        if not a.get("path") or not a.get("message"):
            continue
        # MECE round-5 (sol F5-008): every annotation field is forge-
        # external — a numeric/object message crashed the slice below
        msg = a.get("message")
        if not isinstance(msg, str):
            msg = str(msg) if msg is not None else ""
        findings.append(
            Finding(
                rule_id="ci",
                severity="Major",
                path=scrub.inline(str(a["path"]), 200),
                line=_ci_annotation_line(a),
                category="CI",
                message=scrub.scrub(f"[{scrub.inline(name, 60)}] {msg[:400]}"),
            )
        )
    return findings


def _ci_annotation_line(a: dict[str, Any]) -> int:
    """start_line, else line, clamped to >= 1; unusable values anchor at 1."""
    try:
        raw_line = a.get("start_line")
        if raw_line is None or isinstance(raw_line, bool):
            raw_line = a.get("line")
        if isinstance(raw_line, bool) or raw_line is None:
            return 1
        return max(1, int(raw_line))
    except (TypeError, ValueError, OverflowError):
        return 1


def _ci_keep_file_findings(
    config: RepoConfig, primary: ForgeAdapter, head: str, findings: list[Finding],
) -> list[Finding]:
    """GH Actions emits RUN-LEVEL auto-annotations anchored at the workflow
    dir (path ".github", workflow line numbers — deprecation warnings,
    step failures). Those are not code findings: the fix lane fetches
    the anchored path and a directory is unfetchable (live 2026-09-03:
    every red head burned a fix attempt on ".github"). Mint findings
    only for paths that are FILES at the red head; None (unqueryable)
    keeps the finding — fail-open."""
    kept: list[Finding] = []
    for f in findings:
        is_file = primary.path_is_file(config.repo, f.path, ref=head)
        if is_file is False:
            log.info("ci_watch: dropped annotation at non-file path %s (run-level meta?)", f.path)
        else:
            kept.append(f)
    return kept


def _ci_fix_red_head(
    config: RepoConfig, primary: ForgeAdapter, report: CycleReport, head: str,
    findings: list[Finding], deadline: float | None,
) -> int:
    """Synthetic PR anchored at the red head: the fix lane fetches the file
    at this SHA, patches, tests sandboxed, opens a follow-up PR. A
    sha-derived number keeps branch names unique per red head. Returns the
    report's ci_fix_prs_opened count after the drain."""
    from . import engine_omni as _eo
    from . import executor

    synth = PullRequest(
        forge=primary.name,
        number=int(head[:6], 16),
        repo=config.repo,
        title=f"CI fix @ {head[:8]}",
        head_sha=head,
    )
    for f in findings[: config.ci_watch.max_annotations]:
        if not _eo._fix_freshness_gate(primary, config, f):
            continue
        if deadline is not None and time.monotonic() >= deadline:
            # Cycle-3: the deadline was checked once before this loop;
            # each attempt runs minutes, so recheck per finding.
            report.alerts.append("ci-watch fix work deferred — cycle deadline reached")
            break
        report.fix_attempts += 1
        # Cycle-3: one-shot synth context like omnisweep — bounded by
        # max_annotations, not by a tracked depth.
        try:
            result = executor.attempt_fix(synth, f, config, depth_used=0)
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001
            report.fix_failures += 1
            report._fix_failure_notes.append(f"ci@{head[:8]} crash: {type(exc).__name__}")
            break
        if _ci_record_fix_result(report, head, result):
            break  # environmental failure: stop burning attempts this cycle
    return report.ci_fix_prs_opened


def _ci_record_fix_result(report: CycleReport, head: str, result: dict[str, Any]) -> bool:
    """Count one red-head fix outcome; True = stop the drain this cycle."""
    status = fix_status(result)
    if status is FixStatus.PR_OPENED:
        report.ci_fix_prs_opened += 1
    elif status in FIX_FAILURES:
        report.fix_failures += 1
        report._fix_failure_notes.append(
            f"ci@{head[:8]} {status.value}: {str(result.get('reason'))[:80]}")
        if status is FixStatus.ERROR:
            return True  # environmental failure: stop burning attempts this cycle
    elif status in (FixStatus.BLOCKED, FixStatus.SKIPPED):
        # a rail or policy refused this red-head fix: the issue
        # escalation below is the human surface, but it is noted
        report._fix_failure_notes.append(
            f"ci@{head[:8]} {status.value}: {str(result.get('reason'))[:80]}")
    else:
        report.fix_failures += 1
        report._fix_failure_notes.append(
            f"ci@{head[:8]} unknown-status {raw_fix_status(result)!r}")
    return False


def _ci_escalate(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    head: str, failing: list[dict[str, Any]], summaries: list[str], findings: list[Finding],
) -> None:
    """Open the human-action issue for a red head no fix landed on; the
    acted belt is set only after the escalation succeeds."""
    from . import executor

    try:
        # F11-C014: check names are forge-external content — the body is
        # scrubbed/truncated but the title used to carry up to 20 RAW
        # names; newline-bearing or overlong names broke the forge title
        # limit and the escalation failed forever at that HEAD
        _names = [scrub.inline(r.get("name") or "?", 60) for r in failing]
        _title = f"CI red on main @ {head[:8]} — {', '.join(_names)}"
        _title = _title[:140]
        _body = (
            "## FL4WRITE CI watch — human action required\n\n"
            f"Default-branch HEAD `{head}` is red; no automated fix landed.\n\n"
            f"Failing checks:\n" + "\n".join(summaries) +
            "\n\n_Findings from annotations:_\n"
            + ("\n".join(f"- {renderer._code_span(renderer.path_display(f.path) + ':' + str(f.line))} — {scrub.inline(f.message, 120)}" for f in findings) or "(no file-level annotation findings — run-level/meta annotations only, or none)")
        )
        scrub.assert_clean(_body)
        if primary.name == "github":
            executor.open_issue(config.repo, title=_title, body=_body)
        else:
            created = primary.open_issue(config.repo, _title, _body)
            if created is None:
                raise ForgeError(f"primary.open_issue returned None for {config.repo}")
        report.ci_escalations += 1
        st[f"ci_acted:{head}"] = True
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 — escalation must not kill the cycle
        report.alerts.append(f"ci_watch escalation failed for {config.repo}: {exc}")
