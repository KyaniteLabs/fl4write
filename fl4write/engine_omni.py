"""engine_omni: the sweep steps behind run_cycle (facade + shared helpers).

The omni/retro/CI-watch sweep family (L6 backlog: split engine.py). The three
lanes live in sibling modules and are re-exported here:

- ``engine_omni_sweep``: ``_omnisweep_step`` (full-tree omnisweep);
- ``engine_omni_retro``: ``_retro_sweep`` and ``_retro_review_pr``;
- ``engine_omni_ci``: ``_ci_watch_step`` (red default-branch HEAD).

This module keeps what the lanes share — omni readiness, reporting, fix
phase, completed-actions and reset; probe-head, issue upsert and the fix
freshness gate. It is also the patch seam: the lanes resolve these helpers
(and ``_retro_review_pr``) through ``fl4write.engine_omni`` at call time, so
``monkeypatch.setattr(engine_omni, "<helper>", ...)`` still reaches them.
engine.run_cycle orchestrates the steps.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

from . import renderer, scrub
from .config import RepoConfig
# The lanes, re-exported (engine.py and the tests import them from here).
# They import only leaf modules at load and reach this facade lazily.
from .engine_omni_ci import _CI_BENIGN as _CI_BENIGN
from .engine_omni_ci import _ci_watch_step as _ci_watch_step
from .engine_omni_retro import _has_prior_findings as _has_prior_findings
from .engine_omni_retro import _retro_review_pr as _retro_review_pr
from .engine_omni_retro import _retro_sweep as _retro_sweep
from .engine_omni_sweep import _OMNI_MAX_FILE_BYTES as _OMNI_MAX_FILE_BYTES
from .engine_omni_sweep import _omnisweep_step as _omnisweep_step
from .forges import ForgeAdapter
from .models import CycleReport, Finding, PullRequest
from .outcomes import FixStatus, fix_status, raw_fix_status
from .telemetry import TelemetryCustodyError
from .writeguard import OutOfBoundsWrite

log = logging.getLogger(__name__)

ShadowSink = Callable[[str, int, str], None]

REVIEW_BUDGET_S = 90  # worst-case model time for one review (2 routes x ~45s + slack)


def _prior_findings(prev_body: str) -> list[Finding]:
    """Reconstruct prior findings from our own comment via the renderer's
    parse contract (single source of truth with the emitter)."""
    return [
        Finding(rule_id=rule, severity=sev, path=path, line=line, category="prior", message="")
        for sev, path, line, rule in renderer.parse_finding_lines(prev_body)
    ]



def _fix_freshness_gate(primary: ForgeAdapter, config: RepoConfig, finding,
                        ref: str | None = None) -> bool:
    """True = fresh enough to attempt a fix. The #503 class: a finding on a
    file deleted/moved after review made every attempt fail at fetch,
    invisibly. False = skip the fix (finding stays posted); None-probe =
    fail-open (proceed)."""
    exists = (primary.path_exists(config.repo, finding.path, ref=ref)
              if ref is not None else primary.path_exists(config.repo, finding.path))
    if exists is False:
        log.info("fix freshness gate: %s gone from HEAD — skipping fix", finding.path)
        return False
    return True

_OMNI_FIX_ATTEMPTS_PER_CYCLE = 3



def _omni_readiness(findings: list[dict]) -> tuple[int, str]:
    """CheckYourself-style readiness score from the sweep's findings.
    MECE round-1 (terra F1-11): the missing-evidence cap was INERT — no caller
    ever passed categories_checked. Now derived from each finding's rule
    category, so a sweep that never checked e.g. Auth & Access is capped."""
    from .capabilities import CAPABILITIES, readiness_score, score_label
    from collections import Counter

    sev = Counter(f.get("sev", f.get("severity", "Nit")) for f in findings)
    rule_to_cat = {rid: cat for rid, cat, _, _ in CAPABILITIES}
    # persisted omni findings carry the field "rule" (round-1 wiring bug:
    # helper read rule_id and no caller existed — terra F2-007)
    cats = {rule_to_cat.get(f.get("rule_id") or f.get("rule", ""), "")
            for f in findings if rule_to_cat.get(f.get("rule_id") or f.get("rule", ""))}
    if not findings:
        # F11-A7 (round 11, luna-max DOM-A, reopened F9-A08): this helper
        # runs on COMPLETE publishes only — a clean full-tree sweep audited
        # EVERY category. Deriving coverage from findings made a zero-finding
        # audit score 80 (MEDIUM) as if nothing had been checked.
        from .capabilities import SCORING_CATEGORIES
        cats = set(SCORING_CATEGORIES)
    score = readiness_score(dict(sev), categories_checked=cats)
    return score, score_label(score)


def _omni_report_body(config: RepoConfig, findings: list[dict], scanned: int, total: int, complete: bool) -> str:
    """The audit-issue body: severity table + top-N findings + progress.
    Capped — the rest live in state (GitHub issue bodies cap at 64KB)."""
    cap = config.omnisweep.max_findings_in_issue
    sev_order = {s: i for i, s in enumerate(config.severity_vocab)}
    ordered = sorted(findings, key=lambda f: sev_order.get(f.get("sev", "Nit"), 99))
    counts: dict[str, int] = {}
    for f in findings:
        sev_key = f.get("sev", "Nit")
        counts[sev_key] = counts.get(sev_key, 0) + 1
    table = "| Severity | Count |\n|---|---|\n" + "\n".join(
        f"| {s} | {counts.get(s, 0)} |" for s in config.severity_vocab
    )
    lines = [
        "## 🔍 FL4WRITE omnisweep — full-tree audit" + (" (COMPLETE)" if complete else ""),
        "",
        table,
        "",
        f"Progress: **{scanned}/{total}** files scanned at HEAD." if total else "",
        "",
    ]
    for f in ordered[:cap]:
        sev_safe = scrub.inline(str(f.get("sev", "Nit")), 24)
        path_safe = renderer.path_display(str(f.get("path", "?")))
        line_no = f.get("line", 0)
        rule_safe = renderer._code_span(scrub.inline(str(f.get("rule", "?")), 80))
        msg_safe = renderer._md_escape_block(scrub.redact_credentials(scrub.scrub(str(f.get("msg", "")))))
        loc_safe = renderer._code_span(f"{path_safe}:{line_no}")
        lines.append(f"### {sev_safe} — {loc_safe} — {rule_safe}\n{msg_safe}\n")
    if len(ordered) > cap:
        lines.append(f"… and {len(ordered) - cap} more findings recorded in sweep state.\n")
    if complete:
        if not findings:
            lines.append("No findings were recorded in this completed sweep.\n")
        score, label = _omni_readiness(findings)
        lines.append(f"**Readiness: {score}/100 — {label}**\n")
        lines.append("_This finding-based score is subject to missing-evidence caps; "
                     "it is not an exhaustive certification._\n")
        lines.append("_Sweep complete. Findings above are at current HEAD; the fix lane (if enabled for this repo) will open PRs for qualifying severities._")
    body = "\n".join(lines)
    scrub.assert_clean(body)
    return body


def _omni_fix_phase(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    deadline: float | None = None,
) -> None:
    """Post-completion fix drain. SEPARATELY gated (omnisweep.fix) — cold-code
    findings lack the reviewed-diff premise the fix lane was built on.
    Rails asserted HERE, not only in config: severity floor, GitHub-only,
    stable hash-salted branch numbers (blake2b(head:id) — no positional
    arithmetic, no wrap, ever)."""
    import hashlib

    from . import executor

    if config.omnisweep.fix_min_severity not in config.severity_vocab:  # rail, in code
        report.alerts.append("omnisweep.fix_min_severity invalid — fix phase skipped")
        return
    if primary.name != "github":
        report.alerts.append("omnisweep fix phase: GitHub-only in v1 — findings stay in the audit issue")
        return
    sev_floor = config.severity_vocab.index(config.omnisweep.fix_min_severity)
    head = st.get("omni_head", "")
    if not head:
        return
    attempts = 0
    for f in st.get("omni_findings", []):
        if attempts >= _OMNI_FIX_ATTEMPTS_PER_CYCLE:
            break
        if deadline is not None and time.monotonic() >= deadline:
            # Cycle-3: each fix runs model+clone+push past a possible kill —
            # stop draining like every other lane does.
            report.alerts.append("omnisweep fix drain deferred — cycle deadline reached")
            break
        sev = f.get("sev")
        if sev not in config.severity_vocab:
            continue  # MECE round-3 (glm F3-2): vocab-drifted persisted rows
        if f.get("fix_attempted") or f.get("fix_stale") or config.severity_vocab.index(sev) > sev_floor:
            continue
        from .models import Finding as _Finding

        if not _fix_freshness_gate(primary, config, _Finding(
                rule_id=f["rule"], severity=f["sev"], path=f["path"], line=f["line"],
                category="omnisweep", message=f["msg"])):
            f["fix_stale"] = True  # short-circuits eligibility forever (V3)
            continue
        f["fix_attempted"] = True
        attempts += 1
        report.fix_attempts += 1
        synth = PullRequest(
            forge=primary.name,
            number=int(hashlib.blake2b(f"{head}:{f['id']}".encode(), digest_size=8).hexdigest()[:12], 16),
            repo=config.repo,
            title=f"omnisweep fix: {f['path']}:{f['line']}",
            head_sha=head,
        )
        from .models import Finding as _F

        finding = _F(
            rule_id=f["rule"], severity=f["sev"], path=f["path"], line=f["line"],
            category="omnisweep", message=f["msg"],
        )
        try:
            result = executor.attempt_fix(synth, finding, config, depth_used=0)
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001
            f["fix_attempted"] = False
            report.fix_failures += 1
            report._fix_failure_notes.append(f"omni {f['path']}:{f['line']} crash: {type(exc).__name__}")
            continue
        status = fix_status(result)
        if status is FixStatus.ERROR:
            # MECE round-6 (M3 stream candidate, desk-verified): a transient
            # error (network/model) marked the finding attempted BEFORE the
            # call, so it was never retried on a later cycle — un-mark it:
            # terminal outcomes (pr_opened/testfail/nofix) stay attempted,
            # transient errors retry (per-cycle cap still bounds the burn)
            f["fix_attempted"] = False
        if status is FixStatus.PR_OPENED:
            report.fix_prs_opened += 1
        elif status is not None:
            # failures, rail blocks and policy skips: the finding did not get
            # its fix, so each is counted under its real name
            report.fix_failures += 1
            report._fix_failure_notes.append(
                f"omni {f['path']}:{f['line']} {status.value}: {str(result.get('reason'))[:60]}")
        else:
            report.fix_failures += 1
            report._fix_failure_notes.append(
                f"omni {f['path']}:{f['line']} unknown-status {raw_fix_status(result)!r}")


def _omni_completed_actions(config, primary, st, report, *, allow_fixes=True,
                              deadline: float | None = None):
    """Retry a completed report before draining fixes; False means retry pending."""
    if (not st.get("omni_published") or st.get("omni_report_version") != 2
            or (st.get("omni_issue") and not st.get("omni_findings")
                and not st.get("omni_clean_published"))):
        findings = st.get("omni_findings", [])
        total = int(st.get("omni_total", 0) or 0)
        if findings or st.get("omni_issue"):
            _omni_upsert_issue(config, primary, st, findings, total, total,
                               complete=True, report=report)
            if not st.get("omni_published") or st.get("omni_report_version") != 2:
                return False
        else:
            st["omni_published"] = True
            st["omni_report_version"] = 2
    if allow_fixes and config.omnisweep.fix and st.get("omni_findings"):
        _omni_fix_phase(config, primary, st, report, deadline=deadline)
    return True




def _omni_reset_sweep(st: dict) -> None:
    """F11-C007: ONE atomic reset for every omni restart class (HEAD change,
    tree change mid-sweep, truncated-snapshot comeback). Every HEAD-scoped
    field goes — the old partial resets left stale failure/quarantine counts
    that prematurely quarantined new content, and stale totals contaminated
    the completion report. omni_issue survives: the next audit reuses it."""
    for key in ("omni_complete", "omni_published", "omni_clean_published", "omni_cursor", "omni_head",
                "omni_fp", "omni_findings", "omni_next_id", "omni_total",
                "omni_scanned_total", "omni_file_fails", "omni_unscannable",
                "omni_unfetchable", "omni_truncated_seen", "omni_scope_pending"):
        st.pop(key, None)


def _probe_head(primary: ForgeAdapter, repo: str) -> str | None:
    """F11-C015: ONE validated HEAD probe for omnisweep — returns a full SHA
    string or None. Every raw adapter probe used to re-validate shape and
    index anchor[0] itself; a truthy wrong-shape envelope escaped and aborted
    the whole cycle with an uncaught KeyError/TypeError."""
    import re as _re_sha
    try:
        _h = primary.head_check_runs(repo)
    except (OutOfBoundsWrite, TelemetryCustodyError):
        raise
    except Exception as exc:  # noqa: BLE001 - probing never blocks a sweep
        # GH #56: the sweep used to fall back to the commit-sha anchor with
        # nothing in the log
        log.warning("omni head probe failed on %s (%s: %s) — trying the commit-sha anchor",
                    repo, type(exc).__name__, exc)
        _h = None
    if isinstance(_h, (tuple, list)) and len(_h) == 2 \
            and isinstance(_h[0], str) and _re_sha.fullmatch(r"[0-9a-f]{40}", _h[0]):
        return _h[0]
    # F11-C005: Forgejo exposes no check-runs — fall back to the adapter's
    # commit-sha anchor so multi-cycle sweeps on Forgejo repos are not
    # certified unanchored (same-size content edits must restart the sweep).
    # F12-C001: ONLY a full hex SHA is a trusted anchor — arbitrary strings
    # (or the "HEAD" fallback) let same-size edits pass undetected
    _hs = getattr(primary, "head_sha", None)
    if callable(_hs):
        try:
            _sha = _hs(repo)
        except (OutOfBoundsWrite, TelemetryCustodyError):
            raise
        except Exception as exc:  # noqa: BLE001 - probing never blocks a sweep
            # GH #56: both probes failing used to return None silently; a
            # live sweep then deferred (or restarted) with no reason logged
            log.warning("omni commit-sha probe failed on %s (%s: %s) — no trusted HEAD anchor this cycle",
                        repo, type(exc).__name__, exc)
            return None
        if isinstance(_sha, str) and _re_sha.fullmatch(r"[0-9a-f]{40}", _sha):
            return _sha
    return None


def _omni_upsert_issue(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any],
    findings: list[dict], scanned: int, total: int, complete: bool, report: CycleReport,
) -> None:
    """Create-or-edit the ONE audit issue per repo, through the adapter.
    Shadow mode touches nothing. Findings live in state — an issue failure
    degrades to next-cycle retry, never data loss. On a COMPLETE publish the
    state records omni_published — the retry contract the complete fast path
    honors (MECE round-5, sol F5-002)."""
    if config.shadow or (not findings and (not complete or not st.get("omni_issue"))):
        return
    if complete:
        _score, _label = _omni_readiness(findings)
        report.alerts.append(f"omnisweep readiness: {_score}/100 ({_label})")
    body = _omni_report_body(config, findings, scanned, total, complete)
    number = st.get("omni_issue")
    if number:
        if not primary.update_issue(config.repo, number, body):
            st["omni_published"] = False
            # F12-C006: a DEAD issue id (deleted/forbidden) used to fail
            # forever — every completed fast path retried the same id and no
            # replacement was ever created. After bounded consecutive
            # failures the id is reconciled away (recreate next cycle); a
            # transient error keeps retrying.
            fails = int(st.get("omni_pub_fail", 0)) + 1
            if not findings:
                # Round-3 hunt proposed reconciling here like the non-empty
                # branch — REVERTED: test_clean_update_failures pins
                # indefinite retry with recovery on the 5th failure, and a
                # boolean update_issue cannot distinguish a dead id from a
                # transient outage. A dead id wedges (one failed call per
                # cycle, alerted every cycle — visible, never silent) until
                # adapter read APIs can prove absence. See registry.
                st["omni_pub_fail"] = fails
                report.alerts.append(
                    f"omnisweep: clean update of issue #{number} failed ({fails} attempts) — retrying next cycle")
                return
            if fails >= 3:
                report.alerts.append(
                    f"omnisweep: issue #{number} update failed {fails}x — id "
                    "reconciled; a replacement audit issue will be created")
                st.pop("omni_issue", None)
                st["omni_pub_fail"] = 0
                st["omni_published"] = False
            else:
                st["omni_pub_fail"] = fails
                report.alerts.append(
                    f"omnisweep: issue #{number} update failed ({fails}/3) — retrying next cycle")
            return
        st.pop("omni_pub_fail", None)
        if complete:
            st["omni_published"] = True
            st["omni_report_version"] = 2
            st["omni_clean_published"] = not findings
        return
    created = primary.open_issue(
        config.repo, f"omnisweep: full-tree audit of {config.repo}", body,
    )
    if created is None:
        report.alerts.append("omnisweep: audit-issue creation failed — retrying next cycle")
        return
    st["omni_issue"] = created
    if complete:
        st["omni_published"] = True
        st["omni_report_version"] = 2
