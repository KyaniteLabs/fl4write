"""engine_omni_sweep: the omnisweep lane behind run_cycle (split from engine_omni).

Full-tree scan at HEAD, one file per model call, findings compacted into
state and surfaced as ONE audit issue edited in place. The publication, fix,
reset and HEAD-probe helpers stay in ``fl4write.engine_omni``; this module
resolves them through that facade at call time (tests patch ``_probe_head``,
``_omni_upsert_issue`` and ``_omni_fix_phase`` there), never at import.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import state
from .analyzer import MAX_FILE_BYTES
from .config import RepoConfig
from .forges import ForgeAdapter, ForgeError
from .models import CycleReport, PullRequest, ReviewDoc

if TYPE_CHECKING:
    from .engine_omni import ShadowSink

log = logging.getLogger("fl4write.engine_omni")

# Omnisweep bounds (consensus-gated): files above this are skipped (the
# contents API refuses >1MB; anything near it is generated/vendored).
_OMNI_MAX_FILE_BYTES = MAX_FILE_BYTES


def _omnisweep_step(
    config: RepoConfig,
    primary: ForgeAdapter,
    state_path: Path,
    shadow_sink: ShadowSink | None,
    st: dict[str, Any],
    report: CycleReport,
    deadline: float | None,
) -> None:
    """Omnisweep: full-tree scan at HEAD, one file per model call, findings
    compacted into state and surfaced as ONE audit issue edited in place.
    Cursor-resumable, capped per cycle, terminal on exhaustion; the total-
    files cap aborts the sweep loudly. Fix phase runs only after completion
    and only through the separately-gated _omni_fix_phase."""
    from . import engine_omni as _eo

    if config.shadow:
        # MECE round-6 (sol F6-E01): shadow is a dry run — omnisweep under
        # shadow touches NO live state (cursor/findings/completion belong to
        # the live sweep; the cutover scans from scratch and publishes).
        # Zero model spend: shadow omnisweep has no consumer.
        log.info("omnisweep: shadow mode — sweep skipped (dry-run law)")
        return
    if getattr(report, "_plane_down", False):
        report.model_parked += 1
        return
    if st.get("omni_complete") and _omni_recheck_completed(config, primary, st, report, deadline):
        return

    listing = _omni_tree_listing(config, primary, report)
    if listing is None:
        return
    raw_files, truncated = listing
    _omni_note_truncation(st, report, truncated)
    files, rows_bad = _omni_valid_rows(raw_files, report)

    excludes = config.omnisweep.exclude + (config.path_filters or {}).get("ignore", [])
    in_scope = _omni_in_scope(files, excludes)
    scan = sorted(p for (p, _size) in in_scope)
    total = len(scan)
    if st.get("omni_scope_pending"):
        if truncated or rows_bad:
            return
        _eo._omni_reset_sweep(st)
        report.alerts.append("omnisweep: legacy scope unknown — re-auditing from scratch")
    scanned_total = int(st.get("omni_scanned_total", 0))
    if st.get("omni_complete") and (truncated or rows_bad):
        return  # no publication or fixes before verifying the completed scope
    if total > config.omnisweep.max_total_files:
        _omni_abort_oversized(config, st, report, total)
        return

    proceed, restarted = _omni_anchor_and_fingerprint(
        config, primary, st, report, in_scope, excludes, truncated)
    if not proceed:
        return
    if restarted:
        scanned_total = 0
    if st.get("omni_complete"):
        _eo._omni_completed_actions(config, primary, st, report, deadline=deadline)
        return
    cursor = st.get("omni_cursor", "")
    pending = [p for p in scan if p > cursor][: config.omnisweep.max_files_per_cycle]
    if not pending:
        _omni_complete_on_empty(config, primary, st, report, scan, total,
                                truncated, rows_bad, deadline)
        return

    # anchor for the fix phase: HEAD moves mid-sweep → findings from an older
    # HEAD are re-anchored by the freshness of the file fetch at fix time.
    if not st.get("omni_head"):
        _sha = _eo._probe_head(primary, config.repo)
        if _sha:
            st["omni_head"] = _sha

    scanned_this_cycle = _omni_scan_pending(config, primary, state_path, st, report, pending, deadline)
    st["omni_scanned_total"] = scanned_total + scanned_this_cycle
    report.omni_scanned = scanned_this_cycle
    report.omni_findings = len(st.get("omni_findings", []))
    _omni_after_scan(config, primary, st, report, scan, total, scanned_this_cycle,
                     truncated, rows_bad, deadline)


def _omni_recheck_completed(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    deadline: float | None,
) -> bool:
    """Completed-sweep prologue: restart on a new HEAD, and turn a legacy
    completion with unknown scope into a fresh audit. True = stop this cycle."""
    from . import engine_omni as _eo

    report.omni_findings = len(st.get("omni_findings", []))  # F5-011
    # F10-C002: a COMPLETED sweep is only complete for the HEAD it
    # audited — if the forge reports a new head, restart from scratch
    if st.get("omni_head"):
        _cur = _eo._probe_head(primary, config.repo)
        if _cur is not None and _cur != st["omni_head"]:
            # F11-C007: atomic reset — stale failure/quarantine counts
            # must not follow the sweep onto the new HEAD
            _eo._omni_reset_sweep(st)
            st["omni_head"] = _cur
            report.alerts.append(
                "omnisweep: HEAD changed after completion — re-auditing from scratch")
    if st.get("omni_complete") and not st.get("omni_fp"):
        # Legacy reports may need their format/publication retry, but an
        # unknown old scope cannot be blessed with today's fingerprint.
        if not _eo._omni_completed_actions(config, primary, st, report, allow_fixes=False,
                                           deadline=deadline):
            return True
        st["omni_complete"] = False
        st["omni_scope_pending"] = True
        report.alerts.append("omnisweep: completed scope unknown — fresh audit scheduled")
        return True  # preserve the publication receipt and prior report this cycle
    return False


def _omni_tree_listing(
    config: RepoConfig, primary: ForgeAdapter, report: CycleReport,
) -> tuple[list[Any], bool] | None:
    """The forge's (files, truncated) tree listing; None = unqueryable or
    wrong shape (alerted, listing failure noted, skipped this cycle)."""
    tree_getter = getattr(primary, "list_tree_files", None)
    tree = tree_getter(config.repo) if callable(tree_getter) else None
    if tree is None:
        report.alerts.append("omnisweep: tree listing unqueryable (skipped this cycle)")
        report.note_listing_failure()
        return None
    if not (isinstance(tree, (tuple, list)) and len(tree) == 2):
        # UltraQA round 3: wrong-shape tree response degrades, never crashes
        report.alerts.append(f"omnisweep: tree listing wrong shape ({type(tree).__name__}, skipped)")
        report.note_listing_failure()
        return None
    files, truncated = tree
    if not isinstance(files, list):
        report.alerts.append("omnisweep: tree files not a list (skipped this cycle)")
        report.note_listing_failure()
        return None
    return files, truncated


def _omni_note_truncation(st: dict[str, Any], report: CycleReport, truncated: Any) -> None:
    """Flag a truncated listing (completion blocked); on the first complete
    listing after truncated snapshots, discard the untrusted progress."""
    from . import engine_omni as _eo

    if truncated:
        # MECE round-5 (sol F5-007): a known-truncated listing must NEVER
        # render COMPLETE — completion is a correctness claim about the whole
        # tree, and the alert alone used to be followed by omni_complete=True.
        # F11-C004: truncated-snapshot progress is UNTRUSTED — it advances the
        # cursor with no fingerprint; when a complete listing later returns,
        # every path that was newly visible before the cursor would be skipped
        # and the sweep falsely certified. Flag it; progress is discarded on
        # the first complete listing below.
        st["omni_truncated_seen"] = True
        report.alerts.append(
            "omnisweep: tree listing TRUNCATED by the forge — completion BLOCKED; "
            "files past the truncation are unaudited (widen caps/excludes or split the repo)")
        report.note_listing_failure()
    elif st.pop("omni_truncated_seen", None) and (
            st.get("omni_cursor") or st.get("omni_complete")
            or st.get("omni_findings") or st.get("omni_fp")):
        _eo._omni_reset_sweep(st)
        report.alerts.append(
            "omnisweep: complete listing after truncated snapshots — "
            "truncated progress discarded, re-auditing from scratch")


def _omni_row_ok(row: Any) -> bool:
    """A well-formed (path, size) tree row."""
    return (isinstance(row, (tuple, list)) and len(row) == 2
            and isinstance(row[0], str)
            and isinstance(row[1], int)
            and not isinstance(row[1], bool)  # F14-C005
            and row[1] >= 0)


def _omni_valid_rows(files: list[Any], report: CycleReport) -> tuple[list[Any], bool]:
    """Well-formed rows plus rows_bad (completion is blocked when any row was
    dropped)."""
    # row-shape guard: (path, size) pairs only; one garbage row must not
    # abort. F10-C003: malformed rows mean the listing is NOT a trustworthy
    # whole tree — completion is blocked while rows are bad
    rows_bad = False
    if len(files) != sum(1 for row in files if _omni_row_ok(row)):
        rows_bad = True
        report.alerts.append(
            "omnisweep: malformed tree rows dropped — completion BLOCKED "
            "(retry next cycle)")
    return [row for row in files if _omni_row_ok(row)], rows_bad


def _omni_in_scope(files: list[Any], excludes: list[str]) -> list[tuple[str, int]]:
    """The EFFECTIVE scan rows: non-empty, under the size cap, not excluded."""
    return [(p, size) for (p, size) in files
            if 0 < size <= _OMNI_MAX_FILE_BYTES
            and not any(fnmatch.fnmatch(p, pat) for pat in excludes)]


def _omni_abort_oversized(
    config: RepoConfig, st: dict[str, Any], report: CycleReport, total: int,
) -> None:
    from . import engine_omni as _eo

    if st.get("omni_complete"):
        _eo._omni_reset_sweep(st)
    # MECE round-2 (terra F2-001): the cap bounds the TREE (one-shot);
    # the old scanned_total+total check double-counted the tree every
    # cycle and aborted large-but-legal sweeps mid-flight
    report.alerts.append(
        f"omnisweep ABORTED: tree has {total} files exceeds "
        f"max_total_files={config.omnisweep.max_total_files} — widen the cap or narrow excludes"
    )
    # MECE round-5 (sol F5-007): an abort is NOT a completion — no
    # omni_complete, nothing publishable; the sweep re-lists and re-alerts
    # each cycle until the cap/excludes are fixed
    st["omni_total"] = total
    report.omni_findings = len(st.get("omni_findings", []))


def _omni_anchor_and_fingerprint(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    in_scope: list[tuple[str, int]], excludes: list[str], truncated: Any,
) -> tuple[bool, bool]:
    """Require a trusted HEAD anchor, then fingerprint the effective scan and
    restart on change. Returns (proceed, restarted)."""
    from . import engine_omni as _eo

    # MECE round-6 (luna-max F6-C009): the path cursor resumes mid-tree — a
    # file ADDED before the cursor was permanently skipped. Fingerprint the
    # scan list; when the tree changes mid-sweep, restart from scratch (the
    # alert is the audit trail; completed findings belong to an older HEAD)
    _anchor0 = _eo._probe_head(primary, config.repo)
    if _anchor0 is None and not config.shadow and not truncated:
        # F13-C008/F14-C004: with NO trusted HEAD anchor a sweep cannot
        # detect same-size content edits NOR persist a defensible completion
        # (a fresh scan used to complete with no SHA, and the completed fast
        # path then never probed) — defer until an anchor exists
        report.alerts.append(
            "omnisweep: no trusted HEAD anchor — sweep deferred (unanchored "
            "certification refused)")
        return False, False
    restarted = False
    if not config.shadow and not truncated:
        fp = _omni_fingerprint(in_scope, excludes, _anchor0)
        if (st.get("omni_fp") and fp != st["omni_fp"]
                and (st.get("omni_cursor", "") or st.get("omni_complete"))):
            # F11-C007: atomic reset — stale failure/quarantine counts and
            # totals must not ride the restart onto the new tree
            _eo._omni_reset_sweep(st)
            restarted = True
            report.alerts.append("omnisweep: tree CHANGED mid-sweep — restarting from scratch")
        st["omni_fp"] = fp
    return True, restarted


def _omni_fingerprint(in_scope: list[tuple[str, int]], excludes: list[str], anchor: str | None) -> str:
    # F9-C003: content edits with unchanged paths must restart the sweep
    # too — fingerprint paths AND sizes, plus the anchored HEAD when the
    # forge can report one (a stale 'at HEAD' audit is a false claim)
    # F13-C003: fingerprint the EFFECTIVE scan — raw-tree rows let an
    # exclusion change (removing an exclude before the cursor) leave files
    # unscanned while the sweep still certified complete
    fp_meta = "\x00".join(f"{pp}:{sz}" for (pp, sz) in sorted(in_scope))
    fp_meta += "\x00excl:" + "\x00".join(sorted(excludes))
    if anchor:
        fp_meta += "\x00head:" + anchor
    return hashlib.sha256(fp_meta.encode()).hexdigest()[:16]


def _omni_publish_final(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    findings: list[dict], total: int,
) -> bool:
    """Publish the COMPLETE audit; False = publication failed (retried next
    cycle via the complete fast path before anything else)."""
    from . import engine_omni as _eo

    if findings or st.get("omni_issue"):
        _eo._omni_upsert_issue(config, primary, st, findings, total, total,
                               complete=True, report=report)
        if not st.get("omni_published"):
            # MECE round-5 (sol F5-002): the completion is recorded but the
            # final publication failed — the next cycle's complete fast
            # path retries the upsert before doing anything else
            report.alerts.append("omnisweep: final audit-issue publication failed — retrying next cycle")
            return False
    else:
        # MECE round-6 (luna-max F6-C018): a CLEAN sweep publishes
        # nothing — that is success, never a publication failure
        st["omni_published"] = True
        st["omni_report_version"] = 2
    return True


def _omni_complete_on_empty(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    scan: list[str], total: int, truncated: Any, rows_bad: bool, deadline: float | None,
) -> None:
    """Nothing left past the cursor: record completion, publish, then fix."""
    from . import engine_omni as _eo

    # MECE round-5 (sol F5-001/007): shadow runs and truncated listings
    # must NOT set live completion — completion is a live-publishable,
    # whole-tree claim. F10-C003: malformed rows block it too
    if config.shadow or truncated or rows_bad:
        return
    st["omni_complete"] = True
    st["omni_total"] = total
    findings = st.get("omni_findings", [])
    report.omni_scanned = len(scan)
    report.omni_findings = len(findings)
    if not _omni_publish_final(config, primary, st, report, findings, len(scan)):
        return  # retry via the complete fast path before anything else
    report.alerts.append(f"omnisweep complete: {len(findings)} findings across {total} files")
    if config.omnisweep.fix and findings:
        _eo._omni_fix_phase(config, primary, st, report, deadline=deadline)


def _omni_scan_pending(
    config: RepoConfig, primary: ForgeAdapter, state_path: Path, st: dict[str, Any],
    report: CycleReport, pending: list[str], deadline: float | None,
) -> int:
    """Scan this cycle's slice, checkpointing after each file. Returns the
    number of files actually reviewed."""
    from . import engine_omni as _eo

    scanned_this_cycle = 0
    for path in pending:
        if deadline is not None and (deadline - time.monotonic()) < _eo.REVIEW_BUDGET_S:
            report.alerts.append("omnisweep deferred — cycle deadline reached")
            break
        content = _omni_fetch(config, primary, st, report, path)
        if content is None:
            continue
        doc, stop = _omni_analyze_file(config, primary, st, report, path, content)
        if stop:
            break
        if doc is None:
            continue
        _omni_record_findings(config, st, report, path, doc)
        scanned_this_cycle += 1
        state.save_state(state_path, st)  # checkpoint after each file
    return scanned_this_cycle


def _omni_quarantine(st: dict[str, Any], path: str) -> None:
    st["omni_cursor"] = path  # skip, not retried forever
    st.setdefault("omni_unfetchable", [])
    if path not in st["omni_unfetchable"]:
        st["omni_unfetchable"].append(path)


def _omni_fetch(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport, path: str,
) -> str | None:
    """File content at the sweep HEAD; None = quarantined (cursor advanced)."""
    try:
        content = primary.get_file(config.repo, path, st.get("omni_head", "") or "HEAD")
    except (ForgeError, ValueError, TypeError, KeyError, AttributeError) as exc:
        # UltraQA round 3: per-file fetch failure skips the file, never
        # aborts the sweep. F11-C006 (reopened F6-C008): the EXCEPTION
        # path used to advance the cursor WITHOUT the quarantine ledger —
        # the next cycle then certified the sweep complete with the file
        # never audited. Record it exactly like the None-content path.
        report.alerts.append(f"omnisweep: file fetch failed for {path}: {exc}")
        _omni_quarantine(st, path)
        return None
    if content is None:
        # MECE round-6 (luna-max F6-C008): unfetchable files are recorded
        # as QUARANTINED (not silently treated as audited) — completion
        # alerts carry the count so 'COMPLETE' never hides missing files
        _omni_quarantine(st, path)
        report.alerts.append(f"omnisweep: {path} unfetchable — quarantined")
        return None
    return content


def _omni_analyze_file(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    path: str, content: str,
) -> tuple[ReviewDoc | None, bool]:
    """Review one file. Returns (doc, stop): doc None + stop False = file
    skipped (unscannable), stop True = end this cycle's scan."""
    from .analyzer import ModelPlaneDown, ModelTruncated, ModelUnavailable, analyze

    synth = PullRequest(
        forge=primary.name, number=0, repo=config.repo,
        title=f"omnisweep: {path}", head_sha=st.get("omni_head", "") or "HEAD",
    )
    try:
        doc = analyze(synth, {path}, content, config, mode="file")
        st.setdefault("omni_file_fails", {}).pop(path, None)
    except ModelPlaneDown as exc:
        if not report.model_parked:
            report.alerts.append(
                f"model plane down — omnisweep PARKED this cycle, zero failure counters written: {exc}"
            )
        report.model_parked += 1
        report._plane_down = True
        log.warning("omnisweep model plane down at %s (parked, no counters): %s", path, exc)
        return None, True
    except ModelTruncated as exc:
        # Row 50: the route answered but the completion was cut off at the
        # token budget — not model-down. Counted separately, same retry-then-
        # skip walk (cursor never live-locks on one oversized file).
        return None, _omni_model_unavailable(st, report, path, exc, truncated=True)
    except ModelUnavailable as exc:
        return None, _omni_model_unavailable(st, report, path, exc)
    return doc, False


def _omni_model_unavailable(
    st: dict[str, Any], report: CycleReport, path: str, exc: Exception,
    truncated: bool = False,
) -> bool:
    """Count a model failure on one file; True = stop (one retry next cycle,
    cursor holds), False = skipped and recorded as unscannable."""
    if truncated:
        report.model_truncated += 1
    else:
        report.model_unavailable += 1
    fails = int(st.setdefault("omni_file_fails", {}).get(path, 0)) + 1
    st["omni_file_fails"][path] = fails
    # A linear tree walk must never LIVeLOCK on one file (live-caught:
    # a file whose review exceeds max_tokens deferred forever, stalling
    # everything behind it). One retry, then skip-and-record.
    if fails >= 2:
        unsc = st.setdefault("omni_unscannable", [])
        if path not in unsc:
            unsc.append(path)
        st["omni_cursor"] = path
        log.warning("omnisweep: %s unscannable after %d attempts — skipped, recorded", path, fails)
        return False
    log.warning("omnisweep %s at %s (attempt %d): %s",
                "completion truncated" if truncated else "model unavailable", path, fails, exc)
    return True  # one retry next cycle, cursor holds


def _omni_record_findings(
    config: RepoConfig, st: dict[str, Any], report: CycleReport, path: str, doc: ReviewDoc,
) -> None:
    """Gatekeeper-filter one file's findings, compact them into state and
    advance the cursor past the file."""
    from . import gatekeeper

    findings = doc.findings
    if findings and config.gatekeeper:
        findings, dropped, failed_open = gatekeeper.filter_findings(findings, config)
        report.gatekeeper_dropped += dropped
        if failed_open:
            report.gatekeeper_failed += 1
    next_id = int(st.get("omni_next_id", 1))
    for f in findings:
        st.setdefault("omni_findings", []).append({
            "id": next_id, "path": f.path, "line": f.line, "rule": f.rule_id,
            "sev": f.severity, "msg": f.message[:200],  # compact: no proposals in state
            "via": config.model.model,  # route attribution: per-model quality becomes measurable
        })
        next_id += 1
    st["omni_next_id"] = next_id
    st["omni_cursor"] = path


def _omni_after_scan(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    scan: list[str], total: int, scanned_this_cycle: int, truncated: Any, rows_bad: bool,
    deadline: float | None,
) -> None:
    """Finalize in the same cycle as the last file, else edit the progress
    issue."""
    from . import engine_omni as _eo

    done = st.get("omni_cursor", "") >= scan[-1] if scan else True
    # F10-C003: malformed rows make the listing an untrustworthy whole-tree
    # claim — the same-cycle finalize must honor the same rows_bad gate as
    # the empty-pending block above (round-10 pin caught the leak)
    if done and scanned_this_cycle and not truncated and not rows_bad and not config.shadow:
        _omni_complete_same_cycle(config, primary, st, report, total, deadline)
        return
    if config.shadow:
        return  # shadow sweeps never touch live progress belts
    if truncated and done and not scanned_this_cycle:
        return  # truncated completion-blocked: retry next cycle, no update
    _eo._omni_upsert_issue(
        config, primary, st, st.get("omni_findings", []),
        len([p for p in scan if p <= st.get("omni_cursor", "")]), total, complete=False, report=report,
    )


def _omni_complete_same_cycle(
    config: RepoConfig, primary: ForgeAdapter, st: dict[str, Any], report: CycleReport,
    total: int, deadline: float | None,
) -> None:
    # finalized in the SAME cycle as the last file — no idle hourly hop.
    # MECE round-5 (sol F5-007/F5-001): a truncated tree or a shadow run
    # never finalizes — completion is a whole-tree, publishable claim
    from . import engine_omni as _eo

    st["omni_complete"] = True
    st["omni_total"] = total
    unscannable = len(st.get("omni_unscannable", []))
    quarantined = len(st.get("omni_unfetchable", []))
    report.alerts.append(
        f"omnisweep complete: {report.omni_findings} findings across {total} files"
        + (f" ({unscannable} unscannable — model failed twice, skipped + recorded)" if unscannable else "")
        + (f" ({quarantined} unfetchable — recorded, not audited)" if quarantined else "")
    )
    if not _omni_publish_final(config, primary, st, report, st.get("omni_findings", []), total):
        return
    if config.omnisweep.fix and st.get("omni_findings"):
        _eo._omni_fix_phase(config, primary, st, report, deadline=deadline)
