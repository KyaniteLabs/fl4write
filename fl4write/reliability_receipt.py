"""watchtower-route-receipt/v1 row builder (CS binding contract).

Binds a reliability report to the serving identity sampled before and after
the run (check_identity_binding, fail-closed) and to the transport-real
evidence records, writing the report/corpus/inputs/evidence artifacts. Split
out of fl4write/reliability.py, which re-exports these names.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from pathlib import Path
from typing import Any

from .reliability_serving import _canonical_json_bytes, _sha256_dict


def _save_artifact(content, path):
    """Atomically write canonical JSON artifact to path; return its sha256 hex digest."""
    data = _canonical_json_bytes(content)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, p)
    except BaseException:  # fl4write: allow-MP1: unlinks temp file (OSError suppressed) then bare re-raise preserves guard identity
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(data).hexdigest()


def _binding_failure(reason: str, serving_before: Any, serving_after: Any,
                     **detail: Any) -> dict:
    """A fail-closed identity-binding verdict carrying both snapshots."""
    return {'ok': False, 'reason': reason, **detail,
            'before': serving_before, 'after': serving_after}


def _unavailable_reason(state: Any, label: str) -> str | None:
    """Why the *label* snapshot is unusable (not a dict / marked
    unavailable), or None when it can be compared."""
    if not isinstance(state, dict) or state.get('unavailable'):
        reason = state.get('reason', 'unknown') if isinstance(state, dict) else 'malformed'
        return f'{label} state unavailable: {reason}'
    return None


def _boot_mismatch(before_rt: dict, after_rt: dict) -> tuple[str, dict] | None:
    """boot_id must be a non-blank string on both sides and unchanged."""
    before_boot = before_rt.get('boot_id')
    after_boot = after_rt.get('boot_id')
    if not isinstance(before_boot, str) or not before_boot.strip() \
            or not isinstance(after_boot, str) or not after_boot.strip():
        return 'boot_id missing in before/after state', {}
    if before_boot != after_boot:
        return ('boot_id changed (system reboot during measurement)',
                {'before_boot_id': before_boot, 'after_boot_id': after_boot})
    return None


def _pid_mismatch(before_rt: dict, after_rt: dict) -> tuple[str, dict] | None:
    """pid must be a positive int (bool excluded) on both sides and unchanged."""
    before_pid = before_rt.get('pid')
    after_pid = after_rt.get('pid')
    if type(before_pid) is not int or before_pid <= 0 \
            or type(after_pid) is not int or after_pid <= 0:
        return 'pid missing or invalid in before/after state', {}
    if before_pid != after_pid:
        return ('pid changed (serving process restarted during measurement)',
                {'before_pid': before_pid, 'after_pid': after_pid})
    return None


def _digest_drift(serving_before: dict, serving_after: dict,
                  before_rt: dict, after_rt: dict) -> str | None:
    """First runtime/manifest digest present on either side that differs."""
    for field in ('start_ticks', 'executable_sha256', 'argv_sha256', 'environment_sha256'):
        if field in before_rt or field in after_rt:
            if before_rt.get(field) != after_rt.get(field):
                return f'{field} changed during measurement'
    if 'manifest_sha256' in serving_before or 'manifest_sha256' in serving_after:
        if serving_before.get('manifest_sha256') != serving_after.get('manifest_sha256'):
            return 'manifest_sha256 changed during measurement'
    return None


def check_identity_binding(serving_before: dict,
                           serving_after: dict) -> dict:
    """Check that before/after serving identity match (no restart or mutation).

    Fails closed when either snapshot is unavailable or lacks a usable boot_id
    or positive integer pid. Compares boot_id, pid, start_ticks, executable,
    argv, environment, and manifest digests whenever present.
    """
    for state, label in ((serving_before, 'before'), (serving_after, 'after')):
        unavailable = _unavailable_reason(state, label)
        if unavailable is not None:
            return _binding_failure(unavailable, serving_before, serving_after)

    before_rt = serving_before.get('runtime')
    after_rt = serving_after.get('runtime')
    if not isinstance(before_rt, dict) or not isinstance(after_rt, dict):
        return _binding_failure('runtime identity missing in before/after state',
                                serving_before, serving_after)

    mismatch = _boot_mismatch(before_rt, after_rt) or _pid_mismatch(before_rt, after_rt)
    if mismatch is not None:
        reason, detail = mismatch
        return _binding_failure(reason, serving_before, serving_after, **detail)

    drift = _digest_drift(serving_before, serving_after, before_rt, after_rt)
    if drift is not None:
        return _binding_failure(drift, serving_before, serving_after)

    return {'ok': True}


def build_receipt_row(report, report_path, serving_state_before,
                      serving_state_after, transport_records,
                      out_dir='', is_dry_run=False):
    """Build a watchtower-route-receipt/v1 compliant row plus artifacts.

    *report* is the dict produced by run_measurement().
    *serving_state_before* is the dict from gather_serving_state()
    captured BEFORE the measurement run began.
    *serving_state_after* is the dict from gather_serving_state()
    captured AFTER the measurement run completed.
    *transport_records* is the list of TransportCollector.records —
    one per actual HTTP call that happened during the run.
    *out_dir* controls where artifacts are written (default: beside
    *report_path*).  Artifacts land under ARTIFACT_ROOTS so the
    detector can load them.

    Returns (row_dict, artifact_paths_dict).

    Evidence contract:
    - Each request in evidence.requests corresponds to one actual HTTP
      call observed during the run (transport_records entries).
    - request_id is the trace_id generated at call initiation, bound to
      the actual HTTP exchange — never synthesized from run_id.
    - before_runtime and after_runtime are independently sampled serving
      identity snapshots, not duplicates of a single sample.
    """
    import time as _time
    import uuid as _uuid

    _SCHEMA = 'watchtower-route-receipt/v1'

    run_id = str(_uuid.uuid4())
    ts = _time.strftime('%Y-%m-%dT%H:%M:%SZ', _time.gmtime())
    evaluator = {'name': 'fl4write-reliability', 'version': 'cycle-5'}
    artifacts_dir = (Path(out_dir) if out_dir
                     else Path(report_path).parent)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # --- scores (full report scores for the report artifact) ---
    scores = {}
    for k in ('determinism', 'recall', 'false_positives',
              'calibration', 'call_budget'):
        if k in report:
            scores[k] = report[k]

    # --- identity binding check (fail-closed on changed identity) ---
    identity_check = check_identity_binding(
        serving_state_before, serving_state_after)
    report_errors = sum(
        1 for lane_recs in (report.get("records") or {}).values()
        if isinstance(lane_recs, list)
        for rec in lane_recs
        if isinstance(rec, dict) and (rec.get("error") or rec.get("flag") == "error")
    )
    if not identity_check['ok']:
        outcome = 'identity_binding_failed'
    elif report_errors or report.get('determinism', {}).get('errors', 0):
        outcome = 'measurement_errors'
    else:
        outcome = 'success'

    # --- report artifact ---
    report_artifact = {
        'run_id': run_id,
        'evaluator': evaluator,
        'outcome': outcome,
        'scores': scores,
        'measured_at': report.get('measured_at', ts),
        'route': report.get('route', {}),
    }
    report_sha = _save_artifact(
        report_artifact,
        str(artifacts_dir / ('report-%s.json' % run_id[:12])))

    # --- corpus artifact ---
    from . import reliability_corpus as corpus
    corpus_data = corpus.manifest()
    corpus_sha = _save_artifact(
        corpus_data,
        str(artifacts_dir / ('corpus-%s.json' % run_id[:12])))

    # --- inputs artifact ---
    inputs_artifact = {
        'suite': {'name': 'fl4write-reliability', 'revision': 'main'},
        'parameters': {
            'runs': report.get('determinism', {}).get('total_runs', 0),
            'endpoint': report.get('route', {}).get('endpoint', ''),
            'model': report.get('route', {}).get('model', ''),
            'temperature': report.get('route', {}).get('temperature', 0),
        },
        'corpus_sha256': corpus_sha,
        'corpus': {
            'path': str(artifacts_dir
                         / ('corpus-%s.json' % run_id[:12])),
            'sha256': corpus_sha,
        },
    }
    inputs_sha = _save_artifact(
        inputs_artifact,
        str(artifacts_dir / ('inputs-%s.json' % run_id[:12])))

    # --- evidence artifact (transport-real, not synthesized) ---
    requests = []
    for tr in transport_records:
        requests.append({
            'request_id': tr['trace_id'],
            'call_seq': tr['call_seq'],
            'endpoint': tr['endpoint'],
            'request_ts': tr['request_ts'],
            'response_ts': tr['response_ts'],
            'latency_s': tr['latency_s'],
            'http_status': tr.get('http_status'),
            'response_headers': tr.get('response_headers', {}),
            'success': tr['success'],
            'error': tr.get('error', ''),
        })

    # Gracefully handle unavailable serving states — the identity_binding
    # field carries the failure; the receipt builder must not crash.
    _UNAVAIL_MANIFEST = {'canonicalization': 'unavailable',
                         'unit': 'unavailable'}
    _UNAVAIL_RUNTIME = {'boot_id': 'unavailable', 'pid': 0}

    evidence_artifact = {
        'run_id': run_id,
        'inputs_sha256': inputs_sha,
        'report_sha256': report_sha,
        'manifest': serving_state_before.get('manifest', _UNAVAIL_MANIFEST),
        'before_runtime': serving_state_before.get('runtime', _UNAVAIL_RUNTIME),
        'after_runtime': serving_state_after.get('runtime', _UNAVAIL_RUNTIME),
        'identity_binding': identity_check,
        'requests': requests,
        'transport_summary': {
            'total_calls': len(requests),
            'successful_calls': sum(1 for r in requests if r['success']),
            'failed_calls': sum(1 for r in requests if not r['success']),
            'distinct_endpoints': sorted(set(
                r['endpoint'] for r in requests)),
            'first_request_ts': (requests[0]['request_ts']
                                 if requests else None),
            'last_response_ts': (requests[-1]['response_ts']
                                 if requests else None),
        },
    }
    evidence_sha = _save_artifact(
        evidence_artifact,
        str(artifacts_dir / ('evidence-%s.json' % run_id[:12])))

    # --- trend row (minus payload_sha256) ---
    row = {
        'schema': _SCHEMA,
        'outcome': outcome,
        'run_id': run_id,
        'producer': 'fl4write-reliability',
        'route_hash': serving_state_before.get('route_hash', 'unavailable'),
        'endpoint': serving_state_before.get('endpoint', 'unavailable'),
        'serving_manifest_sha256': serving_state_before.get(
            'manifest_sha256', 'unavailable'),
        'runtime': serving_state_before.get('runtime', _UNAVAIL_RUNTIME),
        'started_at': ts,
        'ts': ts,
        'evaluator': evaluator,
        'report': {
            'path': str(artifacts_dir
                         / ('report-%s.json' % run_id[:12])),
            'sha256': report_sha,
        },
        'inputs': {
            'path': str(artifacts_dir
                         / ('inputs-%s.json' % run_id[:12])),
            'sha256': inputs_sha,
        },
        'evidence': {
            'path': str(artifacts_dir
                         / ('evidence-%s.json' % run_id[:12])),
            'sha256': evidence_sha,
        },
    }
    # payload_sha256 = canonical SHA-256 of the row without itself
    row['payload_sha256'] = _sha256_dict(
        {k: v for k, v in row.items() if k != 'payload_sha256'})

    artifact_paths = {
        'report': str(artifacts_dir
                       / ('report-%s.json' % run_id[:12])),
        'inputs': str(artifacts_dir
                       / ('inputs-%s.json' % run_id[:12])),
        'evidence': str(artifacts_dir
                        / ('evidence-%s.json' % run_id[:12])),
        'corpus': str(artifacts_dir
                       / ('corpus-%s.json' % run_id[:12])),
    }
    return row, artifact_paths
