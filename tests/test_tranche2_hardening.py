"""Regression tests for Tranche 2 runtime isolation, locking, pagination, and gates."""

from __future__ import annotations

import errno
import fcntl
import json
import urllib.request
from pathlib import Path

import pytest

from fl4write import (
    analyzer,
    engine_omni,
    issues,
    model_proxy,
    reliability_gate,
    reliability_receipt,
    state,
    tiers,
    writeguard,
)
from fl4write.models import PullRequest
from fl4write.telemetry import TelemetryCustodyError
from test_fl4write import make_config


def test_cycle_lock_propagates_non_contention_oserror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_enospc(fd: int, op: int) -> None:
        raise OSError(errno.ENOSPC, "no space left on device")

    monkeypatch.setattr(fcntl, "flock", fail_enospc)
    lock = state.CycleLock(tmp_path / "cycle.lock")
    with pytest.raises(OSError) as excinfo:
        with lock:
            pytest.fail("lock should not have been acquired")
    assert excinfo.value.errno == errno.ENOSPC


def test_model_proxy_provider_disables_env_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[tuple[object, ...]] = []

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n: int = -1) -> bytes:
            return b'{"ok": true}'

    class _FakeOpener:
        def open(self, req, timeout: int = 180):
            return _FakeResp()

    def fake_build_opener(*handlers):
        captured.append(handlers)
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    raw = model_proxy._provider({"endpoint": "https://example.invalid/v1", "payload": {"model": "m"}})
    assert json.loads(raw) == {"ok": True}
    assert captured and any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in captured[0])


def test_reliability_gate_fails_closed_on_invalid_call_counts() -> None:
    hits = {"d1": True, "d2": True}
    incumbent = {
        "defect_hits": hits,
        "grounded_tp": 2,
        "grounded_fp": 0,
        "total_calls": 10,
        "malformed_after_retry": 0,
        "grounding_failures": 0,
    }
    for bad in ({"total_calls": 0}, {"total_calls": -3}, {"malformed_after_retry": -1}, {"grounding_failures": -1}):
        cand = {**incumbent, **bad}
        result = reliability_gate.evaluate_promotion_gate(cand, incumbent)
        assert result["promoted"] is False
        assert result["checks"]["malformed_after_retry_le_0_5pct"]["passed"] is False
        assert result["checks"]["grounding_failure_le_1pct"]["passed"] is False


def test_reliability_receipt_save_artifact_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "artifacts" / "receipt.json"
    digest = reliability_receipt._save_artifact({"ok": True}, target)
    assert target.exists() and len(digest) == 64
    assert not list(target.parent.glob("*.tmp"))

    import os

    def boom(src, dst):
        raise OSError("rename failed")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="rename failed"):
        reliability_receipt._save_artifact({"ok": False}, target)
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert not list(target.parent.glob("*.tmp"))


@pytest.mark.parametrize("exc_cls", [writeguard.OutOfBoundsWrite, TelemetryCustodyError])
def test_runtime_guards_propagate_from_analyzer_omni_and_tiers(
    monkeypatch: pytest.MonkeyPatch, exc_cls: type[Exception]
) -> None:
    cfg = make_config()
    cfg = cfg.model_copy(update={"screen_model": cfg.model})
    pr = PullRequest(forge="github", number=1, repo="o/r", head_sha="a" * 40)

    def raise_guard(*a, **k):
        if exc_cls is writeguard.OutOfBoundsWrite:
            raise writeguard.OutOfBoundsWrite(
                "guard triggered",
                reason="test_refusal",
                host="example.invalid",
                repo="o/r",
                method="POST",
                caller="test",
            )
        raise exc_cls("guard triggered")

    monkeypatch.setattr(analyzer, "_call_sample", raise_guard)
    with pytest.raises(exc_cls):
        analyzer._sample_findings_envelope(pr, [cfg.model], "prompt", "pr", 0)

    monkeypatch.setattr(analyzer, "_call_model", raise_guard)
    with pytest.raises(exc_cls):
        analyzer._screen_says_skip(pr, "diff --git a/a.py b/a.py\n", cfg)

    class _BadForge:
        def head_check_runs(self, repo: str):
            raise_guard()

        def head_sha(self, repo: str):
            raise_guard()

    with pytest.raises(exc_cls):
        engine_omni._probe_head(_BadForge(), "o/r")  # type: ignore[arg-type]

    monkeypatch.setattr(tiers, "_urlopen", raise_guard)
    with pytest.raises(exc_cls):
        tiers._probe_pushed("org", "KyaniteLabs")


def test_issues_forgejo_fallback_pages_past_short_server_cap() -> None:
    pages = {
        1: [{"number": i} for i in range(1, 31)],
        2: [{"number": i} for i in range(31, 46)],
        3: [],
    }
    seen: list[str] = []

    class _Forgejo:
        page_size_param = "limit"

        def _paginated(self, path: str, page_size: int = 50):
            raise issues.ForgeError("cap fallback")

        def _call(self, method: str, path: str):
            seen.append(path)
            page = int(path.rsplit("page=", 1)[1])
            return pages[page]

    res = issues.collect_new_issues(_Forgejo(), "KyaniteLabs/fl4write", 0)  # type: ignore[arg-type]
    assert len(seen) == 3
    assert len(res) == 45
    assert res.complete is True
