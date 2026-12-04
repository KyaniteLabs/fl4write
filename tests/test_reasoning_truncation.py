"""Audit ledger row 50: an empty-content reasoning-model reply is TRUNCATION,
not model-down.

Characterised live payload (fl4write shadow cycle vs KyaniteLabs/tastecheck,
2026-11-07): HTTP 200, message.content="" , message.reasoning_content=16_547
chars, finish_reason="length", completion_tokens=4000 of which 3999 were
reasoning_tokens. The old `_call_model` asserted "model returned empty content"
BEFORE the finish_reason==length check, so the accurate truncation error was
unreachable and 2 of 3 PRs were skipped as model_down.

Contract pinned here:
- the length check precedes the empty-content assert, and the error names the
  truncation + reasoning diagnostics;
- the route is retried ONCE with a raised max_tokens before it is judged
  unusable (recorded cycle: truncated attempt 1, findings on attempt 2 -> the
  PR is REVIEWED, model_down stays 0);
- when every attempt is still truncated the lane counts `model_truncated`,
  never `model_unavailable`;
- a plain empty reply with no reasoning signal keeps the old payload error.
"""

from __future__ import annotations

import json

import pytest

from fl4write import analyzer, cli, state
from fl4write.analyzer import analyze
from fl4write.engine import run_cycle
from test_fl4write import FakeForge, make_config, make_pr


# The exact characterised reply shape (content empty, reasoning ate the budget).
TRUNCATED = {
    "choices": [{
        "message": {"role": "assistant", "content": "", "reasoning_content": "r" * 16_547},
        "finish_reason": "length",
    }],
    "usage": {
        "prompt_tokens": 912,
        "completion_tokens": 4000,
        "completion_tokens_details": {"reasoning_tokens": 3999},
    },
}

REVIEWED = {
    "choices": [{"message": {"content": json.dumps({"findings": []})}, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 912, "completion_tokens": 14},
}


class _Resp:
    def __init__(self, body: dict):
        self._body = json.dumps(body).encode()

    def read(self, n=None):
        return self._body if n is None else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _script(monkeypatch, replies: list[dict]):
    """Scripted provider: replay replies in order, repeat the last one."""
    sent: list[dict] = []

    def fake_urlopen(req, timeout=None):
        sent.append(json.loads(req.data))
        return _Resp(replies[min(len(sent) - 1, len(replies) - 1)])

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    return sent


def _diff(_pr):
    return {"x.py"}, "diff"


# ---------------------------------------------------------------- classification

def test_truncated_reasoning_reply_is_not_empty_content(monkeypatch):
    """The row-50 fixture must surface truncation, never the empty-content
    payload error, and must carry the reasoning diagnostics."""
    sent = _script(monkeypatch, [TRUNCATED])
    budget = make_config().model.max_tokens
    with pytest.raises(analyzer._ModelTruncated) as ei:
        analyzer._call_model(make_config().model, "prompt")
    msg = str(ei.value)
    assert "finish_reason=length" in msg
    assert "reasoning_content=16547 chars" in msg
    assert "empty content" not in msg
    # exactly one retry with a raised budget, never more
    assert [b["max_tokens"] for b in sent] == [budget, budget * 2]


def test_reasoning_only_answer_is_not_model_down(monkeypatch):
    """Empty final content with reasoning_content but a NON-length finish is
    still an answered-but-unusable completion, not an outage."""
    payload = {
        "choices": [{"message": {"content": "", "reasoning_content": "r" * 900},
                     "finish_reason": "stop"}],
        "usage": {"completion_tokens": 900},
    }
    _script(monkeypatch, [payload])
    with pytest.raises(analyzer.ModelTruncated) as ei:
        analyze(make_pr(), {"x.py"}, "diff", make_config())
    assert "reasoning-only" in str(ei.value)


def test_null_content_with_length_finish_is_truncation(monkeypatch):
    """JSON null is a provider's spelling of 'no final content' — classify it
    by finish_reason, not as a non-string payload."""
    payload = {
        "choices": [{"message": {"content": None, "reasoning_content": "r" * 10},
                     "finish_reason": "length"}],
        "usage": {"completion_tokens": 4000},
    }
    _script(monkeypatch, [payload])
    with pytest.raises(analyzer._ModelTruncated):
        analyzer._call_model(make_config().model, "prompt")


def test_plain_empty_content_keeps_the_payload_error(monkeypatch):
    """No reasoning signal, no length finish: the old payload assert holds and
    is NOT retried (no budget was exhausted)."""
    sent = _script(monkeypatch, [{"choices": [{"message": {"content": ""}}]}])
    with pytest.raises(analyzer._ModelBadPayload) as ei:
        analyzer._call_model(make_config().model, "prompt")
    assert not isinstance(ei.value, analyzer._ModelTruncated)
    assert "empty content" in str(ei.value)
    assert len(sent) == 1


def test_analyze_surfaces_model_truncated_not_plain_unavailable(monkeypatch):
    """Persistent truncation raises the DISTINCT class the review lane keys on
    — a plain ModelUnavailable is what becomes `model_down`."""
    _script(monkeypatch, [TRUNCATED])
    with pytest.raises(analyzer.ModelTruncated) as ei:
        analyze(make_pr(), {"x.py"}, "diff", make_config())
    assert type(ei.value) is analyzer.ModelTruncated
    assert not isinstance(ei.value, analyzer.ModelPlaneDown)
    assert "truncated" in str(ei.value)


# ---------------------------------------------------------------- recorded cycle

def test_budget_retry_recovers_a_recorded_reasoning_route(monkeypatch):
    """Recorded cycle: attempt 1 truncated, attempt 2 (raised budget) answers.
    The review is produced instead of the PR being skipped as model_down."""
    sent = _script(monkeypatch, [TRUNCATED, REVIEWED])
    budget = make_config().model.max_tokens
    doc = analyze(make_pr(), {"x.py"}, "diff", make_config(shadow=False, signature_vote_n=1))
    assert doc.findings == []
    assert [b["max_tokens"] for b in sent] == [budget, budget * 2]


def test_recorded_reasoning_cycle_reviews_the_pr(monkeypatch, tmp_path):
    """End-to-end lane evidence: the PR gets its review comment and the cycle
    reports zero model_down."""
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    sent = _script(monkeypatch, [TRUNCATED, REVIEWED])
    config = make_config(shadow=False, signature_vote_n=1)
    report = run_cycle(
        config,
        tmp_path / "state.json",
        get_diff=_diff,
        shadow_sink=lambda repo, number, body: forge.posts.append((number, body)),
    )
    assert report.reviewed == 1
    assert report.model_unavailable == 0 and report.model_truncated == 0
    assert len(forge.posts) == 1
    assert len(sent) == 2  # truncated attempt + raised-budget retry
    line = cli.format_cycle_line(report, config)
    assert "model_down=0" in line and "model_truncated=0" in line


def test_persistent_truncation_counts_truncated_not_model_down(monkeypatch, tmp_path):
    """The exact fixture replayed on every attempt: the lane must NOT classify
    it as model-down, and the SHA stays unreviewed for a retry."""
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    _script(monkeypatch, [TRUNCATED])
    report = run_cycle(
        make_config(shadow=False),
        tmp_path / "state.json",
        get_diff=_diff,
        shadow_sink=lambda repo, number, body: forge.posts.append((number, body)),
    )
    assert report.model_unavailable == 0
    assert report.model_truncated == 1
    assert forge.posts == []
    assert state.load_state(tmp_path / "state.json")["prs"] == {}  # retried later
    assert any("not model-down" in alert for alert in report.alerts)
