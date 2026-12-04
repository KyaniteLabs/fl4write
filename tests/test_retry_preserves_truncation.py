"""Audit ledger row 50 (remedy): a FAILED raised-budget retry must not erase
the truncation evidence.

Security's blocking review of PR #103 (head 2c6f90f) found that the new
raised-budget retry introduced a regression: `except _ModelTruncated` did not
bind the exception, so when the retry attempt itself failed (transport error /
HTTP 400 / HTTP 429) the truncation evidence was lost, `_sample_findings_envelope`
left `answered_any` False and `truncated_err` None, and the analyzer raised
`ModelPlaneDown` — although the route DID answer HTTP 200 with 16 547 chars of
`reasoning_content`. The lane then parked the whole cycle with a false
"reviews PARKED this cycle" outage alert and zero failure counters.

Contract pinned here:
- the truncation is the classification when the retry fails, with the retry
  error chained as `__cause__` (never `ModelPlaneDown`, never a plain
  `ModelUnavailable`);
- all five retry-failure modes behave the same way: transport, malformed
  JSON, plain empty content, HTTP 400, HTTP 429;
- a genuinely dead route (no HTTP 200 at all) is STILL model-plane-down — the
  remedy must not paper over a real outage;
- a two-PR cycle in which PR#1 truncates and its retry fails still reviews
  PR#2: the plane is NOT parked, `model_down` stays 0, the truncation is
  counted as `model_truncated`, and PR#1's SHA stays retryable.
"""

from __future__ import annotations

import json
import urllib.error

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

# A plain empty reply: no reasoning signal, no length finish.
PLAIN_EMPTY = {"choices": [{"message": {"content": ""}}]}

# A body that is not JSON at all.
MALFORMED = "this is not json"

# The marker the scripted provider keys on. It travels in the prompt, so the
# same script serves the analyzer-level and the cycle-level cases.
MARKER = "DIFF-MARKER"


class _Resp:
    def __init__(self, body):
        if isinstance(body, (bytes, bytearray)):
            self._body = bytes(body)
        elif isinstance(body, str):
            self._body = body.encode()
        else:
            self._body = json.dumps(body).encode()

    def read(self, n=None):
        return self._body if n is None else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _transport_error() -> Exception:
    return urllib.error.URLError("connection reset by peer")


def _http_error(code: int) -> Exception:
    # fp=None: the analyzer never reads the error body, and a real file object
    # would trip the suite's zero-warning filterwarnings gate.
    return urllib.error.HTTPError("http://model/v1/chat/completions", code,
                                  "provider refused", {}, None)


# The five retry-failure modes Security measured. Each entry is what the
# raised-budget attempt returns: an Exception to raise, or a body to serve.
RETRY_FAILURES = {
    "transport": _transport_error(),
    "malformed_json": MALFORMED,
    "plain_empty": PLAIN_EMPTY,
    "http_400": _http_error(400),
    "http_429": _http_error(429),
}


def _script(monkeypatch, plan: dict[str, list]):
    """Provider that serves a per-marker script of replies.

    ``plan`` maps a marker string found in the request payload to the list of
    what that PR's provider returns, one entry per call (the last entry
    repeats). An Exception entry is raised instead of served.
    """
    seen: dict[str, int] = {}
    sent: list[tuple[str, int]] = []

    def fake_urlopen(req, timeout=None):
        payload = json.loads(req.data)
        prompt = payload["messages"][-1]["content"]
        marker = next(m for m in plan if m in prompt)
        n = seen.get(marker, 0)
        seen[marker] = n + 1
        sent.append((marker, n))
        entries = plan[marker]
        entry = entries[min(n, len(entries) - 1)]
        if isinstance(entry, Exception):
            raise entry
        return _Resp(entry)

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    return sent


def _script_truncate_then_fail(monkeypatch, failure):
    """One PR: attempt 1 truncates, the raised-budget attempt fails."""
    return _script(monkeypatch, {MARKER: [TRUNCATED, failure]})


# ---------------------------------------------------------------- analyzer level

@pytest.mark.parametrize("mode", sorted(RETRY_FAILURES))
def test_failed_retry_keeps_the_truncation_classification(monkeypatch, mode):
    """The route answered HTTP 200 with a truncated completion; a failed
    raised-budget retry must not reclassify that as model-down."""
    failure = RETRY_FAILURES[mode]

    # (1) the truncation survives, with the retry error chained as __cause__
    sent = _script_truncate_then_fail(monkeypatch, failure)
    with pytest.raises(analyzer._ModelTruncated) as ei:
        analyzer._call_model(make_config().model, MARKER)
    assert isinstance(ei.value, analyzer._ModelBadPayload)
    assert "finish_reason=length" in str(ei.value)
    assert ei.value.__cause__ is not None
    if isinstance(failure, Exception):
        assert ei.value.__cause__ is failure
    # exactly one retry: the truncation, then the failure
    assert len(sent) == 2

    # (2) the lane classifies it as truncation — never plane-down, never a
    #     plain ModelUnavailable
    with monkeypatch.context() as mp:
        _script_truncate_then_fail(mp, failure)
        with pytest.raises(analyzer.ModelTruncated) as ei2:
            analyze(make_pr(), {"x.py"}, MARKER, make_config(signature_vote_n=1))
    assert type(ei2.value) is analyzer.ModelTruncated
    assert not isinstance(ei2.value, analyzer.ModelPlaneDown)
    assert "not a dead model" in str(ei2.value)


def test_failed_retry_keeps_the_plane_down_verdict_for_a_dead_route(monkeypatch):
    """The remedy must NOT paper over a genuinely dead route: a provider that
    never answers HTTP 200 at all is still model-plane-down."""
    def _dead(req, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(analyzer, "_urlopen", _dead)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    with pytest.raises(analyzer.ModelPlaneDown):
        analyze(make_pr(), {"x.py"}, MARKER, make_config(signature_vote_n=1))


# ---------------------------------------------------------------- cycle level

def test_cycle_with_a_failed_retry_reviews_the_other_pr(monkeypatch, tmp_path):
    """Two PRs in one cycle: PR#1 truncates and its retry fails, PR#2 is
    healthy. PR#2 must still be reviewed, the plane must NOT be parked, and
    `model_down` must stay 0."""
    forge = FakeForge()
    forge.prs = [make_pr(number=1, head_sha="a" * 40), make_pr(number=2, head_sha="b" * 40)]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    _script(monkeypatch, {
        f"{MARKER}-1": [TRUNCATED, _transport_error()],
        f"{MARKER}-2": [REVIEWED],
    })
    config = make_config(shadow=False, signature_vote_n=1)
    report = run_cycle(
        config,
        tmp_path / "state.json",
        get_diff=lambda pr: ({"x.py"}, f"{MARKER}-{pr.number}"),
        shadow_sink=lambda repo, number, body: forge.posts.append((number, body)),
    )

    # PR#2 reviewed, PR#1 deferred as a truncation (never as model-down)
    assert report.reviewed == 1
    assert report.model_unavailable == 0
    assert report.model_truncated == 1
    assert report.model_parked == 0
    assert getattr(report, "_plane_down", False) is False
    assert len(forge.posts) == 1 and forge.posts[0][0] == 2

    # no false outage alert
    assert not any("PARKED" in alert for alert in report.alerts)
    assert any("not model-down" in alert for alert in report.alerts)

    # PR#1's SHA stays reviewable (it was never reviewed)
    st = state.load_state(tmp_path / "state.json")
    assert "1" not in st["prs"]
    assert "2" in st["prs"]

    line = cli.format_cycle_line(report, config)
    assert "model_down=0" in line
