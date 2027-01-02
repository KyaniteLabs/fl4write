"""A reasoning model that spends its whole completion budget on reasoning is
TRUNCATED, not model-down (GH #53).

Characterised reply (fl4write shadow cycle, 2026-11-07): HTTP 200,
message.content="", message.reasoning_content=16_547 chars,
finish_reason="length". The empty-content assert used to fire first, so the
route was booked as unavailable and the PR was skipped as `model_down`.

Contract pinned here:
- `finish_reason == "length"` (and a reasoning-only answer) is classified
  BEFORE the empty-content assert, as a truncation that names its evidence;
- the route is retried ONCE with a raised budget before it is judged
  unusable, and a failed retry never erases the truncation evidence;
- a surviving truncation surfaces as ModelTruncated: the lanes count
  `model_truncated`, never `model_unavailable`, and never park the plane;
- the exhaustive recon defers with the actionable cause and never retries
  inside a charged call;
- a plain empty reply with no reasoning signal keeps the old payload error.
"""
from __future__ import annotations

import json
import logging
import re
import urllib.error

import pytest

from fl4write import analyzer, cli, state
from fl4write.analyzer import analyze
from fl4write.model_proxy import ModelProxy
from fl4write.engine import run_cycle
from fl4write.models import CycleReport
from test_fl4write import FakeForge, make_config, make_pr

# The exact characterised reply shape (content empty, reasoning ate the budget).
TRUNCATED = {
    "choices": [{
        "message": {"role": "assistant", "content": "", "reasoning_content": "r" * 16_547},
        "finish_reason": "length",
    }],
    "usage": {"prompt_tokens": 912, "completion_tokens": 4000},
}

REVIEWED = {
    "choices": [{"message": {"content": json.dumps({"findings": []})}, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 912, "completion_tokens": 14},
}

PLAIN_EMPTY = {"choices": [{"message": {"content": ""}}]}  # no reasoning signal, no length finish
BUDGET_CAP = 1_048_576  # ModelRoute.max_tokens upper bound
_REVIEW_NUMBER = re.compile(r"diff-marker-(\d+)\n")  # the per-PR marker inside the fenced diff


class _Resp:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n=None):
        return self._body if n is None else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _script(monkeypatch, replies):
    """Scripted provider: replay ``replies`` in order (the last one repeats).
    An Exception entry is raised, a str/bytes entry is served raw, a dict is
    served as JSON. Returns the list of decoded request payloads."""
    sent: list[dict] = []

    def fake_urlopen(req, timeout=None):
        entry = replies[min(len(sent), len(replies) - 1)]
        sent.append(json.loads(req.data))
        if isinstance(entry, Exception):
            raise entry
        body = entry.encode() if isinstance(entry, str) else json.dumps(entry).encode()
        return _Resp(body)

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    return sent


def _budgets(sent):
    return [payload["max_tokens"] for payload in sent]


def _diff(_pr):
    return {"x.py"}, "diff"


def _transport_error():
    return urllib.error.URLError("connection reset by peer")


def _http_error(code):
    # fp=None: the analyzer never reads the error body, and a real file object
    # would trip the suite's zero-warning filterwarnings gate.
    return urllib.error.HTTPError("http://model/v1/chat/completions", code, "provider refused", {}, None)


# ---------------------------------------------------------------- classification

def test_truncated_reasoning_reply_is_truncation_not_empty_content(monkeypatch):
    """The row-50 fixture surfaces as a truncation naming its evidence, never
    as the empty-content payload error, and is retried exactly once."""
    sent = _script(monkeypatch, [TRUNCATED])
    budget = make_config().model.max_tokens
    with pytest.raises(analyzer._ModelTruncated) as info:
        analyzer._call_model(make_config().model, "prompt")
    assert isinstance(info.value, analyzer._ModelBadPayload)  # still an ANSWERED route
    message = str(info.value)
    # the surviving truncation names the budget that was actually in force
    assert f"completion truncated at max_tokens={budget * 2} (finish_reason=length" in message
    assert "reasoning_content=16547 chars" in message
    assert "empty content" not in message
    assert _budgets(sent) == [budget, budget * 2]


def test_reasoning_only_answer_without_length_finish_is_truncation(monkeypatch):
    """Empty final content WITH reasoning but a non-length finish is still an
    answered-but-unusable completion, not an outage."""
    reply = {"choices": [{"message": {"content": "", "reasoning_content": "r" * 900},
                          "finish_reason": "stop"}]}
    _script(monkeypatch, [reply])
    with pytest.raises(analyzer.ModelTruncated, match="reasoning-only"):
        analyze(make_pr(), {"x.py"}, "diff", make_config())


def test_null_final_content_with_length_finish_is_truncation(monkeypatch):
    """JSON null is a provider's spelling of 'no final content' — classified
    by finish_reason, not as a non-string payload."""
    reply = {"choices": [{"message": {"content": None, "reasoning_content": "r" * 10},
                          "finish_reason": "length"}]}
    _script(monkeypatch, [reply])
    with pytest.raises(analyzer._ModelTruncated):
        analyzer._call_model(make_config().model, "prompt")


def test_plain_empty_reply_keeps_the_payload_error_and_is_not_retried(monkeypatch):
    """No reasoning signal, no length finish: the old assert holds and no
    budget was exhausted, so there is nothing to retry."""
    sent = _script(monkeypatch, [PLAIN_EMPTY])
    with pytest.raises(analyzer._ModelBadPayload) as info:
        analyzer._call_model(make_config().model, "prompt")
    assert not isinstance(info.value, analyzer._ModelTruncated)
    assert "empty content" in str(info.value)
    assert len(sent) == 1


@pytest.mark.parametrize("max_tokens, expected", [
    (4000, [4000, 8000]),                      # doubled
    (600_000, [600_000, BUDGET_CAP]),          # doubled would exceed the config ceiling: capped
    (BUDGET_CAP, [BUDGET_CAP]),                # no headroom left: no retry at all
])
def test_raised_budget_is_doubled_and_capped_at_the_route_ceiling(monkeypatch, max_tokens, expected):
    sent = _script(monkeypatch, [TRUNCATED])
    route = make_config().model.model_copy(update={"max_tokens": max_tokens})
    with pytest.raises(analyzer._ModelTruncated):
        analyzer._call_model(route, "prompt")
    assert _budgets(sent) == expected


def test_retry_opt_out_sends_one_unraised_request(monkeypatch):
    sent = _script(monkeypatch, [TRUNCATED])
    with pytest.raises(analyzer._ModelTruncated):
        analyzer._call_model(make_config().model, "prompt", retry_truncation=False)
    assert _budgets(sent) == [make_config().model.max_tokens]


def test_budget_proxy_never_announces_a_retry_it_will_refuse(monkeypatch, caplog):
    """The budget proxy admits only the route's exact payload (max_tokens
    included) and charges a window sized on the configured max_tokens, so a
    raised budget can never be admitted. Announcing "retrying once" and then
    surfacing the proxy refusal tells the operator the RAISED budget
    truncated — a budget that was never tried."""
    route = make_config().model
    monkeypatch.setenv("MK", "test-key")
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    with ModelProxy(route, max_calls=5, max_output_tokens=10**9) as proxy:
        forwarded: list[int] = []
        selected: list[int] = []

        def fake_forward(payload, endpoint, key):  # scripted provider: always truncated, no network
            forwarded.append(payload["max_tokens"])
            return TRUNCATED

        real_selected = proxy._selected

        def counting_selected(value):
            selected.append(value["payload"]["max_tokens"])
            return real_selected(value)

        monkeypatch.setattr(proxy, "_forward", fake_forward)
        monkeypatch.setattr(proxy, "_selected", counting_selected)
        monkeypatch.setenv("FL4WRITE_MODEL_PROXY_SOCKET", str(proxy.socket_path))
        with caplog.at_level(logging.WARNING, logger="fl4write.analyzer"):
            with pytest.raises(analyzer._ModelTruncated) as info:
                analyzer._call_model(route, "prompt")
    assert forwarded == [route.max_tokens]  # the configured budget, once
    assert proxy.calls == 1 and proxy.reserved_output_tokens == route.max_tokens  # no budget leak either way
    assert selected == [route.max_tokens]  # the raised budget never reaches the selector
    assert info.value.__cause__ is None  # the truncation is not masked by a proxy refusal
    assert "retrying once with max_tokens=" not in caplog.text


def test_budget_retry_recovers_and_reviews(monkeypatch):
    """Attempt 1 truncated, attempt 2 (raised budget) answers: the review is
    produced instead of the PR being skipped as model-down."""
    sent = _script(monkeypatch, [TRUNCATED, REVIEWED])
    budget = make_config().model.max_tokens
    doc = analyze(make_pr(), {"x.py"}, "diff", make_config(signature_vote_n=1))
    assert doc.findings == []
    assert _budgets(sent) == [budget, budget * 2]


def test_analyze_surfaces_model_truncated_not_plane_down(monkeypatch):
    _script(monkeypatch, [TRUNCATED])
    with pytest.raises(analyzer.ModelTruncated) as info:
        analyze(make_pr(), {"x.py"}, "diff", make_config())
    assert type(info.value) is analyzer.ModelTruncated
    assert isinstance(info.value, analyzer.ModelUnavailable)  # untaught catch sites still degrade
    assert not isinstance(info.value, analyzer.ModelPlaneDown)
    assert "truncated" in str(info.value)


def test_truncation_on_every_vote_sample_raises_model_truncated(monkeypatch):
    _script(monkeypatch, [TRUNCATED])
    with pytest.raises(analyzer.ModelTruncated, match="all 3 signature-vote samples truncated"):
        analyze(make_pr(), {"x.py"}, "diff", make_config(signature_vote_n=3))


def test_truncated_primary_and_unusable_fallback_is_truncation(monkeypatch):
    """Every route failed and at least one answer was truncated: the cycle
    gets the actionable cause, and the message says what actually happened."""
    config = make_config(signature_vote_n=1, fallback_model={
        "endpoint": "http://fallback/v1/chat/completions", "model": "fallback", "key_env": "MK"})
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append(json.loads(req.data))
        if req.full_url == config.fallback_model.endpoint:
            return _Resp(json.dumps(PLAIN_EMPTY).encode())
        return _Resp(json.dumps(TRUNCATED).encode())

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    with pytest.raises(analyzer.ModelTruncated) as info:
        analyze(make_pr(), {"x.py"}, "diff", config)
    assert len(sent) == 3  # primary + its raised-budget retry, then the fallback
    assert "at least one completion was truncated" in str(info.value)


def test_dead_primary_and_truncated_fallback_is_not_plane_down(monkeypatch):
    """A route DID answer (truncated), so the plane is not dead even though
    the primary never answered at all."""
    config = make_config(signature_vote_n=1, fallback_model={
        "endpoint": "http://fallback/v1/chat/completions", "model": "fallback", "key_env": "MK"})

    def fake_urlopen(req, timeout=None):
        if req.full_url == config.fallback_model.endpoint:
            return _Resp(json.dumps(TRUNCATED).encode())
        raise _transport_error()

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    with pytest.raises(analyzer.ModelTruncated):
        analyze(make_pr(), {"x.py"}, "diff", config)


# ---------------------------------------------------------------- failed retry

@pytest.mark.parametrize("failure", [
    _transport_error(),
    "this is not json",
    PLAIN_EMPTY,
    _http_error(400),
    _http_error(429),
], ids=["transport", "malformed_json", "plain_empty", "http_400", "http_429"])
def test_failed_retry_keeps_the_truncation_classification(monkeypatch, failure):
    """The route answered HTTP 200 with a truncated completion; a failed
    raised-budget retry must not reclassify that as model-down."""
    sent = _script(monkeypatch, [TRUNCATED, failure])
    with pytest.raises(analyzer._ModelTruncated) as info:
        analyzer._call_model(make_config().model, "prompt")
    assert "finish_reason=length" in str(info.value)
    if isinstance(failure, Exception):
        assert info.value.__cause__ is failure
    assert len(sent) == 2  # exactly one retry

    with monkeypatch.context() as inner:
        _script(inner, [TRUNCATED, failure])
        with pytest.raises(analyzer.ModelTruncated) as surfaced:
            analyze(make_pr(), {"x.py"}, "diff", make_config(signature_vote_n=1))
    assert type(surfaced.value) is analyzer.ModelTruncated
    assert "not a dead model" in str(surfaced.value)


def test_dead_route_is_still_model_plane_down(monkeypatch):
    """The remedy must not paper over a genuinely dead route: a provider that
    never answers at all is still plane-down."""
    _script(monkeypatch, [_transport_error()])
    with pytest.raises(analyzer.ModelPlaneDown):
        analyze(make_pr(), {"x.py"}, "diff", make_config(signature_vote_n=1))


# ---------------------------------------------------------------- review lanes

def test_truncation_retry_reviews_the_pr(monkeypatch, tmp_path):
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    sent = _script(monkeypatch, [TRUNCATED, REVIEWED])
    config = make_config(shadow=False, signature_vote_n=1)
    report = run_cycle(config, tmp_path / "state.json", get_diff=_diff,
                       shadow_sink=lambda repo, number, body: forge.posts.append((number, body)))
    assert report.reviewed == 1
    assert report.model_unavailable == 0 and report.model_truncated == 0
    assert len(forge.posts) == 1 and len(sent) == 2
    line = cli.format_cycle_line(report, config)
    assert "model_down=0 model_truncated=0 " in line


def test_persistent_truncation_counts_truncated_not_model_down(monkeypatch, tmp_path):
    """The fixture on every attempt: the lane must NOT classify it as
    model-down, and the SHA stays unreviewed for a retry."""
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    _script(monkeypatch, [TRUNCATED])
    report = run_cycle(make_config(shadow=False), tmp_path / "state.json", get_diff=_diff,
                       shadow_sink=lambda repo, number, body: forge.posts.append((number, body)))
    assert report.model_unavailable == 0
    assert report.model_truncated == 1
    assert report.model_parked == 0 and report._plane_down is False
    assert forge.posts == []
    assert state.load_state(tmp_path / "state.json")["prs"] == {}  # retried later
    assert any("not model-down" in alert for alert in report.alerts)
    assert not any("PARKED" in alert for alert in report.alerts)
    line = cli.format_cycle_line(report, make_config())
    assert "model_down=0 model_truncated=1 " in line


def test_persistent_truncation_keeps_the_failure_cap_law(monkeypatch, tmp_path):
    """Truncation is retried under the ordinary per-(PR, SHA) cap: a diff
    that can never fit the budget stops burning two model calls per cycle."""
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    _script(monkeypatch, [TRUNCATED])
    path = tmp_path / "state.json"
    for _ in range(3):
        report = run_cycle(make_config(shadow=False), path, get_diff=_diff,
                           shadow_sink=lambda repo, number, body: forge.posts.append((number, body)))
    assert report.model_truncated == 1 and report.model_unavailable == 0
    assert state.load_state(path)["prs"]["1"]["last_outcome"] == "model-failed-cap"


def test_truncation_alert_never_claims_a_retry_that_did_not_run(monkeypatch, tmp_path):
    """Through the budget proxy the raised-budget retry never runs (the proxy
    admits only the configured budget), so a cycle alert saying "retried"
    reported an attempt that was never made. The alert states the deferral
    only; the retry, where it does run, is logged by the analyzer."""
    forge = FakeForge()
    forge.prs = [make_pr()]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    route = make_config(shadow=False, signature_vote_n=1).model
    monkeypatch.setenv("MK", "test-key")
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    with ModelProxy(route, max_calls=5, max_output_tokens=10**9) as proxy:
        forwarded: list[int] = []

        def fake_forward(payload, endpoint, key):  # scripted provider: always truncated, no network
            forwarded.append(payload["max_tokens"])
            return TRUNCATED

        monkeypatch.setattr(proxy, "_forward", fake_forward)
        monkeypatch.setenv("FL4WRITE_MODEL_PROXY_SOCKET", str(proxy.socket_path))
        report = run_cycle(make_config(shadow=False, signature_vote_n=1), tmp_path / "state.json",
                           get_diff=_diff,
                           shadow_sink=lambda repo, number, body: forge.posts.append((number, body)))
    assert forwarded == [route.max_tokens]  # one attempt at the configured budget: no retry ran
    assert report.model_truncated == 1 and report.model_unavailable == 0
    assert any("not model-down" in alert and "deferred" in alert for alert in report.alerts)
    assert not any("retried" in alert for alert in report.alerts)


def test_truncation_does_not_starve_a_sibling_pr(monkeypatch, tmp_path):
    """Two PRs in one cycle: PR#1 truncates and its retry fails, PR#2 is
    healthy. PR#2 is still reviewed and the plane is NOT parked."""
    forge = FakeForge()
    forge.prs = [make_pr(number=1, head_sha="a" * 40), make_pr(number=2, head_sha="b" * 40)]
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda binding: forge)
    marker_plans = {1: [TRUNCATED, _transport_error()], 2: [REVIEWED]}
    seen: dict[int, int] = {}

    def fake_urlopen(req, timeout=None):
        prompt = json.loads(req.data)["messages"][-1]["content"]
        number = int(_REVIEW_NUMBER.search(prompt).group(1))  # the per-PR diff marker
        call = seen.get(number, 0)
        seen[number] = call + 1
        entry = marker_plans[number][min(call, len(marker_plans[number]) - 1)]
        if isinstance(entry, Exception):
            raise entry
        return _Resp(json.dumps(entry).encode())

    monkeypatch.setattr(analyzer, "_urlopen", fake_urlopen)
    monkeypatch.delenv("FL4WRITE_MODEL_PROXY_SOCKET", raising=False)
    monkeypatch.setenv("MK", "test-key")
    report = run_cycle(make_config(shadow=False, signature_vote_n=1), tmp_path / "state.json",
                       get_diff=lambda pr: ({"x.py"}, f"diff-marker-{pr.number}\n"),
                       shadow_sink=lambda repo, number, body: forge.posts.append((number, body)))
    assert report.reviewed == 1
    assert report.model_unavailable == 0
    assert report.model_truncated == 1 and report.model_parked == 0
    assert report._plane_down is False
    assert [number for number, _body in forge.posts] == [2]
    assert not any("PARKED" in alert for alert in report.alerts)
    assert any("not model-down" in alert for alert in report.alerts)
    booked = state.load_state(tmp_path / "state.json")["prs"]
    assert "1" not in booked and "2" in booked


def test_deterministic_verify_finding_still_posts_under_truncation(monkeypatch, tmp_path):
    """Verify evidence is model-independent: a truncated analysis must not
    swallow it, and the SHA stays retryable under the cap."""
    from fl4write.models import Finding
    from test_gauntlet_fixes import _SolForge, _r4_pr, _r4_seed, _sol_config

    def truncated(pr, files, text, config, mode="pr"):
        raise analyzer.ModelTruncated("completion truncated (test)")

    monkeypatch.setattr("fl4write.analyzer.analyze", truncated)
    monkeypatch.setattr(
        "fl4write.executor.verify_diff_tests",
        lambda pr, config, test_like, deadline=None, outcome=None: Finding(
            rule_id="tests", severity="Critical", path="tests/test_x.py",
            line=1, category="CI", message="diff tests FAIL (test)"))
    sp = tmp_path / "s.json"
    _r4_seed(sp)
    forge = _SolForge(open_prs=[_r4_pr(number=1)])
    monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
    config = _sol_config(verify_tests=True, ci_watch={"enabled": False},
                         omnisweep={"enabled": False}, post_merge={"enabled": False})
    report = run_cycle(config, sp, get_diff=lambda pr: ({"tests/test_x.py"}, "diff"))
    assert forge.posts, "deterministic verify finding swallowed by the truncation"
    # same accounting as an outage: the deterministic post counts as reviewed;
    # the deferred model analysis is named in the alert, not booked as model-down
    assert report.reviewed == 1
    assert report.model_unavailable == 0 and report.model_truncated == 0
    assert any("not model-down" in alert and "deterministic verify finding posted" in alert
               for alert in report.alerts)


def test_omni_sweep_counts_truncation_and_keeps_its_retry_walk(monkeypatch):
    """Same retry-then-skip walk as an outage (the cursor never live-locks on
    one oversized file), but booked as a truncation."""
    from fl4write import engine_omni_sweep

    def truncated(*_args, **_kwargs):
        raise analyzer.ModelTruncated("completion truncated (test)")

    monkeypatch.setattr("fl4write.analyzer.analyze", truncated)
    report = CycleReport(repo=make_config().repo)
    st: dict = {"version": 1}
    step = engine_omni_sweep._omni_analyze_file
    assert step(make_config(), FakeForge(), st, report, "a.py", "x = 1\n") == (None, True)
    assert report.model_truncated == 1 and report.model_unavailable == 0
    assert step(make_config(), FakeForge(), st, report, "a.py", "x = 1\n") == (None, False)
    assert st["omni_unscannable"] == ["a.py"]
    assert report.model_truncated == 2 and report.model_unavailable == 0


def test_retro_review_counts_truncation_not_model_down(monkeypatch):
    from fl4write.engine_omni_retro import _retro_review_pr

    def truncated(*_args, **_kwargs):
        raise analyzer.ModelTruncated("completion truncated (test)")

    monkeypatch.setattr("fl4write.analyzer.analyze", truncated)
    report = CycleReport(repo=make_config().repo)
    outcome = _retro_review_pr(make_pr(), make_config(), FakeForge(),
                               lambda pr: ({"x.py"}, "diff"), None, {"version": 1, "prs": {}}, report)
    assert outcome == "deferred"
    assert report.model_truncated == 1
    assert report.model_unavailable == 0 and report.model_parked == 0


# ---------------------------------------------------------------- exhaustive recon

def _recon_request(tmp_path, source="alpha\nbeta\n"):
    """A one-chunk recon request over the review config's model route."""
    from fl4write import exhaustive

    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "value.txt").write_text(source)
    ledger = tmp_path / "ledger.json"
    ledger.write_text("{}")
    route = make_config().model
    request = tmp_path / "request.json"
    request.write_text(json.dumps({
        "tree": str(tree), "ledger": str(ledger), "result": str(tmp_path / "result.json"),
        "route": route.model_dump(), "chunk_chars": 48000,
        "max_calls": 3, "max_tokens": 3 * route.max_tokens,
    }))
    return exhaustive, request


def test_recon_defers_a_truncation_with_the_actionable_cause(tmp_path):
    """The recon used to fold a truncated completion into the generic 'model
    unavailable' deferral — the operator chased a dead model that had answered."""
    from fl4write.exhaustive_core import Deferred

    exhaustive, request = _recon_request(tmp_path)
    calls = []

    def model(route, prompt, mode, system):
        calls.append(route.max_tokens)
        raise analyzer._ModelTruncated(
            "route test-model: completion truncated at max_tokens=4000 (finish_reason=length) "
            "— raise max_tokens or split the diff")

    with pytest.raises(Deferred) as info:
        exhaustive._worker(request, caller=model)
    message = str(info.value)
    assert message.startswith("model completion truncated at the token budget (not a model outage;")
    assert "max_tokens=4000" in message and "--max-output-tokens" in message and "--chunk-chars" in message
    assert "model unavailable" not in message
    assert len(calls) == 1


def test_recon_default_caller_never_retries_inside_a_charged_call(tmp_path, monkeypatch):
    """The recon reserves the route's configured window per attempt, so the
    analyzer's raised-budget retry must not run inside a charged call: one
    request, then the deferral carries the cause."""
    from fl4write.exhaustive_core import Deferred

    exhaustive, request = _recon_request(tmp_path)
    sent = _script(monkeypatch, [TRUNCATED])
    with pytest.raises(Deferred, match="model completion truncated at the token budget"):
        exhaustive._worker(request)
    assert _budgets(sent) == [make_config().model.max_tokens]


def test_recon_still_defers_a_dead_route_as_unavailable(tmp_path):
    """Classification is not blanket: a transport failure keeps the generic
    'model unavailable' deferral."""
    from fl4write.exhaustive_core import Deferred

    exhaustive, request = _recon_request(tmp_path)

    def dead(*_args):
        raise ConnectionError("refused")

    with pytest.raises(Deferred, match="model unavailable or returned unusable output"):
        exhaustive._worker(request, caller=dead)


# ---------------------------------------------------------------- eval cache wrapper

def test_cached_call_wrapper_forwards_the_retry_opt_out(monkeypatch):
    """reliability wraps _call_model with the response cache for eval runs;
    the opt-out must reach the real call through the wrapper."""
    from fl4write.reliability import ResponseCache, install_cached_call

    sent = _script(monkeypatch, [TRUNCATED])
    uninstall = install_cached_call(ResponseCache(None))
    try:
        with pytest.raises(analyzer._ModelTruncated):
            analyzer._call_model(make_config().model, "opted out", retry_truncation=False)
        assert len(sent) == 1  # the opt-out reached the real call: no raised-budget retry
        with pytest.raises(analyzer._ModelTruncated):
            analyzer._call_model(make_config().model, "default path")
        assert len(sent) == 3  # the default still retries once at double budget
    finally:
        uninstall()


@pytest.mark.parametrize("guard_cls", ["OutOfBoundsWrite", "TelemetryCustodyError"])
def test_truncation_retry_never_swallows_guard_exceptions(monkeypatch, guard_cls):
    from fl4write import telemetry, writeguard

    if guard_cls == "OutOfBoundsWrite":
        exc: Exception = writeguard.OutOfBoundsWrite(
            "boundary violation", reason="boundary violation", host="example.invalid",
            repo="owner/repo", method="POST", caller="test",
        )
        exc_type: type[Exception] = writeguard.OutOfBoundsWrite
    else:
        exc = telemetry.TelemetryCustodyError("boundary violation")
        exc_type = telemetry.TelemetryCustodyError
    _script(monkeypatch, [TRUNCATED, exc])
    with pytest.raises(exc_type, match="boundary violation"):
        analyzer._call_model(make_config().model, "prompt")


def test_mixed_plane_down_and_truncated_vote_raises_model_truncated(monkeypatch):
    calls = iter([
        analyzer.ModelPlaneDown("transient outage"),
        analyzer.ModelTruncated("cut off"),
        analyzer.ModelTruncated("cut off again"),
    ])

    def fake_once(*_args, **_kwargs):
        raise next(calls)

    monkeypatch.setattr(analyzer, "_analyze_once", fake_once)
    with pytest.raises(analyzer.ModelTruncated, match="2/3 signature-vote samples truncated"):
        analyze(make_pr(), {"x.py"}, "diff", make_config(signature_vote_n=3))
