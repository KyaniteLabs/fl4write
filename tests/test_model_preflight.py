"""Model-plane gate (t_0a2166a1): when NO route physically answers (plane
down — 402 unfunded, relay dead, key unset), reviews PARK before burning
anything: no model_failures counter, no terminal model-failed-cap mark, no
diff fetch for the rest of the cycle. The live burn this prevents:
evo-x2-ec#5 reached 2/3 of its cap on the 2026-11-20 18:00 cycle while the
plane was down — one more blind cycle would have terminalized a real PR
SHA with no analysis ever produced."""
import json

import pytest

from fl4write import cli
from fl4write.analyzer import ModelPlaneDown, ModelUnavailable, analyze
from fl4write.engine import run_cycle
from fl4write.engine_omni import _retro_review_pr
from fl4write.models import CycleReport
from fl4write.state import load_state, needs_review

from test_fl4write import FakeForge, make_config, make_pr


def _plane_dead(monkeypatch):
    """Every route dies at transport — the deepinfra-402 / relay-refused
    shape the live arm saw on 2026-11-20."""
    monkeypatch.setattr(
        "fl4write.analyzer._call_model",
        lambda route, prompt, mode="pr": (_ for _ in ()).throw(
            RuntimeError("HTTP Error 402: You need positive balance")),
    )


class TestClassification:
    def test_no_route_answered_is_model_plane_down(self, monkeypatch):
        _plane_dead(monkeypatch)
        with pytest.raises(ModelPlaneDown):
            analyze(make_pr(), {"x.py"}, "+diff", make_config())

    def test_answered_but_unparseable_is_plain_unavailable(self, monkeypatch):
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr": "I cannot comply.")
        with pytest.raises(ModelUnavailable) as ei:
            analyze(make_pr(), {"x.py"}, "+diff", make_config())
        assert not isinstance(ei.value, ModelPlaneDown)

    def test_primary_dead_fallback_answering_succeeds(self, monkeypatch):
        seen = []

        def fake(route, prompt, mode="pr"):
            seen.append(route.model)
            if route.model == "test-model" and seen.count("test-model") == 1:
                raise RuntimeError("HTTP 402")  # first primary attempt only
            return json.dumps({"findings": []})

        monkeypatch.setattr("fl4write.analyzer._call_model", fake)
        c = make_config(fallback_model={
            "endpoint": "http://fb/v1/chat/completions",
            "model": "fb-model", "key_env": "MK"})
        doc = analyze(make_pr(), {"x.py"}, "+diff", c, vote_n=1)
        assert doc.findings == [] and seen == ["test-model", "fb-model"]


class TestParkedReview:
    def _parked_cycle(self, tmp_path, monkeypatch, prs):
        forge = FakeForge()
        forge.prs = prs
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        _plane_dead(monkeypatch)
        fetched = []
        c = make_config(shadow=False)
        r = run_cycle(c, tmp_path / "s.json",
                      get_diff=lambda pr: fetched.append(pr.number) or ({"x.py"}, "d"))
        return r, forge, fetched

    def test_dead_plane_parks_without_burning_anything(self, tmp_path, monkeypatch):
        r, forge, fetched = self._parked_cycle(tmp_path, monkeypatch, [make_pr()])
        assert r.model_parked == 1 and r.model_unavailable == 0
        assert forge.posts == []       # nothing posted, nothing burned
        st = load_state(tmp_path / "s.json")
        assert not st.get("model_failures")   # AC3: no counter without analysis
        assert st["prs"] == {}                # nothing marked reviewed
        assert needs_review(st, 1, "a" * 40)  # parked != terminal: retries
        assert any("PARKED" in a for a in r.alerts)
        # a park degrades the cycle line visibly but is NOT a listing failure
        line = cli.format_cycle_line(r, make_config())
        assert "model_parked=1" in line and "listing_failures=0" in line

    def test_sibling_prs_skip_the_diff_fetch_once_parked(self, tmp_path, monkeypatch):
        r, forge, fetched = self._parked_cycle(
            tmp_path, monkeypatch, [make_pr(number=1), make_pr(number=2)])
        assert r.model_parked == 2
        assert fetched == [1]          # PR #1 classified the plane down;
        assert sum("PARKED" in a for a in r.alerts) == 1  # PR #2 spent nothing

    def test_plane_up_parse_flake_keeps_the_cap_law(self, tmp_path, monkeypatch):
        """A model that ANSWERS but cannot produce a parseable envelope is
        NOT a plane-down: the per-(PR, SHA) counter law still applies."""
        forge = FakeForge()
        forge.prs = [make_pr()]
        monkeypatch.setattr("fl4write.engine.adapter_for", lambda b: forge)
        monkeypatch.setattr(
            "fl4write.analyzer._call_model",
            lambda route, prompt, mode="pr": "I cannot comply.")
        c = make_config(shadow=False)
        r = run_cycle(c, tmp_path / "s.json", get_diff=lambda pr: ({"x.py"}, "d"))
        assert r.model_unavailable == 1 and r.model_parked == 0
        st = load_state(tmp_path / "s.json")
        assert st.get("model_failures", {}).get("1:aaaaaaaaaa") == 1

    def test_retro_review_defers_when_plane_down(self, monkeypatch):
        _plane_dead(monkeypatch)
        forge = FakeForge()
        fetched = []
        report = CycleReport(repo=make_config().repo)
        outcome = _retro_review_pr(
            make_pr(), make_config(), forge,
            lambda pr: fetched.append(pr.number) or ({"x.py"}, "d"),
            None, {"version": 1, "prs": {}}, report)
        assert outcome == "deferred"
        # PR #1's diff fetch is spent before the plane is classified (the
        # classification lives at the analyze failure itself); the MODEL is
        # never called and the review parks with zero counters.
        assert report.model_parked == 1 and fetched == [1]
        assert any("retro reviews PARKED" in a for a in report.alerts)
