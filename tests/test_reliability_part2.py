"""Split from test_reliability.py (structure ceiling: <=800 significant lines per file).

Reliability harness tests — offline by default (no keys, no network).
"""
from __future__ import annotations

import re
import pytest
from fl4write import reliability as rel
from fl4write import reliability_corpus as corpus
from fl4write.reliability import (
    run_case,
    verdict_signature,
)
from test_reliability import (
    _offline_config,
    _CANNED,
    _VOTE_DIFF,
    _VOTE_FILES,
    _anchor_canned,
    _conf_canned,
)


class TestSignatureVote:
    """REGRESSION pins — FAIL PRE-FIX (analyze() was single-shot and posted
    whatever sample came first; there was no vote_n). The measured 09-17
    anchor-flip class: same rule+severity, path flipping between impl and
    test files at T=0.0 (4/5 vs 1/5). Best-of-N modal posting must kill it
    deterministically."""

    @staticmethod
    def _scripted(script):
        state = {"i": 0}

        def fake(route, prompt, mode="pr", system=None):
            resp = script[state["i"] % len(script)]
            state["i"] += 1
            if isinstance(resp, Exception):
                raise resp
            return resp

        return fake

    @staticmethod
    def _pr():
        from fl4write.models import PullRequest
        return PullRequest(forge="forgejo", number=1, repo="eval/reliability",
                           head_sha="0" * 40)

    def test_modal_anchor_wins_over_flip_class(self, monkeypatch, tmp_path):
        """The measured 4/5-vs-1/5 flip, replayed: every posted verdict must
        carry the MODAL anchor (4/5 = the test file), across repeated
        voted calls. Single-shot analyze alternates and fails this."""
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
        script = [_anchor_canned("test_impl.py")] * 4 + [_anchor_canned("impl.py")]
        monkeypatch.setattr(an, "_call_model", self._scripted(script))
        config = _offline_config().model_copy(update={"signature_vote_n": 5})
        sigs = []
        for _ in range(5):
            doc = an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)
            sigs.append(verdict_signature(doc.findings))
        assert all(s == sigs[0] for s in sigs), "voted posting must be deterministic"
        assert [s[0][2] for s in sigs] == ["test_impl.py"] * 5  # modal anchor

    def test_tie_breaks_deterministically(self, monkeypatch, tmp_path):
        """2-vs-2 split inside one vote (vote_n=4): the tie must break the
        same way every time (lexicographically smallest signature) — a
        non-deterministic tie-break would move the instability, not kill
        it."""
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        script = [_anchor_canned("impl.py"), _anchor_canned("test_impl.py")]
        monkeypatch.setattr(an, "_call_model", self._scripted(script))
        config = _offline_config().model_copy(update={"signature_vote_n": 4})
        sigs = []
        for _ in range(3):
            doc = an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)
            sigs.append(verdict_signature(doc.findings))
        assert all(s == sigs[0] for s in sigs)
        assert sigs[0][0][2] == "impl.py"  # lexicographic tie-break

    def test_vote_n_1_is_byte_for_byte_single_shot(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        calls = []
        script = [_anchor_canned("impl.py"), _anchor_canned("test_impl.py")]
        scripted = self._scripted(script)

        def fake(route, prompt, mode="pr", system=None):
            calls.append(1)
            return scripted(route, prompt, mode, system)

        monkeypatch.setattr(an, "_call_model", fake)
        config = _offline_config().model_copy(update={"signature_vote_n": 1})
        d1 = an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)
        d2 = an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)
        assert len(calls) == 2  # exactly one sample per analyze
        assert d1.findings[0].path == "impl.py"
        assert d2.findings[0].path == "test_impl.py"  # raw sample passes through

    def test_partial_sample_failure_votes_over_survivors(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        script = [RuntimeError("route down"), RuntimeError("route down"),
                  _anchor_canned("impl.py"), _anchor_canned("impl.py"),
                  _anchor_canned("impl.py")]
        monkeypatch.setattr(an, "_call_model", self._scripted(script))
        config = _offline_config().model_copy(update={"signature_vote_n": 5})
        doc = an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)
        assert verdict_signature(doc.findings) == [("general", "Major", "impl.py", 1)]

    def test_all_samples_failing_fails_closed(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        from fl4write.analyzer import ModelUnavailable
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(an, "_call_model",
                            self._scripted([RuntimeError("route down")]))
        config = _offline_config().model_copy(update={"signature_vote_n": 3})
        with pytest.raises(ModelUnavailable):
            an.analyze(self._pr(), _VOTE_FILES, _VOTE_DIFF, config)

    def test_vote_budget_and_slot_cache(self, monkeypatch, tmp_path):
        """Vote-aware call budget + PER-SLOT cache replay: every vote sample
        is a real call (determinism = runs x samples x vote_n), and a
        cache re-measure replays N INDEPENDENT recorded samples per case —
        slot-blind caching would serve sample 1 N times and fabricate a
        unanimous vote."""
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        calls = []

        def fake(route, prompt, mode="pr", system=None):
            calls.append(1)
            m = re.search(r"\+\+\+ b/(\S+)", prompt)
            return _CANNED.format(path=m.group(1))

        monkeypatch.setattr(an, "_call_model", fake)
        config = _offline_config().model_copy(update={"signature_vote_n": 3})
        cache_dir = tmp_path / "rel-cache"
        det_ids = corpus.DETERMINISM_SAMPLE
        n_cases = sum(len(x) for x in rel._corpus_sets("v2")[:2])  # the default corpus is the frozen v2
        per_case_calls = (2 * len(det_ids) + n_cases) * 3
        r1 = rel.run_measurement(config, runs=2, determinism_ids=det_ids,
                                 cache_dir=cache_dir, out_dir=tmp_path / "out")
        assert len(calls) == per_case_calls
        assert r1["call_budget"]["real_calls"] == per_case_calls
        assert r1["call_budget"]["cache_hits"] == 0
        calls.clear()
        r2 = rel.run_measurement(config, runs=2, determinism_ids=det_ids,
                                 cache_dir=cache_dir, out_dir=tmp_path / "out2")
        assert len(calls) == 2 * len(det_ids) * 3  # determinism stays fresh
        assert r2["call_budget"]["cache_hits"] == n_cases * 3  # per-slot replay
        assert r2["call_budget"]["real_calls"] == 2 * len(det_ids) * 3


class TestConfidenceContract:
    def test_prompt_carries_confidence_contract(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        prompts = []

        def fake(route, prompt, mode="pr", system=None):
            prompts.append(prompt)
            return '{"findings": []}'

        monkeypatch.setattr(an, "_call_model", fake)
        an.analyze(TestSignatureVote._pr(), _VOTE_FILES, _VOTE_DIFF,
                   _offline_config(), vote_n=1)
        assert any("CONFIDENCE CONTRACT" in p for p in prompts)
        assert any("honest probability" in p for p in prompts)

    def test_valid_confidence_preserved(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(an, "_call_model",
                            lambda r, p, mode="pr", system=None:
                            _conf_canned("impl.py", "0.85"))
        doc = an.analyze(TestSignatureVote._pr(), _VOTE_FILES, _VOTE_DIFF,
                         _offline_config(), vote_n=1)
        assert doc.findings[0].confidence == pytest.approx(0.85)

    @pytest.mark.parametrize("bad", ['"high"', "true", "1.5", "-0.2", "null"])
    def test_malformed_confidence_stripped_not_coerced(self, monkeypatch, tmp_path, bad):
        """A malformed confidence claim degrades to ABSENT — never coerced
        (bool True would silently become 1.0; '"high"' would crash or
        invent). The finding itself stays, judged on grounding alone."""
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(an, "_call_model",
                            lambda r, p, mode="pr", system=None:
                            _conf_canned("impl.py", bad))
        doc = an.analyze(TestSignatureVote._pr(), _VOTE_FILES, _VOTE_DIFF,
                         _offline_config(), vote_n=1)
        assert len(doc.findings) == 1  # grounding kept it
        assert doc.findings[0].confidence is None

    def test_run_case_records_confidence(self, monkeypatch, tmp_path):
        import fl4write.analyzer as an
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(an, "_call_model",
                            lambda r, p, mode="pr", system=None:
                            _conf_canned("users_query.py", "0.7"))
        rec = run_case(corpus.case_by_id("sql-string-concat"), _offline_config())
        assert rec["findings"][0]["confidence"] == pytest.approx(0.7)


@pytest.mark.skipif(__import__("os").environ.get("FL4WRITE_EVAL") != "1",
                    reason="live eval (needs a reachable configured route)")
class TestLiveMeasurement:
    def test_full_measurement_live(self, tmp_path):
        """One bounded live measurement against the configured route.
        Route overrides come from FL4WRITE_REL_* env vars so no repo
        config file (runner-visible) is added for the eval lane."""
        import os
        overrides = {}
        for env, key in (("FL4WRITE_REL_ENDPOINT", "endpoint"),
                         ("FL4WRITE_REL_MODEL", "model"),
                         ("FL4WRITE_REL_KEY_ENV", "key_env")):
            if os.environ.get(env):
                overrides[key] = os.environ[env]
        config = rel.build_config(os.environ.get(
            "FL4WRITE_EVAL_CONFIG", "fl4write.fl4write.yaml"), overrides or None)
        report = rel.run_measurement(config, runs=int(os.environ.get(
            "FL4WRITE_REL_RUNS", "5")), cache_dir=tmp_path / "cache",
            out_dir=tmp_path / "out")
        det = report["determinism"]
        assert det["errors"] == 0, f"route errors during measurement: {det}"
        assert det["total_runs"] >= 5 * len(corpus.DETERMINISM_SAMPLE)
        print(rel.format_summary(report))
