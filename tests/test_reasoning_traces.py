"""Reasoning traces: a measurement harness keeps every live exchange's
reasoning beside the report; the product persists nothing on its own; a
recorder can never break a review; a cache hit has no trace."""
from __future__ import annotations

import json
import logging


from fl4write import analyzer, reliability as rel


def _config(**over):
    from fl4write import config as cfg

    base = {
        "repo": "eval/reliability",
        "forges": {"forgejo": {"role": "primary", "api_base": "http://forge.local/api/v1",
                               "token_env": "EVAL_TOK"}},
        "model": {"endpoint": "http://m/v1/chat/completions", "model": "t", "key_env": ""},
        "review": {"security": "s", "observability": "o", "tests": "t", "testing-quality": "t"},
        "severity_vocab": ["Critical", "Major", "Minor", "Nit"],
        "static_checks": False, "gatekeeper": False, "signature_vote_n": 1,
    }
    base.update(over)
    return cfg.RepoConfig.model_validate(base)


def _envelope(content: str, reasoning: str = "I considered the except clause and decided it is minor.") -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": content, "reasoning_content": reasoning},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


def _wire(monkeypatch, tmp_path, review: str = '{"findings": []}'):
    import fl4write.telemetry as telemetry
    monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
    monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")

    def fake_post(route, payload, headers, proxy):
        system = next((m.get("content") for m in payload.get("messages", []) if m.get("role") == "system"), "")
        if "staff engineer" in system:
            return _envelope('{"keep": [], "demote": []}', "Gate reasoning.")
        return _envelope(review)

    monkeypatch.setattr(analyzer, "_post_model_request", fake_post)


class TestRecorderHook:
    def test_recorder_receives_reasoning_and_content(self, monkeypatch, tmp_path):
        _wire(monkeypatch, tmp_path)
        seen: list[dict] = []
        monkeypatch.setattr(analyzer, "_RESPONSE_RECORDER", seen.append)
        cfg = _config()
        out = analyzer._call_model(cfg.model, "REVIEW PROMPT")
        assert out == '{"findings": []}'
        assert len(seen) == 1
        ex = seen[0]
        assert ex["model"] == "t" and ex["mode"] == "pr" and ex["system"] is None
        assert ex["prompt"] == "REVIEW PROMPT"
        assert ex["envelope"]["choices"][0]["message"]["reasoning_content"].startswith("I considered")

    def test_no_recorder_is_the_product_default(self):
        assert analyzer._RESPONSE_RECORDER is None

    def test_a_failing_recorder_never_breaks_the_review(self, monkeypatch, tmp_path, caplog):
        _wire(monkeypatch, tmp_path)

        def boom(exchange):
            raise OSError("disk full")

        monkeypatch.setattr(analyzer, "_RESPONSE_RECORDER", boom)
        with caplog.at_level(logging.WARNING, logger="fl4write.analyzer"):
            out = analyzer._call_model(_config().model, "p")
        assert out == '{"findings": []}'
        assert any("response recorder failed" in r.getMessage() for r in caplog.records)


class TestMeasurementTraces:
    def test_every_live_call_leaves_a_trace_and_cache_hits_leave_none(self, monkeypatch, tmp_path):
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
        findings = ('{"findings": [{"rule_id": "observability", "severity": "Major", "path": "guard_probe.py",'
                    ' "line": 4, "message": "`except Exception: pass` swallows every exception."}]}')
        _wire(monkeypatch, tmp_path, review=findings)
        cfg = _config(gatekeeper=True)
        cache = tmp_path / "cache"
        out = tmp_path / "out"
        rel.run_measurement(cfg, runs=2, determinism_ids=["v3-mp1-silent-except"], cache_dir=cache,
                            out_dir=out, corpus_name="v3")
        rows = [json.loads(ln) for ln in (out / "reasoning-traces.jsonl").read_text().splitlines()]
        # 2 fresh determinism calls + 18 cases, each review followed by a gatekeeper pass
        # (the gate sees findings only when some survived grounding: >= 18 reviews, gates marked)
        reviews = [r for r in rows if not r["gate"]]
        gates = [r for r in rows if r["gate"]]
        assert len(reviews) == 20 and len(gates) >= 1
        assert all(r["reasoning"] and r["content"] for r in rows)
        assert all("staff engineer" in (r["system"] or "") for r in gates)
        assert all(r["system"] is None for r in reviews)
        # second measurement from the cache: only the always-fresh determinism lane is live
        # again — its two reviews and the gate pass that follows each (the gate call is not
        # cached in that lane by design); the 18 recall/clean cases are cache hits, no trace
        rel.run_measurement(cfg, runs=2, determinism_ids=["v3-mp1-silent-except"], cache_dir=cache,
                            out_dir=out, corpus_name="v3")
        rows2 = [json.loads(ln) for ln in (out / "reasoning-traces.jsonl").read_text().splitlines()]
        assert len(rows2) == len(rows) + 4
        assert sum(1 for r in rows2[len(rows):] if r["gate"]) == 2

    def test_recorder_is_uninstalled_after_the_measurement(self, monkeypatch, tmp_path):
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
        _wire(monkeypatch, tmp_path)
        monkeypatch.setattr(analyzer, "_RESPONSE_RECORDER", None)
        rel.run_measurement(_config(), runs=2, determinism_ids=["v3-mp1-silent-except"],
                            cache_dir=None, out_dir=tmp_path / "o", corpus_name="v3")
        assert analyzer._RESPONSE_RECORDER is None

    def test_out_dir_none_records_nothing(self, monkeypatch, tmp_path):
        import fl4write.telemetry as telemetry
        monkeypatch.setenv("FL4WRITE_TELEMETRY", str(tmp_path / "tel.jsonl"))
        monkeypatch.setattr(telemetry, "_STREAM", tmp_path / "tel.jsonl")
        _wire(monkeypatch, tmp_path)
        rel.run_measurement(_config(), runs=2, determinism_ids=["v3-mp1-silent-except"],
                            cache_dir=None, out_dir=None, corpus_name="v3")
        assert analyzer._RESPONSE_RECORDER is None
        assert not list(tmp_path.glob("**/reasoning-traces.jsonl"))
