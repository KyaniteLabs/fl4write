"""Tests for System-1 (/v1/systemone, d1-2b) screening and reasoning_effort routing."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from fl4write import analyzer, exhaustive
from fl4write.config import ModelRoute, RepoConfig, load_config
from fl4write.model_proxy import ModelProxy, ProxyError, request
from fl4write.models import PullRequest
from fl4write.systemone import build_payload, decode_flag_response, validate_payload


def _raw_config() -> dict:
    return {
        "repo": "acme/widget",
        "forges": {
            "origin": {
                "role": "primary",
                "api_base": "https://api.github.com",
                "token_env": "TEST_FORGE_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:46378/v1/chat/completions", "model": "Inkling-2-Mini"},
    }


def _d1_route(threshold: float = 0.15) -> ModelRoute:
    return ModelRoute(
        endpoint="http://127.0.0.1:46406/v1/systemone",
        model="d1-2b",
        protocol="systemone",
        screen_threshold=threshold,
        temperature=0.0,
        max_tokens=1,
    )


class TestSystemOneConfig:
    def test_systemone_allowed_on_screen_model_only(self):
        cfg = RepoConfig.model_validate({**_raw_config(), "screen_model": _d1_route().model_dump()})
        assert cfg.screen_model is not None
        assert cfg.screen_model.protocol == "systemone"
        assert cfg.screen_model.screen_threshold == pytest.approx(0.15)

        bad_primary = {**_raw_config(), "model": _d1_route().model_dump()}
        with pytest.raises(ValidationError, match="screen_model"):
            RepoConfig.model_validate(bad_primary)

        bad_fallback = {**_raw_config(), "fallback_model": _d1_route().model_dump()}
        with pytest.raises(ValidationError, match="screen_model"):
            RepoConfig.model_validate(bad_fallback)

    @pytest.mark.parametrize("bad_threshold", [-0.1, 1.1, float("nan"), float("inf"), True, False])
    def test_screen_threshold_rejects_invalid_values(self, bad_threshold):
        with pytest.raises(ValidationError):
            ModelRoute(
                endpoint="http://127.0.0.1:46406/v1/systemone",
                model="d1-2b",
                protocol="systemone",
                screen_threshold=bad_threshold,
            )

    def test_tracked_fl4write_config_wires_inkling_and_d1(self, monkeypatch):
        monkeypatch.setenv("FL4WRITE_MODEL_ENDPOINT", "http://127.0.0.1:46378/v1/chat/completions")
        monkeypatch.setenv("FL4WRITE_FORGEJO_API_BASE", "https://git.kyanitelabs.tech/api/v1")
        cfg = load_config(Path(__file__).resolve().parents[1] / "fl4write.fl4write.yaml")
        assert cfg.model.model == "Inkling-2-Mini"
        assert cfg.model.temperature == pytest.approx(0.7)
        assert cfg.model.reasoning_effort == "low"
        assert cfg.model.malformed_retries == 1
        assert cfg.model.protocol == "chat"
        assert cfg.screen_model is not None
        assert cfg.screen_model.model == "d1-2b"
        assert cfg.screen_model.protocol == "systemone"
        assert cfg.screen_model.screen_modes == ["pr"]
        assert cfg.screen_model.screen_window_chars == 1400
        assert cfg.screen_model.endpoint == "http://127.0.0.1:46406/v1/systemone"


class TestSystemOneProtocol:
    def test_build_and_validate_payload(self):
        payload = build_payload("def add(a, b): return a + b", "Does this have a defect?")
        assert validate_payload(payload) is True
        assert payload["questions"]["flag"]["type"] == "noul"

    @pytest.mark.parametrize(
        "mutated",
        [
            "not-a-dict",
            {"state": "x"},
            {"state": "x", "questions": {"flag": {"type": "noul", "instructions": "q"}}, "extra": 1},
            {"state": 123, "questions": {"flag": {"type": "noul", "instructions": "q"}}},
            {"state": "x", "questions": {"other": {"type": "noul", "instructions": "q"}}},
            {"state": "x", "questions": {"flag": {"type": "text", "instructions": "q"}}},
            {"state": "x", "questions": {"flag": {"type": "noul", "instructions": 7}}},
        ],
    )
    def test_validate_payload_rejects_forged_shapes(self, mutated):
        assert validate_payload(mutated) is False

    @pytest.mark.parametrize(
        "score,threshold,expected",
        [
            (0.894, 0.15, True),
            (0.15, 0.15, True),
            (0.1499, 0.15, False),
            (0.019, 0.15, False),
        ],
    )
    def test_decode_flag_response_thresholds(self, score, threshold, expected):
        raw = {
            "model": "d1-2b",
            "answers": {"flag": {"type": "noul", "noul": score}},
            "usage": {"input_tokens": 58, "output_tokens": 0},
        }
        body, usage = decode_flag_response(raw, threshold)
        assert json.loads(body) == {"flag": expected}
        assert usage == {"prompt_tokens": 58, "completion_tokens": 0}

    def test_decode_truncated_fails_open_to_flag_true(self):
        raw = {
            "model": "d1-2b",
            "answers": {"flag": {"type": "noul", "noul": None, "truncated": True}},
            "usage": {"input_tokens": 16384, "output_tokens": 0},
        }
        body, _ = decode_flag_response(raw, 0.15)
        assert json.loads(body) == {"flag": True}

    @pytest.mark.parametrize(
        "bad",
        [
            {},
            {"answers": {}},
            {"answers": {"flag": {"type": "noul", "noul": None}}},
            {"answers": {"flag": {"type": "noul", "noul": True}}},
            {"answers": {"flag": {"type": "noul", "noul": float("nan")}}},
            {"answers": {"flag": {"type": "noul", "noul": 1.5}}},
            {"answers": {"flag": {"type": "noul", "noul": -0.1}}},
        ],
    )
    def test_decode_malformed_raises(self, bad):
        with pytest.raises(ValueError):
            decode_flag_response(bad, 0.15)


class TestSystemOneEndToEnd:
    def test_model_proxy_serves_systemone_screen_and_chat_primary(self, monkeypatch):
        primary = ModelRoute(
            endpoint="http://127.0.0.1:46378/v1/chat/completions",
            model="Inkling-2-Mini",
            temperature=1.0,
            max_tokens=4000,
            reasoning_effort="low",
        )
        screen = _d1_route(0.20)
        seen: list[tuple[str, dict]] = []

        def forward(payload, endpoint, key):
            seen.append((endpoint, payload))
            if endpoint == screen.endpoint:
                score = 0.02 if "clean" in payload["state"] else 0.88
                return {
                    "model": "d1-2b",
                    "answers": {"flag": {"type": "noul", "noul": score}},
                    "usage": {"input_tokens": 40, "output_tokens": 0},
                }
            return {
                "choices": [{"message": {"content": '{"findings": []}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 5},
            }

        with ModelProxy(primary, max_calls=4, max_output_tokens=16000, screen_route=screen) as proxy:
            monkeypatch.setattr(proxy, "_forward", forward)
            monkeypatch.setenv("FL4WRITE_MODEL_PROXY_SOCKET", str(proxy.socket_path))

            assert json.loads(analyzer._call_model(screen, "clean code", "file", "check")) == {"flag": False}
            assert json.loads(analyzer._call_model(screen, "buggy code", "file", "check")) == {"flag": True}
            assert json.loads(analyzer._call_model(primary, "audit code", "file", "audit")) == {"findings": []}

            # Forged systemone payload is refused before reserving budget
            with pytest.raises(ProxyError):
                request(str(proxy.socket_path), screen.endpoint, {"state": "x", "extra": 1})
            # Forged reasoning_effort drift is refused before reserving budget
            chat_payload = analyzer._model_payload(primary, "audit", "file", "audit")
            with pytest.raises(ProxyError):
                request(str(proxy.socket_path), primary.endpoint, {**chat_payload, "reasoning_effort": "max"})

            assert proxy.snapshot()["calls"] == 3
            assert seen[2][1]["reasoning_effort"] == "low"

    def test_analyzer_screen_skips_clean_and_deep_reviews_flagged(self, monkeypatch):
        cfg = RepoConfig.model_validate({**_raw_config(), "screen_model": _d1_route(0.20).model_dump()})
        pr = PullRequest(forge="github", number=1, repo="acme/widget", head_sha="a" * 40)
        called: list[str] = []

        def fake_forward(payload, endpoint, key):
            called.append(endpoint)
            if endpoint == cfg.screen_model.endpoint:
                score = 0.02 if "return a + b" in payload["state"] else 0.91
                return {"answers": {"flag": {"type": "noul", "noul": score}}, "usage": {"input_tokens": 20, "output_tokens": 0}}
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "findings": [
                                        {
                                            "rule_id": "general",
                                            "severity": "Major",
                                            "path": "a.py",
                                            "line": 2,
                                            "category": "security",
                                            "message": "eval executes arbitrary input",
                                            "proposal": "use ast.literal_eval",
                                        }
                                    ]
                                }
                            )
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 20},
            }

        with ModelProxy(cfg.model, max_calls=4, max_output_tokens=16000, screen_route=cfg.screen_model) as proxy:
            monkeypatch.setattr(proxy, "_forward", fake_forward)
            monkeypatch.setenv("FL4WRITE_MODEL_PROXY_SOCKET", str(proxy.socket_path))

            clean_doc = analyzer.analyze(pr, {"a.py"}, "def add(a, b):\n    return a + b\n", cfg, mode="file", vote_n=1)
            assert clean_doc.findings == []
            assert clean_doc.digest["_screen_skipped"] == 1
            assert called == [cfg.screen_model.endpoint]

            buggy_doc = analyzer.analyze(pr, {"a.py"}, "def f(x):\n    return eval(x)\n", cfg, mode="file", vote_n=1)
            assert len(buggy_doc.findings) == 1
            assert called == [cfg.screen_model.endpoint, cfg.screen_model.endpoint, cfg.model.endpoint]

    def test_validated_accepts_absolute_line_alias(self):
        findings = exhaustive._validated(
            {
                "findings": [
                    {
                        "path": "db.py",
                        "absolute_line": 2,
                        "evidence": "return eval(x)",
                        "severity": "Critical",
                        "message": "arbitrary code execution",
                    }
                ]
            },
            "db.py",
            1,
            2,
            "def f(x):\n    return eval(x)\n",
        )
        assert len(findings) == 1
        assert findings[0]["line"] == 2
        assert "absolute_line" not in findings[0]
