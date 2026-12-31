import textwrap

import pytest
from pydantic import ValidationError

from fl4write.analyzer import _model_payload
from fl4write.config import ModelRoute
from fl4write.model_proxy import ModelProxy, ProxyError, request


@pytest.mark.parametrize("thinking", [None, "enabled", "disabled"])
def test_selected_thinking_is_transported_and_cannot_be_overridden(thinking):
    options = {} if thinking is None else {"thinking": thinking}
    route = ModelRoute(endpoint="https://provider.invalid/v1/chat/completions", model="test", **options)
    payload = _model_payload(route, "test")
    if thinking is None:
        assert "thinking" not in payload
    else:
        assert payload["thinking"] == {"type": thinking}
    observed = []
    with ModelProxy(route, max_calls=2, max_output_tokens=8000) as proxy:
        proxy._forward = lambda value, endpoint, key: observed.append(value) or {"ok": True}
        assert request(str(proxy.socket_path), route.endpoint, payload) == {"ok": True}
        changed = {**payload, "thinking": {"type": "enabled" if thinking != "enabled" else "disabled"}}
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), route.endpoint, changed)
        assert observed == [payload]
        assert proxy.snapshot()["calls"] == 1


@pytest.mark.parametrize("value", [False, "automatic", {"type": "disabled"}])
def test_thinking_rejects_invalid_config(value):
    with pytest.raises(ValidationError):
        ModelRoute(endpoint="https://provider.invalid/v1", model="test", thinking=value)


# ---------------------------------------------------------------- GH #53
# vLLM / llama.cpp / SGLang take thinking controls through the chat template,
# not through `thinking` / `reasoning_effort`.

_CTK = {"enable_thinking": False}


def _route(**extra):
    return ModelRoute(endpoint="https://provider.invalid/v1/chat/completions", model="test", **extra)


def test_chat_template_kwargs_and_reasoning_budget_ride_in_the_payload():
    route = _route(chat_template_kwargs=_CTK, reasoning_budget=0)
    payload = _model_payload(route, "test")
    assert payload["chat_template_kwargs"] == {"enable_thinking": False}
    assert payload["reasoning_budget"] == 0 and type(payload["reasoning_budget"]) is int
    # the payload carries a copy: a caller mutating it cannot rewrite the route
    payload["chat_template_kwargs"]["enable_thinking"] = True
    assert _model_payload(route, "test")["chat_template_kwargs"] == {"enable_thinking": False}


def test_default_route_payload_is_unchanged():
    # both keys stay ABSENT when unset: a byte-identical request for every
    # existing config
    payload = _model_payload(_route(), "test")
    assert "chat_template_kwargs" not in payload and "reasoning_budget" not in payload
    assert set(payload) == {"model", "messages", "temperature", "max_tokens"}


def test_chat_template_kwargs_values_are_json_scalars_only():
    for bad in ({"enable_thinking": {"nested": True}}, {"k": [1, 2]}, {"k": object()}):
        with pytest.raises(ValidationError):
            _route(chat_template_kwargs=bad)
    # NaN / Infinity would serialize as invalid JSON (same defect class as the
    # temperature bound)
    for bad in ({"k": float("nan")}, {"k": float("inf")}, {"k": float("-inf")}):
        with pytest.raises(ValidationError):
            _route(chat_template_kwargs=bad)


@pytest.mark.parametrize("budget", [-2, 1_048_577, True, "many", 1.5])
def test_reasoning_budget_is_a_bounded_integer(budget):
    with pytest.raises(ValidationError):
        _route(reasoning_budget=budget)


@pytest.mark.parametrize("budget", [-1, 0, 1_048_576])
def test_reasoning_budget_accepts_unlimited_off_and_the_ceiling(budget):
    assert _route(reasoning_budget=budget).reasoning_budget == budget


def test_chat_template_kwargs_ride_a_yaml_config(tmp_path):
    from fl4write.config import load_config

    path = tmp_path / ".fl4write.yaml"
    path.write_text(textwrap.dedent("""
        repo: KyaniteLabs/example
        forges:
          github:
            role: primary
            api_base: https://api.github.com
            token_env: GHT
        model:
          endpoint: https://provider.invalid/v1/chat/completions
          model: qwen4-35b-a3b
          key_env: MK
          chat_template_kwargs:
            enable_thinking: false
          reasoning_budget: 0
    """).lstrip())
    cfg = load_config(path)
    assert cfg.model.chat_template_kwargs == {"enable_thinking": False}
    assert cfg.model.reasoning_budget == 0
    assert _model_payload(cfg.model, "p")["chat_template_kwargs"] == {"enable_thinking": False}


def test_chat_template_kwargs_are_pinned_to_the_route_by_the_proxy():
    route = _route(chat_template_kwargs=_CTK, reasoning_budget=0)
    payload = _model_payload(route, "test")
    observed = []
    with ModelProxy(route, max_calls=3, max_output_tokens=12000) as proxy:
        proxy._forward = lambda value, endpoint, key: observed.append(value) or {"ok": True}
        assert request(str(proxy.socket_path), route.endpoint, payload) == {"ok": True}
        # flipping the switch back on, dropping the budget, or changing it: all
        # refused, all uncharged
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), route.endpoint,
                    {**payload, "chat_template_kwargs": {"enable_thinking": True}})
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), route.endpoint,
                    {k: v for k, v in payload.items() if k != "reasoning_budget"})
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), route.endpoint, {**payload, "reasoning_budget": 512})
        assert observed == [payload]
        assert proxy.snapshot()["calls"] == 1
    bare = _route()
    bare_payload = _model_payload(bare, "test")
    with ModelProxy(bare, max_calls=1, max_output_tokens=8000) as proxy:
        proxy._forward = lambda value, endpoint, key: {"ok": True}
        # a caller cannot smuggle either key into a route that never configured it
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), bare.endpoint, {**bare_payload, "chat_template_kwargs": _CTK})
        with pytest.raises(ProxyError):
            request(str(proxy.socket_path), bare.endpoint, {**bare_payload, "reasoning_budget": 0})
        assert proxy.snapshot()["calls"] == 0
