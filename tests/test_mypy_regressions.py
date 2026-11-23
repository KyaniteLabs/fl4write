"""Regressions for real defects surfaced by making mypy clean (2026-11-23).

Each test pins behavior that the type fixes changed or made explicit.
"""
from __future__ import annotations

import json

import pytest

from fl4write import config as cfg
from fl4write import executor, telemetry
from fl4write import exhaustive_transaction as tx
from fl4write.exhaustive_core import Deferred
from fl4write.forges import ForgejoAdapter


def _binding(api_base: str) -> cfg.ForgeBinding:
    return cfg.ForgeBinding(role="primary", api_base=api_base, token_env="FT")


# --- exhaustive.py:439 — replay_publication received ledger_issue=None -------

def test_replay_publication_without_ledger_issue_defers_and_retains_write(tmp_path):
    """A live staged publication must never be replayed without its target
    issue. It used to reach the identity check with issue=None and defer
    with a misleading 'identity changed' reason; now it defers explicitly
    before any forge or state access, keeping the staged write."""
    state_path = tmp_path / "state.json"
    state_path.write_text("{}")
    pending = tmp_path / "publication-pending.json"
    pending.write_text(json.dumps({"version": 1, "issue": 7, "candidate_sha256": "abc"}))
    (tmp_path / "publication-candidate.json").write_text("{}")

    class _NoForge:
        def __getattr__(self, name):
            raise AssertionError(f"forge touched without a ledger issue: {name}")

    with pytest.raises(Deferred, match="no ledger issue is selected"):
        tx.replay_publication(tmp_path, state_path, _NoForge(), _NoForge(), None)
    assert pending.exists(), "staged write must be retained for the retry"
    assert state_path.read_text() == "{}"


def test_replay_publication_without_ledger_issue_still_archives_orphan(tmp_path):
    """The NEW-3 orphan path (candidate gone) is independent of the issue."""
    state_path = tmp_path / "state.json"
    state_path.write_text("{}")
    pending = tmp_path / "publication-pending.json"
    pending.write_text('{"version": 1, "candidate_sha256": "abc"}')
    assert tx.replay_publication(tmp_path, state_path, object(), object(), None) is False
    assert not pending.exists()
    assert len(list(tmp_path.glob("publication-orphaned-*.json"))) == 1


# --- forges.py tree walk — exit markers were keyed on a forge-supplied sha ----

def test_forgejo_tree_walk_does_not_confuse_subtree_sha_with_exit_marker():
    """The descent stack told EXIT markers from frames by item[0] == '\\x00exit'.
    A subtree whose sha was that literal string was silently skipped (files
    hidden, listing reported complete). Frames are now told apart by arity."""
    g = ForgejoAdapter(_binding("https://g.example/api/v1"))
    trees = {
        "main": {"tree": [{"path": "evil", "type": "tree", "sha": "\x00exit"}]},
        "\x00exit": {"tree": [{"path": "hidden.py", "type": "blob", "sha": "b1", "size": 3}]},
    }

    def fake_call(method, path, payload=None, _retry=True):
        if path.endswith("/repos/o/r") and method == "GET":
            return {"default_branch": "main"}
        for sha, body in trees.items():
            if path.endswith(f"/git/trees/{sha}"):
                return body
        raise AssertionError(f"unexpected call {method} {path}")

    g._call = fake_call
    out = g.list_tree_files("o/r")
    assert out is not None
    files, truncated = out
    assert files == [("evil/hidden.py", 3)]
    assert truncated is False


# --- executor forge routing helper -----------------------------------------

def test_forgejo_binding_routes_none_and_github_to_github():
    gh = _binding("https://api.github.com")
    fj = _binding("https://g.example/api/v1")
    assert executor._forgejo_binding(None) is None
    assert executor._forgejo_binding(gh) is None
    assert executor._forgejo_binding(fj) is fj
    assert executor._remote_url(None, "o/r") == "https://github.com/o/r.git"
    assert executor._remote_url(fj, "o/r") == "https://g.example/o/r.git"


def test_forge_token_reads_binding_env(monkeypatch):
    monkeypatch.setenv("CODESITTER_GITHUB_TOKEN", "gh-tok")
    monkeypatch.setenv("FT", "fj-tok")
    assert executor._forge_token(None) == "gh-tok"
    assert executor._forge_token(_binding("https://g.example/api/v1")) == "fj-tok"


# --- telemetry token sanitizing (record_route admits provider values) --------

@pytest.mark.parametrize("raw, want", [
    (None, 0), ("12", 12), (7.9, 7), ([], 0), ({"n": 1}, 0), (object(), 0),
    (True, 0), (-3, 0), (float("inf"), 0), ("junk", 0),
])
def test_safe_int_sanitizes_any_provider_value(raw, want):
    assert telemetry._safe_int(raw) == want


# --- check_untyped_defs pass (2026-11-23) -----------------------------------

def test_transport_collector_intercept_accepts_url_keyword(monkeypatch):
    """reliability.py:859 — the urlopen interceptor's first parameter was
    named ``req``, so ``urlopen(url=...)`` raised TypeError under collection.
    It now mirrors urlopen's own ``url`` name and forwards it."""
    import urllib.request

    from fl4write import reliability

    seen = {}

    class _Resp:
        status = 200
        headers = {"Date": "Mon, 23 Nov 2026 00:00:00 GMT", "X-Other": "x"}

    def fake_urlopen(url, *args, **kwargs):
        seen["url"] = url
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    collector = reliability.TransportCollector()
    with collector:
        assert urllib.request.urlopen(url="http://model.invalid/v1") is not None
    assert urllib.request.urlopen is fake_urlopen
    assert seen["url"] == "http://model.invalid/v1"
    [record] = collector.records
    assert record["endpoint"] == "http://model.invalid/v1"
    assert record["success"] is True and record["http_status"] == 200
    assert record["response_headers"] == {"Date": "Mon, 23 Nov 2026 00:00:00 GMT"}


def test_validate_runtime_without_image_fails_closed_before_docker(monkeypatch):
    """exhaustive.py:52 — _request_identity passes ``args.test_image``, which
    is None when no image was selected. validate_runtime must reject it as
    SandboxUnavailable (surfacing as Deferred) without ever invoking docker."""
    from fl4write import exhaustive_sandbox

    def no_docker(*a, **k):
        raise AssertionError("docker invoked without a selected image")

    monkeypatch.setattr(exhaustive_sandbox, "_docker", no_docker)
    with pytest.raises(exhaustive_sandbox.SandboxUnavailable, match="immutable local image"):
        exhaustive_sandbox.validate_runtime(None)
    with pytest.raises(exhaustive_sandbox.SandboxUnavailable, match="immutable local image"):
        exhaustive_sandbox.validate_runtime(None, require_model_proxy=True)


def test_suite_runner_docker_binds_typed_keywords():
    """exhaustive.py:296 — the docker runner partial is built from explicit
    keywords (no heterogeneous options dict); live tests without an active
    round transport still defer."""
    from types import SimpleNamespace

    from fl4write import exhaustive

    runner = exhaustive._suite_runner(SimpleNamespace(isolation="docker", test_image="sha256:" + "0" * 64))
    assert runner.keywords == {"isolation": "docker", "image": "sha256:" + "0" * 64, "model_proxy": None}
    proxy = object()
    live = exhaustive._suite_runner(SimpleNamespace(isolation="docker", test_image=None,
                                                    live_model_tests=True, _model_proxy=proxy))
    assert live.keywords["model_proxy"] is proxy
    with pytest.raises(Deferred, match="active round transport"):
        exhaustive._suite_runner(SimpleNamespace(isolation="docker", live_model_tests=True))


def test_publication_adapter_is_typed_subclass_and_unbinds(monkeypatch):
    """exhaustive_transaction.py:36-49 — the App-token binding no longer
    assigns over adapter methods; it is a GitHubAdapter subclass whose
    override is active only while bound."""
    from fl4write import appauth
    from fl4write.config import RepoConfig
    from fl4write.forges import GitHubAdapter

    config = RepoConfig.model_validate({
        "repo": "acme/widget", "forges": {"origin": {"role": "primary",
            "api_base": "https://api.github.com", "token_env": "TEST_PUBLICATION_TOKEN"}},
        "model": {"endpoint": "https://model.invalid", "model": "test"},
    })
    monkeypatch.setenv("TEST_PUBLICATION_TOKEN", "env-token")
    monkeypatch.setattr(appauth, "get_repository_token", lambda *a: "app-token")
    monkeypatch.setattr(appauth, "verified_app_login", lambda: config.bot_login)
    with tx._publication_adapter(None, config) as adapter:
        assert isinstance(adapter, GitHubAdapter)
        assert adapter.bot_login == config.bot_login
        headers = adapter._headers()
        assert headers["Authorization"] == "Bearer app-token"
        assert "Accept" in headers and "User-Agent" in headers
        assert adapter._call("GET", "/user") == {"login": config.bot_login}
    assert adapter._headers()["Authorization"] == "token env-token"
    sent = []
    monkeypatch.setattr(GitHubAdapter, "_call",
                        lambda self, method, path, payload=None, _retry=True: sent.append((method, path)) or {})
    adapter._call("GET", "/user")
    assert sent == [("GET", "/user")], "unbound adapter must not short-circuit /user"


def test_round_budget_ceilings_compare_as_ints(tmp_path):
    """exhaustive_budget.py:39-40 — ceilings are typed int attributes; the
    whole-round budget still refuses the call that would exceed them."""
    from fl4write.exhaustive_budget import RoundBudget
    from fl4write.model_proxy import ProxyError

    budget = RoundBudget(tmp_path / "budget.json", "a" * 64, 2, 10)
    budget.reserve(4)
    budget.reserve(6)
    with pytest.raises(ProxyError, match="exhausted"):
        budget.reserve(0)
    assert budget.usage == {"calls": 2, "reserved_output_tokens": 10}
    with pytest.raises(ProxyError, match="exhausted"):
        RoundBudget(tmp_path / "b2.json", "a" * 64, 5, 3).reserve(4)
