from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

import pytest
from pydantic import ValidationError

from fl4write import tiers
from fl4write.config import (ExhaustiveConfig, FidelityConfig, RepoConfig,
                             assert_credential_endpoints_trusted, check_model_keys, load_config)
from fl4write.exhaustive_cli import _parser, resolve_exhaustive_policy
from fl4write.exhaustive_core import Deferred


def config(**extra):
    return RepoConfig.model_validate({
        "repo": "KyaniteLabs/example",
        "forges": {"local": {"role": "primary", "api_base": "http://127.0.0.1:9/api", "token_env": "FORGE_KEY"}},
        "model": {"endpoint": "http://127.0.0.1:9/v1", "model": "m"}, **extra,
    })


def route(**extra):
    return {"endpoint": "http://127.0.0.1:9/v1", "model": "m", **extra}


def test_fidelity_defaults_and_strictness():
    assert FidelityConfig().model_dump() == {"enabled": False, "file_followups": False,
                                           "max_request_chars": 20000, "route": None}
    for value in ({"enabled": "true"}, {"file_followups": 1}, {"max_request_chars": True},
                  {"max_request_chars": "1000"}, {"unknown": 1},
                  {"route": route(protocol="systemone")}):
        with pytest.raises(ValidationError):
            FidelityConfig.model_validate(value)


@pytest.mark.parametrize("key", ["GH_TOKEN", "CODESITTER_GITHUB_TOKEN", "FORGE_KEY"])
@pytest.mark.parametrize("as_model", [False, True])
def test_fidelity_rejects_namespace_collision(key, as_model):
    fidelity = {"route": route(key_env=key)}
    with pytest.raises(ValidationError):
        config(fidelity=FidelityConfig(**fidelity) if as_model else fidelity)


def test_fidelity_credential_trust_and_warning(monkeypatch, caplog):
    monkeypatch.delenv("FL4WRITE_TRUSTED_MODEL_ENDPOINTS", raising=False)
    monkeypatch.delenv("FIDELITY_KEY", raising=False)
    monkeypatch.setenv("FL4WRITE_FORGEJO_API_BASE", "http://127.0.0.1:9/api")
    c = config(fidelity={"route": route(endpoint="https://untrusted.example/v1", key_env="FIDELITY_KEY")})
    with pytest.raises(ValueError, match="fidelity.route"):
        assert_credential_endpoints_trusted(c, source="test")
    monkeypatch.setenv("FL4WRITE_TRUSTED_MODEL_ENDPOINTS", "https://untrusted.example")
    assert_credential_endpoints_trusted(c, source="test")
    assert_credential_endpoints_trusted(config(fidelity={"route": route(key_env="FIDELITY_KEY")}), source="test")
    check_model_keys(c)
    assert "fidelity.route.key_env FIDELITY_KEY" in caplog.text


@pytest.mark.parametrize("command", ["", "  ", "pytest", "pytest {junit} {junit}", "pytest '"])
def test_exhaustive_invalid_commands(command):
    with pytest.raises(ValidationError):
        ExhaustiveConfig(test_command=command)


def test_exhaustive_image_and_resolution():
    digest = "sha256:" + "a" * 64
    for image in ("latest", "sha256:" + "A" * 64, "sha256:123"):
        with pytest.raises(ValidationError):
            ExhaustiveConfig(test_image=image)
    c = config(exhaustive={"test_command": "pytest --junitxml {junit}", "test_image": digest, "audit_issue": 4})
    args = _parser().parse_args(["--repo", ".", "--state-dir", "."])
    resolve_exhaustive_policy(args, c, repo_supplied=False)
    assert args.test_command == ["pytest", "--junitxml", "{junit}"]
    assert (args.test_image, args.round_cap, args.max_model_calls, args.max_output_tokens, args.ledger_issue) == (digest, 12, 64, 100000, 4)
    with pytest.raises(Deferred, match="Docker isolation"):
        resolve_exhaustive_policy(argparse.Namespace(isolation="process"), c, repo_supplied=True)
    with pytest.raises(Deferred, match="cannot select host Docker"):
        resolve_exhaustive_policy(argparse.Namespace(isolation="docker"), c, repo_supplied=True)
    with pytest.raises(Deferred, match="--test-command is required"):
        resolve_exhaustive_policy(argparse.Namespace(), config(), repo_supplied=False)
    explicit = argparse.Namespace(test_command=["pytest", "{junit}"], test_image=digest, isolation="process")
    resolve_exhaustive_policy(explicit, c, repo_supplied=True)
    assert explicit.test_image == digest


def test_project_config_and_collection(monkeypatch):
    monkeypatch.setenv("FL4WRITE_MODEL_ENDPOINT", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("FL4WRITE_FORGEJO_API_BASE", "http://127.0.0.1:9/api")
    c = load_config("fl4write.fl4write.yaml")
    import shlex
    argv = shlex.split(c.exhaustive.test_command)
    expression = argv[argv.index("-k") + 1]
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-k", expression,
         "tests/test_planted_diffs.py", "tests/test_reliability_part2.py", "tests/test_history_corpus.py"],
        text=True, capture_output=True, env=os.environ.copy(), check=False)
    assert result.returncode == 0, result.stderr
    for name in ("TestModelLayerLive", "TestLiveMeasurement", "TestExternalCorporaWhenBuilt"):
        assert name not in result.stdout


@pytest.mark.parametrize(("concs", "env", "opts", "expected"), [
    ([1, 8], None, [], 4), ([1, 8], "8", [], 8), ([1, 1], "8", [], 1),
    ([8], "bad", [], 4), ([8], "8", ["--max-pool", "3"], 3),
    ([8], "1", ["--pool", "6"], 6), ([8], None, ["--pool", "99"], 8),
])
def test_plan_pool(tmp_path, monkeypatch, capsys, concs, env, opts, expected):
    monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tiers, "_probe_pushed", lambda *a, **k: {})
    monkeypatch.delenv("FL4WRITE_TELEMETRY", raising=False)
    if env is None:
        monkeypatch.delenv("FL4WRITE_MAX_POOL", raising=False)
    else:
        monkeypatch.setenv("FL4WRITE_MAX_POOL", env)
    paths = []
    for i, concurrency in enumerate(concs):
        p = tmp_path / f"r{i}.yaml"
        p.write_text(f"repo: KyaniteLabs/r{i}\nforges:\n  local: {{role: primary, api_base: https://git.kyanitelabs.tech/api/v1, token_env: T}}\nmodel: {{endpoint: 'http://127.0.0.1:9/v1', model: m}}\nconcurrency: {concurrency}\n")
        paths.append(str(p))
    monkeypatch.setattr(sys, "argv", ["tiers", "--plan", *opts, *paths])
    assert tiers.main() == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["due"] == paths
    assert plan["pool"] == expected
    assert plan["est_cycle_s"] == len(paths) * 900 / expected
