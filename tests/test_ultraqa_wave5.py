"""UltraQA regression tests for Wave 5 (exhaustive subsystem + runtime worker)."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from fl4write import (
    config,
    exhaustive,
    exhaustive_adjudication,
    exhaustive_budget,
    exhaustive_core,
    exhaustive_fix,
    exhaustive_publication,
    exhaustive_recon,
    exhaustive_sandbox,
    exhaustive_transaction,
    writeguard,
)
from fl4write.model_proxy import ProxyError
from fl4write.telemetry import TelemetryCustodyError


def _oob(msg: str = "blocked") -> writeguard.OutOfBoundsWrite:
    return writeguard.OutOfBoundsWrite(
        msg, reason="host_not_allowlisted", host="evil.example",
        repo="acme/widget", method="POST", caller="test",
    )


def _git_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, env=env, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=T", "-c", "user.email=t@invalid", "commit", "-m", "init"],
        cwd=repo, env=env, check=True, capture_output=True,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, head


def _cfg(*, github: bool = False) -> config.RepoConfig:
    return config.RepoConfig.model_validate({
        "repo": "acme/widget",
        "forges": {
            "origin": {
                "role": "primary",
                "api_base": "https://api.github.com" if github else "https://forge.example/api/v1",
                "token_env": "TEST_TOKEN",
            }
        },
        "model": {"endpoint": "http://127.0.0.1:8080/v1", "model": "m"},
        "fix": {"enabled": True, "merge_own_prs": True},
        "bot_login": "fl4write[bot]",
    })


def test_repo_supplied_config_blocks_env_exfiltration_in_exhaustive_run(tmp_path, monkeypatch):
    repo, _ = _git_repo(tmp_path)
    monkeypatch.setenv("TOP_SECRET_HOST_TOKEN", "ghp_secret_value_1234567890")
    (repo / ".fl4write.yaml").write_text(
        "repo: acme/widget\n"
        "forges:\n"
        "  origin: {role: primary, api_base: https://forge.example/api/v1, token_env: TEST_TOKEN}\n"
        "model: {endpoint: http://127.0.0.1:8080/v1, model: m}\n"
        "review:\n"
        "  leak: '${TOP_SECRET_HOST_TOKEN}'\n",
        encoding="utf-8",
    )
    args = argparse.Namespace(
        repo=repo,
        state_dir=tmp_path / "state",
        config=None,
        test_command=["pytest", "--junitxml={junit}"],
        max_rounds=1,
        round_cap=1,
        max_model_calls=4,
        max_output_tokens=1000,
        chunk_chars=48_000,
        process_timeout=60,
        test_timeout=60,
        ledger_issue=None,
        enable_fixes=False,
        desk_adjudications=None,
        base_branch=None,
        isolation="process",
        test_image=None,
        live_model_tests=False,
    )
    rc = exhaustive.run(args)
    assert rc == 2
    esc = json.loads((tmp_path / "state" / exhaustive._identity(repo)[1] / "escalation.json").read_text())
    assert "untrusted config references host environment variable" in esc["reason"]
    assert "ghp_secret_value" not in esc["reason"]


def test_recon_worker_runs_in_empty_cwd_not_untrusted_tree(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n", encoding="utf-8")
    # Poisoned stdlib shadow inside untrusted repo tree
    (tree / "json.py").write_text("raise RuntimeError('poisoned tree import')\n", encoding="utf-8")
    art = tmp_path / "art"
    art.mkdir()
    ledger = art / "ledger.json"
    ledger.write_text('{"ledger": []}', encoding="utf-8")
    fake = art / "fake.json"
    fake.write_text('[{"findings": []}, {"findings": []}]', encoding="utf-8")

    observed_cwds: list[Path] = []
    real_run = exhaustive._run

    def spy_run(argv, cwd, timeout, env, new_session=False):
        observed_cwds.append(Path(cwd))
        assert new_session is True
        return real_run(argv, cwd, timeout, env, new_session=new_session)

    monkeypatch.setattr(exhaustive, "_run", spy_run)
    route = config.ModelRoute(endpoint="http://127.0.0.1:9/v1", model="m")
    findings, _, usage = exhaustive._recon(
        tree, ledger, route, 4, 10000, 30, art, 48_000, fake_responses=fake,
    )
    assert findings == []
    assert usage["calls"] == 2
    assert len(observed_cwds) == 1
    assert observed_cwds[0].resolve() != tree.resolve()


def test_pack_handles_broken_relative_symlink_and_rejects_bad_head(tmp_path):
    repo, head = _git_repo(tmp_path)
    (repo / "dangling").symlink_to("does-not-exist")
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "add", "dangling"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=T", "-c", "user.email=t@invalid", "commit", "-m", "sym"],
        cwd=repo, env=env, check=True, capture_output=True,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()
    tree, _ = exhaustive._pack(repo, head, tmp_path / "out")
    sources = list(exhaustive_core._text_sources(tree))
    assert [rel for rel, _, _ in sources] == ["app.py"]

    with pytest.raises(exhaustive_core.Deferred, match="invalid HEAD SHA"):
        exhaustive._pack(repo, "--format=zip", tmp_path / "out2")


def test_text_sources_skips_symlinks_to_outside_files(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET_CONTENT\n", encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "good.py").write_text("ok = 1\n", encoding="utf-8")
    (tree / "leak.py").symlink_to(secret)
    sources = list(exhaustive_core._text_sources(tree))
    assert [rel for rel, _, _ in sources] == ["good.py"]


def test_validated_bounds_line_and_junit_rejects_symlink_and_oversize(tmp_path):
    assert exhaustive_core._validated(
        {"findings": [{"path": "a.py", "line": 99, "evidence": "x"}]},
        "a.py", 1, 100, "only one line\n",
    ) == []

    real_xml = tmp_path / "real.xml"
    real_xml.write_text("<testsuite><testcase classname='a' name='t'/></testsuite>", encoding="utf-8")
    sym = tmp_path / "link.xml"
    sym.symlink_to(real_xml)
    with pytest.raises(exhaustive_core.NonGreen, match="regular file"):
        exhaustive_core._junit(sym)

    with pytest.raises(exhaustive_core.NonGreen, match="nonnegative integer"):
        exhaustive_core._number("9" * 20, "tests")


def test_exhaustive_fix_blocks_parent_symlink_escape_and_git_dir(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (tree / ".git").mkdir()
    (tree / "link_out").symlink_to(outside)
    (tree / "link_git").symlink_to(tree / ".git")

    with pytest.raises(exhaustive_fix.FixError, match="symlink"):
        exhaustive_fix._write_file(tree, "link_out/pwned.py", "bad")
    with pytest.raises(exhaustive_fix.FixError, match="symlink"):
        exhaustive_fix._write_file(tree, "link_git/hooks/post-checkout", "bad")
    assert not (outside / "pwned.py").exists()
    assert not (tree / ".git" / "hooks" / "post-checkout").exists()


def test_exhaustive_fix_forgejo_pagination_does_not_truncate_at_50(monkeypatch):
    forge = exhaustive_fix._Forge(_cfg(github=False).forges["origin"], "tok")
    pages = {
        1: [{"filename": f"f{i}.py"} for i in range(50)],
        2: [{"filename": "fl4write/mergepolicy.py"}],
    }

    def fake_call(method, path, data=None):
        page = int(path.split("page=")[1])
        return pages.get(page, [])

    monkeypatch.setattr(forge, "call", fake_call)
    files = forge.changed_files("acme/widget", 12)
    assert files is not None
    assert len(files) == 51
    assert files[-1]["filename"] == "fl4write/mergepolicy.py"


def test_exhaustive_fix_call_caps_response_size(monkeypatch):
    forge = exhaustive_fix._Forge(_cfg(github=False).forges["origin"], "tok")
    monkeypatch.setattr(writeguard, "check_forge_write", lambda *a, **kw: None)

    class HugeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return b"a" * (n if n > 0 else 1024)

    monkeypatch.setattr(exhaustive_fix, "_urlopen", lambda req, timeout: HugeResp())
    with pytest.raises(exhaustive_fix.FixError, match="size limit"):
        forge.call("GET", "/user")


def test_exhaustive_fix_enforces_writeguard_push_and_never_swallows_custody(tmp_path, monkeypatch):
    from fl4write import telemetry

    repo, head = _git_repo(tmp_path)
    forge = SimpleNamespace(
        changed_files=lambda r, n: (_ for _ in ()).throw(_oob("blocked")),
    )
    with pytest.raises(writeguard.OutOfBoundsWrite):
        exhaustive_fix._protected_decision(forge, _cfg(github=False), 1, head)

    def boom_recover(*a, **kw):
        raise TelemetryCustodyError("custody failed")

    monkeypatch.setattr(exhaustive_fix, "_recover_prior_merge", boom_recover)
    with pytest.raises(TelemetryCustodyError):
        exhaustive_fix.attempt_fix_with_regression_pin(
            repo, _cfg(github=False), head, [{"path": "app.py"}], ["pytest"],
            tmp_path / "ev", verify_suite=lambda *a: (set(), ""),
        )

    # Out-of-bounds git push must be refused BEFORE subprocess.run fires
    monkeypatch.setenv("FL4WRITE_TELEMETRY", "journald:fl4write-test")
    monkeypatch.setattr(telemetry, "_send_journald", lambda ident, line: None)
    monkeypatch.setattr(telemetry, "_STREAM", None)
    calls = []
    monkeypatch.setattr(exhaustive_fix.subprocess, "run", lambda *a, **kw: calls.append(a))
    with pytest.raises(writeguard.OutOfBoundsWrite):
        exhaustive_fix._git(["push", "https://github.com/evil/repo.git", "HEAD:refs/heads/x"], cwd=repo)
    assert calls == []


def test_replay_publication_sanitizes_orphan_filename_and_propagates_out_of_bounds(tmp_path, monkeypatch):
    repo, head = _git_repo(tmp_path)
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    state_path = state_dir / "state.json"
    pending = state_dir / "publication-pending.json"
    pending.write_text(json.dumps({"candidate_sha256": "../../../../etc/evil"}), encoding="utf-8")
    assert exhaustive_transaction.replay_publication(repo, state_path, object(), _cfg(github=False), 7) is False
    assert (state_dir / "publication-orphaned-unknown.json").exists()
    assert not pending.exists()

    # Now test OutOfBoundsWrite propagation (must NOT be turned into Deferred)
    pending.write_text("{}", encoding="utf-8")
    (state_dir / "publication-candidate.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        exhaustive_core, "_load_state",
        lambda *a, **kw: (_ for _ in ()).throw(_oob("oob")),
    )
    with pytest.raises(writeguard.OutOfBoundsWrite):
        exhaustive_transaction.replay_publication(repo, state_path, object(), _cfg(github=False), 7)


def test_exhaustive_publication_rejects_traversal_repo_and_propagates_out_of_bounds():
    for bad in ("../evil", "acme/..", "-acme/widget", "acme/-widget"):
        with pytest.raises(exhaustive_publication.PublicationError):
            exhaustive_publication._canonical_repo(bad)

    class OobAdapter:
        bot_login = "fl4write[bot]"

        def _call(self, method, path, payload=None):
            raise _oob("blocked write")

    with pytest.raises(writeguard.OutOfBoundsWrite):
        exhaustive_publication.inspect_owned(OobAdapter(), "acme/widget", 7, "fl4write[bot]")


def test_adjudication_rejects_unclosed_ipv6_bracket_and_percent_encoded_key():
    assert exhaustive_adjudication.accepted_lan_endpoint({
        "evidence": "endpoint: http://[::1x/v1",
        "message": "insecure http endpoint",
    }) is False
    assert exhaustive_adjudication.accepted_lan_endpoint({
        "evidence": "endpoint: http://127.0.0.1:8080/v1?%6b%65%79=secret",
        "message": "insecure http endpoint",
    }) is False
    assert exhaustive_adjudication.accepted_lan_endpoint({
        "evidence": "endpoint: http://[::1]:8080/v1",
        "message": "insecure http endpoint",
    }) is True


def test_budget_sandbox_and_worker_reject_invalid_parameters(tmp_path):
    with pytest.raises(ProxyError):
        exhaustive_budget.RoundBudget(tmp_path / "b.json", "a" * 64, True, 100)
    b = exhaustive_budget.RoundBudget(tmp_path / "b.json", "a" * 64, 2, 100)
    with pytest.raises(ProxyError):
        b.reserve(-50)
    with pytest.raises(ProxyError):
        b.reserve(True)

    with pytest.raises(exhaustive_sandbox.SandboxUnavailable, match="positive integer"):
        exhaustive_sandbox.container_command(
            ["pytest", "{junit}"], tmp_path, "sha256:" + "a" * 64, "c", True,
        )

    worker_script = Path(__file__).resolve().parent.parent / "tools" / "exhaustive-runtime" / "worker.py"
    p = subprocess.run([sys.executable, str(worker_script)], capture_output=True, text=True)
    assert p.returncode == 2
    p2 = subprocess.run([sys.executable, str(worker_script), "wait", "0"], capture_output=True, text=True)
    assert p2.returncode == 2


def test_exhaustive_recon_worker_rejects_invalid_numeric_params(tmp_path):
    req = tmp_path / "req.json"
    req.write_text(json.dumps({"max_calls": True, "max_tokens": 100, "chunk_chars": 100}), encoding="utf-8")
    with pytest.raises(exhaustive_core.Deferred, match="positive integer"):
        exhaustive_recon.worker(req)


def test_exhaustive_parser_rejects_unterminated_quote_and_empty_command():
    parser = exhaustive._parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--repo", ".", "--state-dir", "/tmp/s", "--test-command", "'unclosed"])
    with pytest.raises(SystemExit):
        parser.parse_args(["--repo", ".", "--state-dir", "/tmp/s", "--test-command", "   "])


def test_is_github_rejects_non_https_and_custom_port():
    b_http = config.ForgeBinding(role="primary", api_base="http://api.github.com", token_env="T")
    b_port = config.ForgeBinding(role="primary", api_base="https://api.github.com:8443", token_env="T")
    b_ok = config.ForgeBinding(role="primary", api_base="https://api.github.com", token_env="T")
    assert exhaustive_fix._is_github(b_http) is False
    assert exhaustive_fix._is_github(b_port) is False
    assert exhaustive_fix._is_github(b_ok) is True


def test_bounded_read_fallback_accepts_zero_arg_mock():
    class ZeroArg:
        def read(self):
            return io.BytesIO(b'{"ok": true}').read()

    assert exhaustive_fix._bounded_read(ZeroArg()) == b'{"ok": true}'


def test_live_merge_clients_forward_config_gate_to_mergepolicy(tmp_path, monkeypatch):
    from fl4write import executor, mergepolicy

    pol = tmp_path / "protected.json"
    pol.write_text(json.dumps({"protected_paths": ["fl4write/writeguard.py"]}), encoding="utf-8")
    monkeypatch.setenv(mergepolicy.POLICY_ENV, str(pol))

    sentinel_gate = SimpleNamespace(
        risk=SimpleNamespace(paths=SimpleNamespace(high=["payments/**"])),
        required_paths=["billing/ledger.py"],
    )
    cfg = _cfg(github=False).model_copy(update={"gate": sentinel_gate})
    forge = SimpleNamespace(changed_files=lambda r, n: [{"filename": "payments/charge.py"}])
    dec = exhaustive_fix._protected_decision(forge, cfg, 7, "a" * 40)
    assert dec.allowed is False and dec.matched_paths == ("payments/charge.py",)

    seen_gates = []
    real_decide = mergepolicy.decide

    def spy_decide(*, repo, pr, head, changed_files, gate_policy=None):
        seen_gates.append(gate_policy)
        return real_decide(repo=repo, pr=pr, head=head, changed_files=changed_files, gate_policy=gate_policy)

    monkeypatch.setattr(mergepolicy, "decide", spy_decide)
    monkeypatch.setattr(
        executor, "_gh_api",
        lambda m, p, d=None: (
            [{"number": 3, "user": {"login": "fl4write[bot]"},
              "head": {"ref": "fl4write/fix-1", "sha": "a" * 40, "repo": {"full_name": "acme/widget"}}}]
            if "pulls?state=open" in p else {}
        ),
    )
    monkeypatch.setattr(executor, "_commit_ci_green", lambda *a, **kw: True)
    monkeypatch.setattr(executor, "_pr_changed_files", lambda *a, **kw: [{"filename": "billing/ledger.py"}])
    monkeypatch.setattr(mergepolicy.telemetry, "emit", lambda *a, **kw: None)
    gh_cfg = _cfg(github=True).model_copy(update={"gate": sentinel_gate})
    merged = executor.check_and_merge_own_prs(gh_cfg, "fl4write[bot]")
    assert merged == []
    assert seen_gates == [sentinel_gate]
