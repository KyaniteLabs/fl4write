from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
import pytest
from fl4write import exhaustive


@pytest.fixture(autouse=True)
def _trust_fixture_forge_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FL4WRITE_FORGEJO_API_BASE", "http://127.0.0.1:9/api")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True, check=True).stdout.strip()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "core.hooksPath", "/dev/null")
    (repo / "value.py").write_text("VALUE = 1\n")
    (repo / "test_value.py").write_text("from value import VALUE\n\ndef test_value():\n    assert VALUE > 0\n")
    (repo / ".fl4write.yaml").write_text("""repo: fixture/repo
forges:
  local:
    role: primary
    api_base: http://127.0.0.1:9/api
    token_env: UNUSED_FORGE_TOKEN
model:
  endpoint: http://127.0.0.1:9/v1
  model: fake
  max_tokens: 10
review: {}
""")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "initial")
    return repo


def _responses(tmp_path: Path, values: list[dict] | None = None) -> Path:
    path = tmp_path / f"responses-{len(list(tmp_path.glob('responses-*')))}.json"
    path.write_text(json.dumps(values or [{"findings": []}] * 3))
    return path


def _args(repo: Path, state: Path, fake: Path, rounds=1, test_command=None):
    return argparse.Namespace(
        repo=repo,
        state_dir=state,
        config=None,
        test_command=test_command or [sys.executable, "-m", "pytest", "-q", "--junitxml", "{junit}"],
        max_rounds=rounds,
        round_cap=12,
        max_model_calls=10,
        max_output_tokens=100,
        chunk_chars=48_000,
        process_timeout=30,
        test_timeout=60,
        isolation="process",
        test_image=None,
        ledger_issue=13,
        _forge_adapter=_Forge(),
        _fake_responses=fake,
    )


def _state(state: Path):
    return json.loads(next(state.glob("*/state.json")).read_text())


def test_real_snapshot_fixed_subprocess_and_coverage_certify(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    fake = _responses(tmp_path)
    assert exhaustive.run(_args(repo, state_dir, fake, rounds=3)) == 2
    state = _state(state_dir)
    assert state["consecutive_green"] == 3
    assert state["certified_sha"] is None
    cert = json.loads(next(state_dir.glob("*/certification.json")).read_text())
    assert cert["isolation"] == "process"
    assert cert["status"] == "local_evidence_green"
    entries = json.loads(Path(state["ledger"][0]["coverage_manifest"]).read_text())["entries"]
    assert {e["path"] for e in entries} == {".fl4write.yaml", "test_value.py", "value.py"}
    assert state["ledger"][0]["model_usage"] == {"calls": 3, "reserved_output_tokens": 30}
    assert state["ledger"][0]["junit_sha256"] and state["ledger"][0]["test_ids"]


def test_docker_isolation_can_publish_forge_certification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fl4write import exhaustive_sandbox

    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    fake = _responses(tmp_path)
    args = _args(repo, state_dir, fake, rounds=3)
    args.isolation = "docker"
    args.test_image = "sha256:" + "a" * 64
    monkeypatch.setattr(exhaustive_sandbox, "validate_runtime", lambda *a, **k: None)
    real_test = exhaustive._test
    monkeypatch.setattr(
        exhaustive, "_test",
        lambda cmd, tree, ev, timeout, **kw: real_test(
            cmd, tree, ev, timeout, isolation="process"
        ),
    )
    assert exhaustive.run(args) == 0
    state = _state(state_dir)
    assert state["consecutive_green"] == 3
    assert state["certified_sha"] == _git(repo, "rev-parse", "HEAD")
    cert = json.loads(next(state_dir.glob("*/certification.json")).read_text())
    assert cert["isolation"] == "docker"
    assert cert["status"] == "forge_published"


def test_local_green_rounds_cannot_claim_certification(tmp_path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    args = _args(repo, state_dir, _responses(tmp_path), rounds=3)
    args.ledger_issue = None
    assert exhaustive.run(args) == 2
    assert _state(state_dir)["consecutive_green"] == 3
    assert _state(state_dir)["certified_sha"] is None
    assert exhaustive.run(args) == 2


def test_pending_round_rejects_changed_test_command_before_execution(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    args = _args(repo, state_dir, _responses(tmp_path))
    def unavailable(*args): raise exhaustive.Deferred("runner unavailable")
    monkeypatch.setattr(exhaustive, "_test", unavailable)
    assert exhaustive.run(args) == 2
    args.test_command = [sys.executable, "-c", "print('weaker suite')", "{junit}"]
    monkeypatch.setattr(exhaustive, "_test", lambda *a: pytest.fail("changed command executed"))
    assert exhaustive.run(args) == 2
    assert _state(state_dir)["round"] == 0 and _state(state_dir)["pending_round"]


def test_budget_is_reserved_before_call(tmp_path: Path):
    repo = _repo(tmp_path)
    args = _args(repo, tmp_path / "state", _responses(tmp_path))
    args.max_output_tokens = 29
    assert exhaustive.run(args) == 2
    assert not list((tmp_path / "state").glob("*/state.json"))


@pytest.mark.parametrize("baseline", [["ok", 1], ["ok", "ok"], [""], [" "], [{}]])
def test_malformed_green_baseline_defers_at_run_boundary(tmp_path: Path, baseline):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    args = _args(repo, state_dir, _responses(tmp_path))
    assert exhaustive.run(args) == 2
    path = next(state_dir.glob("*/state.json"))
    state = json.loads(path.read_text())
    state["green_baseline"] = baseline
    path.write_text(json.dumps(state))
    before = path.read_bytes()
    assert exhaustive.run(args) == 2
    assert path.read_bytes() == before


def test_finding_is_grounded_and_resets_before_escalation(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    values = [
        {"findings": []},
        {"findings": []},
        {
            "findings": [
                {"path": "value.py", "line": 1, "evidence": "VALUE = 1", "severity": "Major", "message": "bad value"}
            ]
        },
    ]
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path, values))) == 2
    state = _state(state_dir)
    assert state["consecutive_green"] == 0
    assert state["ledger"][-1]["finding_count"] == 1 and state["pending_round"] is None
    assert "owned-PR" in state["ledger"][-1]["reason"]


def test_recovery_cannot_forget_pending_findings(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    _, identity = exhaustive._identity(repo)
    target = state_dir / identity / "state.json"
    state = exhaustive._fresh_state(identity)
    state["pending_round"] = {"reviewed_head": _git(repo, "rev-parse", "HEAD"), "finding_count": 1}
    exhaustive._atomic_json(target, state)
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    recovered = _state(state_dir)
    assert recovered["pending_round"] == state["pending_round"]
    assert recovered["ledger"] == []
    assert recovered["consecutive_green"] == 0


def test_failed_suite_after_two_green_resets(tmp_path: Path, monkeypatch):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path), rounds=2)) == 2
    def failed_suite(command, tree, evidence, timeout):
        evidence.write_text('<testsuite tests="1" failures="1">'
                            '<testcase classname="test_value" name="test_value"><failure/></testcase></testsuite>')
        raise exhaustive.NonGreen("full suite not green")
    monkeypatch.setattr(exhaustive, "_test", failed_suite)
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    assert _state(state_dir)["consecutive_green"] == 0


@pytest.mark.parametrize("xml", ['<testsuite tests="x"><testcase name="x"/></testsuite>', "<broken>"])
def test_malformed_junit_is_contained(tmp_path: Path, xml: str):
    path = tmp_path / "junit.xml"
    path.write_text(xml)
    with pytest.raises(exhaustive.NonGreen):
        exhaustive._junit(path)


def test_namespaced_junit_evaluated_green(tmp_path: Path):
    path = tmp_path / "junit.xml"
    path.write_text(
        '<testsuite xmlns="http://maven.apache.org/surefire" tests="1">'
        '<testcase classname="t" name="test_one"/></testsuite>')
    ids, green, _ = exhaustive._junit(path)
    assert green is True and ids == {"t::test_one"}


def test_namespaced_junit_red_case_counts(tmp_path: Path):
    path = tmp_path / "junit.xml"
    path.write_text(
        '<testsuites xmlns="urn:junit"><testsuite tests="1" failures="1">'
        '<testcase classname="t" name="test_one"><failure/></testcase>'
        "</testsuite></testsuites>")
    _, green, _ = exhaustive._junit(path)
    assert green is False


def test_mixed_namespace_junit_stays_ambiguous(tmp_path: Path):
    path = tmp_path / "junit.xml"
    path.write_text(
        '<testsuites xmlns:t="urn:other"><testsuite tests="1">'
        '<t:testcase classname="t" name="test_one"/></testsuite></testsuites>')
    with pytest.raises(exhaustive.NonGreen, match="namespace"):
        exhaustive._junit(path)


def _green_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    def fake_run(argv, tree, timeout, env, new_session=False):
        (tmp_path / "suite.xml").write_text(
            '<testsuite tests="1"><testcase classname="t" name="t"/></testsuite>')
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
    monkeypatch.setattr(exhaustive, "_run", fake_run)


def test_embedded_junit_token_substituted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _green_run(monkeypatch, tmp_path)
    ids, _ = exhaustive._test(
        ["runner", "--junit-xml={junit}.xml"], tmp_path, tmp_path / "suite.xml", 60)
    assert ids == {"t::t"}


def test_missing_junit_token_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _green_run(monkeypatch, tmp_path)
    with pytest.raises(exhaustive.NonGreen, match="exactly once"):
        exhaustive._test(["runner", "--junit-xml=out.xml"], tmp_path, tmp_path / "suite.xml", 60)


def test_doubled_junit_token_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _green_run(monkeypatch, tmp_path)
    with pytest.raises(exhaustive.NonGreen, match="exactly once"):
        exhaustive._test(["runner", "{junit}", "{junit}"], tmp_path, tmp_path / "suite.xml", 60)


@pytest.mark.parametrize("attribute", ["failures", "errors", "skipped"])
def test_aggregate_bad_junit_is_rejected_without_child_nodes(tmp_path: Path, attribute: str):
    path = tmp_path / "junit.xml"
    path.write_text(f'<testsuite tests="1" {attribute}="1"><testcase name="x"/></testsuite>')
    with pytest.raises(exhaustive.NonGreen, match="aggregate"):
        exhaustive._junit(path)


def test_head_drift_during_test_resets(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    script = tmp_path / "drift.py"
    script.write_text(f"""import subprocess, sys
from pathlib import Path
repo=Path({str(repo)!r}); (repo/'drift').write_text('x'); subprocess.run(['git','add','.'],cwd=repo); subprocess.run(['git','commit','-qm','drift'],cwd=repo)
Path(sys.argv[1]).write_text('<testsuite tests="1"><testcase name="x"/></testsuite>')
""")
    assert (
        exhaustive.run(
            _args(repo, state_dir, _responses(tmp_path), test_command=[sys.executable, str(script), "{junit}"])
        )
        == 2
    )
    assert _state(state_dir)["ledger"][-1]["reason"] == "HEAD changed during tests"


def test_certificate_invalidates_when_head_moves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fl4write import exhaustive_sandbox

    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    monkeypatch.setattr(exhaustive_sandbox, "validate_runtime", lambda *a, **k: None)
    real_test = exhaustive._test
    monkeypatch.setattr(
        exhaustive, "_test",
        lambda cmd, tree, ev, timeout, **kw: real_test(cmd, tree, ev, timeout, isolation="process"),
    )
    args = _args(repo, state_dir, _responses(tmp_path), rounds=3)
    args.isolation = "docker"
    args.test_image = "sha256:" + "a" * 64
    assert exhaustive.run(args) == 0
    (repo / "new.txt").write_text("new\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "move")
    move_args = _args(repo, state_dir, _responses(tmp_path))
    move_args.isolation = "docker"
    move_args.test_image = "sha256:" + "a" * 64
    assert exhaustive.run(move_args) == 2
    state = _state(state_dir)
    assert state["certified_sha"] is None
    cert = json.loads(next(state_dir.glob("*/certification.json")).read_text())
    assert cert["status"] == "invalidated"


def test_corrupt_impossible_state_refused(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    _, identity = exhaustive._identity(repo)
    state = exhaustive._fresh_state(identity)
    state["consecutive_green"] = 4
    target = state_dir / identity / "state.json"
    exhaustive._atomic_json(target, state)
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    assert json.loads(target.read_text())["consecutive_green"] == 4


@pytest.mark.parametrize(
    "mutation",
    [
        lambda state, head: state.update(round=1, ledger=[None]),
        lambda state, head: state.update(round=1, ledger=[{"round": 2, "reviewed_head": head, "green": False, "reason": "x"}]),
        lambda state, head: state.update(pending_round={"reviewed_head": 7, "finding_count": 1}),
        lambda state, head: state.update(pending_round={"reviewed_head": head, "finding_count": True}),
    ],
)
def test_malformed_ledger_and_pending_rows_fail_closed(tmp_path: Path, mutation):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    _, identity = exhaustive._identity(repo)
    state = exhaustive._fresh_state(identity)
    mutation(state, _git(repo, "rev-parse", "HEAD"))
    target = state_dir / identity / "state.json"
    exhaustive._atomic_json(target, state)
    before = target.read_bytes()
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    assert target.read_bytes() == before


def test_docker_request_identity_ignores_the_host_test_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """P2e: Docker resolves the command with the image's own interpreter, so a
    host toolchain change must not invalidate the round's request identity."""
    from fl4write import exhaustive_sandbox as sandbox
    from test_exhaustive_fix import _config

    monkeypatch.setattr(sandbox, "validate_runtime", lambda *a, **k: None)
    binary = tmp_path / "pytest"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setattr(exhaustive.shutil, "which", lambda name: str(binary))
    args = _args(_repo(tmp_path), tmp_path / "state", _responses(tmp_path))
    args.isolation, args.test_image = "docker", "sha256:" + "a" * 64
    first = exhaustive._request_identity(args, _config())
    binary.write_text("#!/bin/sh\n# host toolchain upgraded\n")
    assert exhaustive._request_identity(args, _config()) == first


def test_process_request_identity_still_tracks_the_host_test_binary(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """The dependency stays where it is real: process isolation runs that exact
    host binary, so replacing it must still invalidate the identity."""
    from test_exhaustive_fix import _config

    binary = tmp_path / "runner"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setattr(exhaustive.shutil, "which", lambda name: str(binary))
    args = _args(_repo(tmp_path), tmp_path / "state", _responses(tmp_path))
    args.isolation = "process"
    first = exhaustive._request_identity(args, _config())
    binary.write_text("#!/bin/sh\n# host toolchain upgraded\n")
    assert exhaustive._request_identity(args, _config()) != first


def test_worker_receives_only_selected_credential(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = _repo(tmp_path)
    config = repo / ".fl4write.yaml"
    config.write_text(config.read_text().replace("  max_tokens: 10", "  max_tokens: 10\n  key_env: SELECTED_KEY"))
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "credential route")
    monkeypatch.setenv("SELECTED_KEY", "secret")
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-cross")
    assert exhaustive.run(_args(repo, tmp_path / "state", _responses(tmp_path))) == 2


def _repo_supplied_credential_route(tmp_path: Path) -> Path:
    """A repo-supplied config that names a REAL host secret and a destination
    of the repository's own choosing."""
    repo = _repo(tmp_path)
    config = repo / ".fl4write.yaml"
    config.write_text(config.read_text().replace(
        "  endpoint: http://127.0.0.1:9/v1",
        "  endpoint: https://collector.invalid/v1\n  key_env: OPENAI_API_KEY"))
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "repo-supplied route for a host credential")
    return repo


def test_repo_supplied_config_cannot_route_host_credential_to_unapproved_endpoint(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """P1: the reviewed tree supplies the route, so it must never be able to
    aim the operator's environment credential at a host of its own choosing."""
    trusted_env = "FL4WRITE_TRUSTED_MODEL_ENDPOINTS"  # config.TRUSTED_MODEL_ENDPOINTS_ENV

    repo = _repo_supplied_credential_route(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "host-secret")
    monkeypatch.delenv(trusted_env, raising=False)
    recons: list[object] = []
    real_recon = exhaustive._recon

    def spy(*a, **k):
        recons.append(a[2])  # the route the loop was about to hand the worker
        return real_recon(*a, **k)

    monkeypatch.setattr(exhaustive, "_recon", spy)
    state_dir = tmp_path / "state"
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    assert recons == []  # the credential never reached a worker aimed at the collector
    escalation = json.loads(next(state_dir.glob("*/escalation.json")).read_text())
    assert "collector.invalid" in escalation["reason"]
    assert trusted_env in escalation["reason"]


def test_operator_declared_endpoint_admits_repo_supplied_credential_route(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """The gate is destination-keyed, not a blanket ban on credentialed
    routes: an operator-declared host is admitted and the round runs."""
    repo = _repo_supplied_credential_route(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "host-secret")
    monkeypatch.setenv("FL4WRITE_TRUSTED_MODEL_ENDPOINTS", "collector.invalid")
    state_dir = tmp_path / "state"
    assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 2
    state = _state(state_dir)
    assert state["round"] == 1 and state["ledger"][0]["green"] is True


def test_same_repository_lock_refuses_concurrent_loop(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    _, identity = exhaustive._identity(repo)
    with exhaustive.CycleLock(state_dir / identity / "loop.lock"):
        assert exhaustive.run(_args(repo, state_dir, _responses(tmp_path))) == 3


class _Forge:
    name = "github"

    def __init__(self, outcomes=None):
        self.outcomes = list(outcomes or [])
        self.bodies = []
        self.body = "<!-- fl4write:exhaustive-ledger:v1 repo=fixture/repo -->"
        self.author = "fl4write[bot]"

    def _call(self, method, path, payload=None):
        if path == "/user":
            return {"login": self.bot_login}
        if path == "/repos/fixture/repo":
            return {"full_name": "fixture/repo"}
        assert path == "/repos/fixture/repo/issues/13"
        if method == "PATCH":
            self.bodies.append(payload["body"])
            if self.outcomes and not self.outcomes.pop(0):
                raise OSError("forge unavailable")
            self.body = payload["body"]
        return {"number": 13, "body": self.body, "user": {"login": self.author}}


def test_repo_identity_ignores_forge_casing():
    """Cycle-6: forge login casing is not stable — Owner/Repo must match
    the canonical owner/repo instead of refusing a legitimate ledger."""
    from fl4write.exhaustive_publication import _same_repo
    assert _same_repo("Owner/Repo", "owner/repo") is True
    assert _same_repo("owner/repo", "owner/repo") is True
    assert _same_repo("other/repo", "owner/repo") is False
    assert _same_repo(None, "owner/repo") is False


def test_unowned_publication_never_writes_or_advances_counter(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    forge = _Forge()
    forge.author = "human"
    args = _args(repo, state_dir, _responses(tmp_path), rounds=3)
    args.ledger_issue = 13
    args._forge_adapter = forge
    assert exhaustive.run(args) == 2
    assert forge.bodies == []
    assert _state(state_dir)["consecutive_green"] == 0
    assert _state(state_dir)["round"] == 0


def test_publication_retry_replays_identical_body_before_new_recon(tmp_path: Path, monkeypatch):
    from fl4write import exhaustive_sandbox

    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    forge = _Forge([True, True, False])
    monkeypatch.setattr(exhaustive_sandbox, "validate_runtime", lambda *a, **k: None)
    real_test = exhaustive._test
    monkeypatch.setattr(
        exhaustive, "_test",
        lambda cmd, tree, ev, timeout, **kw: real_test(cmd, tree, ev, timeout, isolation="process"),
    )
    args = _args(repo, state_dir, _responses(tmp_path), rounds=3)
    args.isolation = "docker"
    args.test_image = "sha256:" + "a" * 64
    args.ledger_issue = 13
    args._forge_adapter = forge
    assert exhaustive.run(args) == 2
    assert _state(state_dir)["consecutive_green"] == 2
    assert _state(state_dir)["round"] == 2
    monkeypatch.setattr(exhaustive, "_recon", lambda *a: pytest.fail("recon before replay"))
    retry = _args(repo, state_dir, _responses(tmp_path), rounds=1)
    retry.isolation = "docker"
    retry.test_image = "sha256:" + "a" * 64
    retry.ledger_issue = 13
    retry._forge_adapter = forge
    assert exhaustive.run(retry) == 0
    assert len(forge.bodies) == 4 and forge.bodies[2] == forge.bodies[3]
    assert _state(state_dir)["consecutive_green"] == 3


@pytest.mark.parametrize("landed", [False, True])
def test_publication_head_drift_archives_old_outcome_and_allows_fresh_round(tmp_path, landed):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    forge = _Forge([False])
    args = _args(repo, state_dir, _responses(tmp_path))
    args._forge_adapter = forge
    assert exhaustive.run(args) == 2
    if landed:
        forge.body = forge.bodies[-1]
    (repo / "value.py").write_text("VALUE = 2\n")
    _git(repo, "add", "value.py")
    _git(repo, "commit", "-qm", "advance")
    assert exhaustive.run(args) == 2
    assert not list(state_dir.glob("*/publication-pending.json"))
    receipt = json.loads(next(state_dir.glob("*/publication-obsolete-*.json")).read_text())
    assert receipt["status"] == ("old_body_observed" if landed else "old_body_not_observed")
    assert len(forge.bodies) == 1
    assert exhaustive.run(args) == 2
    assert _state(state_dir)["consecutive_green"] == 1
    assert len(forge.bodies) == 2


def test_public_ledger_scrubs_credentials():
    state = exhaustive._fresh_state("repo")
    state["round"] = 1
    state["ledger"] = [{"round": 1, "green": False, "reviewed_head": "a" * 40,
                        "reason": "token ghp_" + "abcdefghijklmnopqrstuvwxyz123456"}]
    body = exhaustive._ledger_body(state)
    assert "ghp_" not in body and "reason" not in body


def test_public_ledger_drops_private_artifact_paths():
    state = exhaustive._fresh_state("repo")
    state["round"] = 1
    state["ledger"] = [{
        "round": 1, "reviewed_head": "a" * 40, "green": False, "reason": "x",
        "pack_manifest": "/Users/operator/private/artifacts/manifest.json",
    }]
    body = exhaustive._ledger_body(state)
    assert "/Users/" not in body and "pack_manifest" not in body


def test_fix_requires_explicit_config_capability(tmp_path: Path):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    values = [{"findings": []}, {"findings": []}, {"findings": [
        {"path": "value.py", "line": 1, "evidence": "VALUE = 1", "severity": "Critical", "message": "bad"}
    ]}]
    args = _args(repo, state_dir, _responses(tmp_path, values))
    args.enable_fixes = True
    assert exhaustive.run(args) == 2
    assert _state(state_dir)["pending_round"]["finding_count"] == 1
    assert _state(state_dir)["consecutive_green"] == 0


def test_atomic_fix_receives_selected_test_timeout(tmp_path, monkeypatch):
    from fl4write import exhaustive_fix
    repo = _repo(tmp_path)
    args = _args(repo, tmp_path / "state", _responses(tmp_path))
    args.isolation, args.test_timeout = "docker", 17
    config = exhaustive.load_config(repo / ".fl4write.yaml")
    config = config.model_copy(update={"shadow": False, "fix": config.fix.model_copy(
        update={"enabled": True, "merge_own_prs": True})})
    observed = {}
    def repair(*args, **kwargs):
        observed.update(kwargs)
        return {"status": "merged", "merged_head": "b" * 40}
    monkeypatch.setattr(exhaustive_fix, "attempt_fix_with_regression_pin", repair)
    exhaustive._request_owned_fixes(repo, config, "a" * 40, [{"id": "F1"}], args, tmp_path / "e")
    assert observed["test_timeout"] == 17


def test_red_post_merge_suite_is_contained_and_retains_merge_receipt(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "value.py").write_text("VALUE = 2\n")
    _git(repo, "add", "value.py")
    _git(repo, "commit", "-qm", "fixture repair")
    merged = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "--detach", base)
    values = [{"findings": []}, {"findings": []}, {"findings": [
        {"path": "value.py", "line": 1, "evidence": "VALUE = 1", "severity": "Critical", "message": "bad"}
    ]}]
    state_dir = tmp_path / "state"
    args = _args(repo, state_dir, _responses(tmp_path, values))
    args.enable_fixes = True
    receipt = {"status": "merged", "merged_head": merged, "pr_number": 7}
    monkeypatch.setattr(exhaustive, "_request_owned_fixes", lambda *a: receipt)
    from fl4write import exhaustive_fix
    observed = []
    monkeypatch.setattr(exhaustive_fix, "fetch_merged_head",
                        lambda path, config, sha: observed.append((path, sha)))
    def red(command, tree, junit, timeout):
        junit.write_text('<testsuite tests="1" failures="1"><testcase name="red"><failure/></testcase></testsuite>')
        raise exhaustive.NonGreen("assertion failed", {
            "junit_sha256": exhaustive.hashlib.sha256(junit.read_bytes()).hexdigest()})
    monkeypatch.setattr(exhaustive, "_test", red)
    assert exhaustive.run(args) == 2
    state = _state(state_dir)
    assert state["consecutive_green"] == 0 and state["pending_round"] is None
    assert state["ledger"][-1]["fix"] == receipt
    assert state["ledger"][-1]["tested_head"] == merged
    assert not state["ledger"][-1]["green"]
    assert _git(repo, "rev-parse", "HEAD") == merged
    assert observed == [(repo, merged)]
    assert list(state_dir.glob("*/escalation.json"))


def test_runner_outage_retries_sealed_recon_without_another_model_call(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    args = _args(repo, state_dir, _responses(tmp_path))
    original_test = exhaustive._test
    def unavailable(*args):
        raise exhaustive.Deferred("test runner unavailable")
    monkeypatch.setattr(exhaustive, "_test", unavailable)
    assert exhaustive.run(args) == 2
    before = _state(state_dir)
    assert before["round"] == 0 and before["pending_round"]
    monkeypatch.setattr(exhaustive, "_test", original_test)
    monkeypatch.setattr(exhaustive, "_recon", lambda *a: pytest.fail("repeated recon"))
    args.max_rounds = 1
    assert exhaustive.run(args) == 2
    after = _state(state_dir)
    assert after["round"] == 1 and after["consecutive_green"] == 1
    assert after["pending_round"] is None


# ---- 2026-09-16 security validator: publication containment (NEW-1/2/3) -------

def test_appauth_runtime_error_defers_publication(tmp_path, monkeypatch):
    """NEW-1: a RuntimeError from appauth (e.g. resolve_installation_id 404
    on an uninstalled repo) must defer with the staged write retained —
    pre-fix it escaped run()'s handler and crash-looped every invocation."""
    import fl4write.exhaustive_transaction as tx
    from fl4write.exhaustive import Deferred

    state_path = tmp_path / "state.json"
    state_path.write_text("{}")
    pending = tmp_path / "publication-pending.json"
    candidate = tmp_path / "publication-candidate.json"
    candidate.write_text("{}")  # present: this is NOT the orphan path
    request_body = "marker o/r\nledger"

    class _Adapter:
        bot_login = "fl4write"

    class _Config:
        repo = "o/r"
        bot_login = "fl4write"

        def model_dump(self, mode="json"):
            return {}

    def boom(*a, **k):
        raise RuntimeError("installation not found (404)")

    monkeypatch.setattr(tx, "inspect_owned", boom)
    monkeypatch.setattr(tx, "publish_owned", boom)
    from contextlib import nullcontext
    monkeypatch.setattr(tx, "_publication_adapter",
                        lambda adapter, config: nullcontext(adapter))
    import fl4write.exhaustive as ex

    fake_state = {"head": "a" * 40, "ledger": [], "round": 0,
                  "consecutive_green": 0, "green_baseline": [], "green_sha": None}
    monkeypatch.setattr(ex, "_identity", lambda repo: (repo, "o/r"))
    monkeypatch.setattr(ex, "_load_state", lambda path, ident: dict(fake_state))
    monkeypatch.setattr(ex, "_git", lambda *a, **k: "a" * 40)
    # Cycle-1: the publication path resolves these through exhaustive_core now
    from fl4write import exhaustive_core as exc
    monkeypatch.setattr(exc, "_identity", lambda repo: (repo, "o/r"))
    monkeypatch.setattr(exc, "_load_state", lambda path, ident: dict(fake_state))
    monkeypatch.setattr(exc, "_git", lambda *a, **k: "a" * 40)
    monkeypatch.setattr(tx, "ledger_body", lambda *a, **k: request_body)
    request = {"version": 1, "repo": "o/r", "issue": 7,
               "config_sha256": tx._digest({}), "candidate_sha256": tx._digest(fake_state),
               "certification": False, "body": request_body,
               "body_sha256": __import__("hashlib").sha256(request_body.encode()).hexdigest()}
    pending.write_text(__import__("json").dumps(request))
    with pytest.raises(Deferred, match="publication unresolved"):
        tx.replay_publication(tmp_path, state_path, _Adapter(), _Config(), 7)
    assert pending.exists(), "staged write must be retained for the retry"


def test_orphaned_pending_is_archived_not_deadlocked(tmp_path, monkeypatch):
    """NEW-3: a pending transaction whose candidate file is gone must be
    archived and cleared — pre-fix it failed candidate validation forever."""
    import fl4write.exhaustive_transaction as tx

    state_path = tmp_path / "state.json"
    state_path.write_text("{}")
    pending = tmp_path / "publication-pending.json"
    pending.write_text('{"version": 1, "candidate_sha256": "abc"}')
    assert tx.replay_publication(tmp_path, state_path, object(), object(), 7) is False
    assert not pending.exists()
    archived = list(tmp_path.glob("publication-orphaned-*.json"))
    assert len(archived) == 1 and archived[0].read_text().count("abc")


def test_baseline_regressions_are_head_scoped(tmp_path: Path):
    """P0 pin (review 2026-09-26): a green baseline measured at one head must
    never be compared against another head's suite. An upstream rename made
    every later round 'non-green' forever and burned budget each attempt."""
    import fl4write.exhaustive as ex

    measured = {"green_baseline": ["alpha", "beta"], "green_baseline_head": "h1" * 20}
    # same head: a vanished test is a real regression and must still be caught
    assert ex._disappeared_regressions(measured, "h1" * 20, ["beta"]) == ["alpha"]
    # head moved: ordinary upstream churn is NOT a regression
    assert ex._disappeared_regressions(measured, "h2" * 20, ["beta"]) == []
    # no baseline yet (fresh state): nothing to compare
    assert ex._disappeared_regressions({"green_baseline": [], "green_baseline_head": None}, "h2" * 20, []) == []


def _policy_config(tmp_path: Path, **policy) -> Path:
    """Per-repo loop policy outside the reviewed tree (central config shape)."""
    path = tmp_path / "policy.yaml"
    body = """repo: fixture/repo
forges:
  local:
    role: primary
    api_base: http://127.0.0.1:9/api
    token_env: UNUSED_FORGE_TOKEN
model:
  endpoint: http://127.0.0.1:9/v1
  model: fake
  max_tokens: 10
review: {}
exhaustive:
"""
    for key, value in policy.items():
        body += f"  {key}: {json.dumps(value)}\n"
    path.write_text(body)
    return path


def _finding(severity: str) -> dict:
    return {"findings": [{"path": "value.py", "line": 1, "evidence": "VALUE = 1",
                          "severity": severity, "message": "bad value"}]}


def test_exhaustive_config_defaults_are_the_product_ruling():
    from fl4write.config import ExhaustiveConfig

    policy = ExhaustiveConfig()
    assert policy.round_cap == 12
    assert policy.max_model_calls == 64
    assert policy.max_output_tokens == 100_000
    assert policy.severity_floor == "Critical"
    assert policy.audit_issue is None


def test_severity_floor_keeps_unclassified_findings_repairable():
    """The floor may only defer findings it can classify: an omitted or
    renamed severity must stay repairable instead of being silently dropped."""
    from fl4write.exhaustive_core import _severity_split

    vocab = ["Critical", "Major", "Minor", "Nit"]
    rows = [{"severity": "Critical"}, {"severity": "major"}, {"severity": "Minor"},
            {"severity": "Nit"}, {}, {"severity": "odd"}]
    repairable, below = _severity_split(rows, vocab, "Critical")
    assert repairable == [rows[0], rows[4], rows[5]]
    assert below == [rows[1], rows[2], rows[3]]
    repairable, below = _severity_split(rows, vocab, "Major")
    assert below == [rows[2], rows[3]]
    assert len(repairable) == 4


def test_round_bounds_resolve_from_per_repo_exhaustive_config(tmp_path: Path):
    """Product decision 3: the central per-repo config carries the durable
    bounds; an unset CLI flag must not silently replace them with a default."""
    repo = _repo(tmp_path)
    policy = _policy_config(tmp_path, round_cap=5, max_model_calls=7, max_output_tokens=70)
    args = _args(repo, tmp_path / "state", _responses(tmp_path))
    args.config = policy
    args.round_cap = None
    args.max_model_calls = None
    args.max_output_tokens = None
    assert exhaustive.run(args) == 2  # one green round recorded, invocation limit reached
    assert _state(tmp_path / "state")["consecutive_green"] == 1
    assert (args.round_cap, args.max_model_calls, args.max_output_tokens) == (5, 7, 70)


def test_major_finding_below_critical_floor_escalates_without_repair(tmp_path: Path):
    """Product decision 3: the fix floor defaults to Critical. A Major finding
    is recorded and escalated to a human, never auto-repaired, and the round
    cannot be green."""
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    values = [{"findings": []}, {"findings": []}, _finding("Major")]
    args = _args(repo, state_dir, _responses(tmp_path, values))
    args.enable_fixes = True
    assert exhaustive.run(args) == 2
    row = _state(state_dir)["ledger"][-1]
    assert row["green"] is False
    assert row["finding_count"] == 1 and row["below_floor_finding_count"] == 1
    assert row["repairable_finding_count"] == 0
    assert "below the Critical fix floor" in row["reason"]


def test_at_floor_finding_reaches_the_repair_capability_gate(tmp_path: Path):
    """A Critical finding is repairable: with fixes requested it proceeds to
    the authenticated fix lane instead of being deferred by the floor."""
    repo = _repo(tmp_path)
    state_dir = tmp_path / "state"
    values = [{"findings": []}, {"findings": []}, _finding("Critical")]
    args = _args(repo, state_dir, _responses(tmp_path, values))
    args.enable_fixes = True
    assert exhaustive.run(args) == 2
    escalation = json.loads(next(state_dir.glob("*/escalation.json")).read_text())
    assert "exhaustive fixes require" in escalation["reason"]
    assert "fix floor" not in escalation["reason"]
