"""Offline scale benchmark (issue #6, S1–S4) — `tools/offline-scale-bench.py`.

Every test runs the real script against a tiny synthetic fleet of configs,
under a throwaway HOME and telemetry file. No test asserts on wall-clock
speed: timing fields are checked for shape and ordering only, so a loaded CI
runner cannot make these flaky.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

from fl4write import telemetry, tiers

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location("offline_scale_bench", ROOT / "tools" / "offline-scale-bench.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def bench():
    return _load()


# HOME and FL4WRITE_TELEMETRY come from the suite's one autouse fixture,
# ``isolated_home`` (tests/conftest.py); a second autouse fixture here would
# race it for the same ``tmp_path / "home"``.


def _config(repo: str, api_base: str) -> str:
    return (
        f"repo: {repo}\n"
        "forges:\n"
        f"  origin: {{role: primary, api_base: {api_base}, token_env: TEST_FORGE_TOKEN}}\n"
        'model: {endpoint: "http://127.0.0.1:9/v1/chat/completions", model: "test", key_env: ""}\n'
        'bot_login: "fl4write[bot]"\n'
    )


FORGEJO = "https://git.kyanitelabs.tech/api/v1"
GITHUB = "https://api.github.com"


@pytest.fixture
def tiny_repo(tmp_path) -> Path:
    """Eight scheduled configs (both forges), one parked by the write guard,
    one unparseable — the three outcomes of the planner's prologue."""
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(6):
        (repo / f"r{i}.fl4write.yaml").write_text(_config(f"KyaniteLabs/r{i}", FORGEJO), encoding="utf-8")
    (repo / "gh.fl4write.yaml").write_text(_config("KyaniteLabs/gh", GITHUB), encoding="utf-8")
    (repo / "parked.fl4write.yaml").write_text(_config("acme/parked", FORGEJO), encoding="utf-8")
    (repo / "broken.fl4write.yaml").write_text("repo: [not, a, mapping\n", encoding="utf-8")
    return repo


def _run_quick(bench, repo: Path, tmp_path: Path, *extra: str) -> tuple[int, dict, Path]:
    out = tmp_path / "out" / "report.json"
    out.parent.mkdir()
    rc = bench.main(["--repo", str(repo), "--quick", "--scratch", str(tmp_path / "scratch"),
                     "--out", str(out), *extra])
    return rc, json.loads(out.read_text(encoding="utf-8")), out


class TestCli:
    def test_repo_is_required(self, bench, capsys):
        with pytest.raises(SystemExit) as e:
            bench.main([])
        assert e.value.code == 2
        assert "--repo" in capsys.readouterr().err

    def test_repo_must_be_a_directory(self, bench, tmp_path):
        with pytest.raises(SystemExit):
            bench.run(bench.build_parser().parse_args(["--repo", str(tmp_path / "nope")]))


class TestRun:
    def test_quick_run_shape(self, bench, tiny_repo, tmp_path):
        rc, r, _ = _run_quick(bench, tiny_repo, tmp_path)
        assert rc == 0
        assert r["schema"] == bench.SCHEMA
        assert r["fleet"] == {"configs": 9, "unparseable": 1, "github_primary": 1,
                              "forgejo_primary": 7, "parked_by_write_guard": 1}
        assert r["network_attempts"] == 0
        assert r["credential_env_warnings"] > 0  # loads ran with no credential envs present
        s = r["scales"]["1"]
        assert s["configs"] == 10 and s["parked"] == 1  # 9 configs + 1 planted duplicate
        assert s["duplicate_alerts"] == 1
        assert sum(s["tiers"].values()) == 9
        assert s["failed_cycles"] == 1  # the unparseable config is a failed cycle, never a crash
        w = s["workload"]
        assert w["p50_s"] <= w["p95_s"] <= w["max_s"]
        assert len(w["wall_s_all"]) == 1 and w["throughput_repos_s"] > 0
        assert s["control"]["wall_s_median"] < w["wall_s_median"]  # the no-op control is cheaper
        assert s["s3_cycle_repo_events"]["emitted"] == s["due"] == s["s3_cycle_repo_events"]["parseable"]
        assert s["s1"]["on_the_hour"]["violations"] == 0 and s["s1"]["on_the_hour"]["never_due"] == 0
        for tier, cadence in tiers.TIER_CADENCE_S.items():
            assert s["s1"]["on_the_hour"]["by_tier"][tier]["bound_s"] == cadence + 3600

    def test_run_leaves_the_callers_environment_and_home_alone(self, bench, tiny_repo, tmp_path):
        before = {k: os.environ.get(k) for k in bench._ENV_OVERRIDDEN}
        state_dir = tiers.STATE_DIR
        _run_quick(bench, tiny_repo, tmp_path)
        assert {k: os.environ.get(k) for k in bench._ENV_OVERRIDDEN} == before
        assert tiers.STATE_DIR == state_dir
        assert not (tmp_path / "home" / ".fl4write").exists()
        assert not (tmp_path / "telemetry.jsonl").exists()

    def test_output_carries_no_repo_names_or_paths(self, bench, tiny_repo, tmp_path):
        _, r, out = _run_quick(bench, tiny_repo, tmp_path)
        text = out.read_text(encoding="utf-8")
        assert "KyaniteLabs/" not in text and "acme/" not in text
        assert str(tmp_path) not in text

    def test_strict_exit_code_follows_the_checks(self, bench, tiny_repo, tmp_path, monkeypatch):
        monkeypatch.setattr(bench, "s4_threads", lambda *a, **k: {
            "emitters": a[1], "trials": a[2], "passed": 0, "failed_trials": [{"trial": 0}]})
        rc, _, _ = _run_quick(bench, tiny_repo, tmp_path, "--strict")
        assert rc == 2


class TestDeterminism:
    def test_fleet_load_and_scaling_are_repeatable(self, bench, tiny_repo):
        a = [(e["file"], e["repo"], e["github"], e["write_allowed"], e["ok"]) for e in bench.load_fleet(tiny_repo)]
        b = [(e["file"], e["repo"], e["github"], e["write_allowed"], e["ok"]) for e in bench.load_fleet(tiny_repo)]
        assert a == b and len(a) == 9
        base = bench.load_fleet(tiny_repo)
        assert bench.scale_entries(base, 4, 1) == bench.scale_entries(base, 4, 1)
        assert len(bench.scale_entries(base, 4, 1)) == 4 * 9 + 1
        replicas = [e["repo"] for e in bench.scale_entries(base, 4, 0)[9:]]
        assert len(set(replicas)) == 3 * 9 and all(len(r.split("/")[1]) <= 64 for r in replicas)

    def test_seed_state_is_stable_and_covers_every_shape(self, bench, tmp_path, monkeypatch):
        state = tmp_path / "state"
        state.mkdir()
        monkeypatch.setattr(tiers, "STATE_DIR", state)
        entries = [{"repo": f"KyaniteLabs/r{i}", "ok": True} for i in range(40)]
        first = bench.seed_state(state, entries, bench.NOW, seed=3)
        files = sorted(p.name for p in state.iterdir())
        second = bench.seed_state(state, entries, bench.NOW, seed=3)
        assert first == second
        assert sorted(p.name for p in state.iterdir()) == files
        assert set(first) == {name for name, _ in bench.SHAPES} and sum(first.values()) == 40
        assert len(files) == 40 - first["bootstrap"]


class TestS1Window:
    """Hour-aligned staggering guarantees no starvation under bounded late
    cron starts inside the cycle hour (0..3599 s); a full-hour delay (>=3600 s)
    still registers as a violation, proving the bench detector works."""

    @staticmethod
    def _warm_repo() -> str:
        for i in range(10_000):
            repo = f"acme/w{i}"
            phase_h = int(hashlib.sha256(repo.encode()).hexdigest()[:8], 16) % 4
            if phase_h == 1:
                return repo
        raise AssertionError("no warm repo with phase_h == 1 found")

    def test_on_the_hour_every_repo_meets_its_bound(self, bench, tmp_path, monkeypatch):
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        entries = [{"file": f"{i}.yaml", "repo": f"acme/w{i}", "github": False, "ok": True,
                    "write_allowed": True} for i in range(40)]
        for e in entries:
            (tmp_path / f"{e['repo'].replace('/', '__')}.state.json").write_text('{"version": 1, "prs": {}}')
        parsed, parked = bench.plan_input(entries)
        assert parked == 0
        r = bench.s1_no_starvation(parsed, {}, entries, bench.NOW, 72, 0, 1)
        assert r["violations"] == 0 and r["never_due"] == 0
        assert r["by_tier"]["warm"]["max_gap_s"] == 14_400

    def test_in_hour_jitter_never_skips_a_window_but_full_hour_delay_does(self, bench, tmp_path, monkeypatch):
        monkeypatch.setattr(tiers, "STATE_DIR", tmp_path)
        repo = self._warm_repo()
        (tmp_path / f"{repo.replace('/', '__')}.state.json").write_text('{"version": 1, "prs": {}}')
        entries = [{"file": "w.yaml", "repo": repo, "github": False, "ok": True, "write_allowed": True}]
        parsed, _ = bench.plan_input(entries)
        # Bounded jitter (up to 3599 s inside the hour) hits every scheduled slot.
        jittered = bench.s1_no_starvation(parsed, {}, entries, bench.NOW, 72, 300, 1)
        assert jittered["by_tier"]["warm"]["violations"] == 0
        assert jittered["by_tier"]["warm"]["max_gap_s"] <= 14_400 + 300
        # A cycle delayed past the whole hour (>= 3600 s) genuinely skips slot j=1.
        base_hour = bench.NOW // 3600
        k_hit = next(k for k in range(8) if (base_hour + k - 1) % 4 == 0)
        late = [0] * 48
        late[k_hit + 4] = 3600
        skipped = bench.s1_no_starvation(parsed, {}, entries, bench.NOW, 47, 3600, 1, late=late)
        assert skipped["by_tier"]["warm"]["violations"] == 1
        assert skipped["by_tier"]["warm"]["max_gap_s"] == 2 * 14_400


class TestS4Multiwriter:
    def test_threads_leave_exactly_n_parseable_lines(self, bench, tmp_path):
        r = bench.s4_threads(tmp_path, emitters=8, trials=3)
        assert r == {"emitters": 8, "trials": 3, "passed": 3, "failed_trials": []}
        for i in range(3):
            lines = (tmp_path / f"s4-threads-{i}.jsonl").read_text(encoding="utf-8").splitlines()
            assert len(lines) == 8
            assert all(json.loads(ln)["kind"] == "cycle_repo" for ln in lines)

    def test_processes_leave_exactly_n_parseable_lines(self, bench, tmp_path):
        r = bench.s4_processes(tmp_path, ROOT, emitters=8, trials=1)
        assert r == {"emitters": 8, "trials": 1, "passed": 1, "failed_trials": []}

    def test_a_torn_line_is_a_failed_trial_not_a_pass(self, bench, tmp_path, monkeypatch):
        real = telemetry.emit

        def torn(kind, **fields):
            # written BEFORE this emitter's real line, so the file's shape is
            # the same whatever order the threads append in
            if fields.get("repo") == "acme/s4-t0-3":
                with open(os.environ["FL4WRITE_TELEMETRY"], "a", encoding="utf-8") as fh:
                    fh.write('{"kind": "cycle_repo", "repo": "acme/s4-t0-3"')  # no newline
            real(kind, **fields)
        monkeypatch.setattr(bench.telemetry, "emit", torn)
        r = bench.s4_threads(tmp_path, emitters=8, trials=1)
        assert r["passed"] == 0 and r["failed_trials"] == [{"trial": 0, "lines": 8, "parseable": 7}]


class TestLabels:
    def test_estimates_and_limits_are_labelled(self, bench, tiny_repo, tmp_path):
        _, r, _ = _run_quick(bench, tiny_repo, tmp_path)
        assert r["s2_envelope"]["label"] == "ESTIMATE"
        assert r["s2_envelope"]["while_unknown_900"] == {"1": float(r["scales"]["1"]["due"] * 900 / r["host"]["pool"])}
        assert any(x.startswith("FIXTURE-LIMIT") for x in r["limitations"])
        assert any(x.startswith("UNKNOWN") for x in r["limitations"])
        w = r["scales"]["1"]["workload"]
        assert "speedup_serial_over_wall" not in w  # the contention-inflated metric is gone
